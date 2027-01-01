import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { auditCompose, countBySeverity } from "../src/audit.ts";
import { parseCompose } from "../src/load.ts";
import type { Finding } from "../src/types.ts";

const fixture = (name: string) =>
  readFileSync(
    fileURLToPath(new URL(`../fixtures/${name}`, import.meta.url)),
    "utf8",
  );

const has = (findings: Finding[], rule: string, service: string) =>
  findings.some((f) => f.rule === rule && f.service === service);

test("the clean fixture produces zero findings", () => {
  assert.equal(auditCompose(parseCompose(fixture("clean.yml"))).length, 0);
});

test("the insecure fixture flags every expected issue", () => {
  const f = auditCompose(parseCompose(fixture("insecure.yml")));
  assert.ok(has(f, "HL001", "app"), "privileged");
  assert.ok(has(f, "HL002", "app"), "docker.sock mount");
  assert.ok(has(f, "HL003", "db"), "hardcoded password");
  assert.ok(has(f, "HL004", "app"), "SYS_ADMIN cap");
  assert.ok(has(f, "HL005", "db"), "exposed postgres");
  assert.ok(has(f, "HL006", "app"), "host network");
  assert.ok(has(f, "HL007", "app"), "writable /etc mount");
  assert.ok(has(f, "HL008", "db"), "no restart policy");
  assert.ok(has(f, "HL009", "cache"), "redis:latest");
  assert.ok(
    !f.some((x) => x.service === "proxy"),
    "loopback-bound, pinned, restarting proxy is clean",
  );
});

test("an exposed datastore port is high, a plain app port is medium", () => {
  const f = auditCompose(parseCompose(fixture("insecure.yml")));
  assert.equal(
    f.find((x) => x.rule === "HL005" && x.service === "db")?.severity,
    "high",
  );
  assert.equal(
    f.find((x) => x.rule === "HL005" && x.service === "app")?.severity,
    "medium",
  );
});

test("a loopback-bound port and a ${VAR} secret are not flagged", () => {
  const f = auditCompose(
    parseCompose(`
services:
  a:
    image: app:1.0
    restart: unless-stopped
    ports:
      - "127.0.0.1:8080:80"
    environment:
      API_TOKEN: \${MY_TOKEN}
`),
  );
  assert.equal(f.length, 0);
});

test("countBySeverity tallies every finding exactly once", () => {
  const f = auditCompose(parseCompose(fixture("insecure.yml")));
  const n = countBySeverity(f);
  assert.equal(n.high + n.medium + n.low, f.length);
  assert.ok(n.high >= 3);
});

test("HL010 (opt-in): a service with no healthcheck is flagged only with strict", () => {
  const yaml = `services:
  web:
    image: nginx:1.27
  db:
    image: postgres:16
    healthcheck:
      test: ["CMD", "pg_isready"]
  worker:
    image: busybox:1.36
    healthcheck:
      disable: true
  off:
    image: busybox:1.36
    healthcheck:
      test: ["NONE"]
`;
  const file = parseCompose(yaml);
  assert.ok(auditCompose(file).every((f) => f.rule !== "HL010"));
  const strict = auditCompose(file, { strict: true }).filter(
    (f) => f.rule === "HL010",
  );
  assert.deepEqual(strict.map((f) => f.service).sort(), [
    "off",
    "web",
    "worker",
  ]);
  assert.ok(strict.every((f) => f.severity === "low"));
});

test("HL011 (opt-in): a service with no memory limit is flagged only with strict", () => {
  const yaml = `services:
  web:
    image: nginx:1.27
  db:
    image: postgres:16
    mem_limit: 512m
  api:
    image: node:22
    deploy:
      resources:
        limits:
          memory: 256M
`;
  const file = parseCompose(yaml);
  assert.ok(auditCompose(file).every((f) => f.rule !== "HL011"));
  const strict = auditCompose(file, { strict: true }).filter(
    (f) => f.rule === "HL011",
  );
  assert.deepEqual(
    strict.map((f) => f.service),
    ["web"],
  );
});

test("HL012: security_opt that turns off seccomp, AppArmor or SELinux labels", () => {
  const yaml = `services:
  a:
    image: nginx:1.27
    security_opt:
      - seccomp:unconfined
      - no-new-privileges:true
  b:
    image: nginx:1.27
    security_opt: ["apparmor=unconfined", "label:disable"]
  c:
    image: nginx:1.27
    security_opt:
      - no-new-privileges:true
`;
  const found = auditCompose(parseCompose(yaml)).filter(
    (f) => f.rule === "HL012",
  );
  assert.deepEqual(
    found.map((f) => f.service),
    ["a", "b", "b"],
  );
  assert.ok(found.every((f) => f.severity === "medium"));
});

test("HL012: systempaths=unconfined, which unmasks /proc and /sys paths", () => {
  const yaml = `services:
  a:
    image: nginx:1.27
    security_opt:
      - systempaths=unconfined
  b:
    image: nginx:1.27
    security_opt: ["systempaths:unconfined"]
`;
  const found = auditCompose(parseCompose(yaml)).filter(
    (f) => f.rule === "HL012",
  );
  assert.deepEqual(
    found.map((f) => f.service),
    ["a", "b"],
  );
});

test("HL002: the Docker socket is caught under /run as well as /var/run", () => {
  const yaml = `services:
  a:
    image: portainer/portainer-ce:2.21.0
    volumes:
      - /run/docker.sock:/var/run/docker.sock
  b:
    image: traefik:3.1
    volumes:
      - type: bind
        source: /run/docker.sock
        target: /var/run/docker.sock
        read_only: true
  c:
    image: nginx:1.27
    volumes:
      - /run/app/app.sock:/run/app.sock
`;
  const found = auditCompose(parseCompose(yaml)).filter(
    (f) => f.rule === "HL002",
  );
  assert.deepEqual(
    found.map((f) => f.service),
    ["a", "b"],
  );
});

test("HL002: a socket path written as a variable's default is still the socket", () => {
  const yaml = `services:
  a:
    image: traefik:3.1
    volumes:
      - \${DOCKER_SOCK:-/var/run/docker.sock}:/var/run/docker.sock:ro
  b:
    image: traefik:3.1
    volumes:
      - \${DOCKER_SOCK}:/var/run/docker.sock:ro
`;
  const found = auditCompose(parseCompose(yaml)).filter(
    (f) => f.rule === "HL002",
  );
  assert.deepEqual(
    found.map((f) => f.service),
    ["a"],
  );
});

test("HL002: mounting /var/run or /run hands over the Docker socket, even read-only", () => {
  const yaml = `services:
  cadvisor:
    image: gcr.io/cadvisor/cadvisor:v0.49.1
    volumes:
      - /var/run:/var/run:ro
  b:
    image: traefik:3.1
    volumes:
      - type: bind
        source: /run/
        target: /run
  c:
    image: nginx:1.27
    volumes:
      - /run/app:/run/app
      - /var/run/app:/var/run/app
`;
  const found = auditCompose(parseCompose(yaml));
  assert.deepEqual(
    found.filter((f) => f.rule === "HL002").map((f) => [f.service, f.message]),
    [
      [
        "b",
        "Mounts /run/, which holds the Docker socket (equivalent to root on the host)",
      ],
      [
        "cadvisor",
        "Mounts /var/run, which holds the Docker socket (equivalent to root on the host)",
      ],
    ],
  );
  assert.ok(
    !found.some((f) => f.rule === "HL007" && f.service !== "c"),
    "the socket directory is HL002's finding, not a second HL007 one",
  );
});

test("HL004: a capability written with Docker's CAP_ prefix is caught too", () => {
  const yaml = `services:
  a:
    image: app:1.0
    cap_add:
      - CAP_SYS_ADMIN
  b:
    image: app:1.0
    cap_add: [cap_net_admin]
  c:
    image: app:1.0
    cap_add: [CAP_CHOWN, NET_BIND_SERVICE]
`;
  const found = auditCompose(parseCompose(yaml)).filter(
    (f) => f.rule === "HL004",
  );
  assert.deepEqual(
    found.map((f) => [f.service, f.severity, f.message]),
    [
      ["a", "high", "Adds dangerous capability: CAP_SYS_ADMIN"],
      ["b", "medium", "Adds dangerous capability: cap_net_admin"],
    ],
  );
});

test("HL013 (opt-in): a service with no CPU limit is flagged only with strict", () => {
  const yaml = `services:
  web:
    image: nginx:1.27
  db:
    image: postgres:16
    cpus: 1.5
  api:
    image: node:22
    deploy:
      resources:
        limits:
          cpus: "0.50"
  worker:
    image: node:22
    cpu_quota: 50000
  unlimited:
    image: redis:7
    cpus: 0
  weighted:
    image: redis:7
    cpu_shares: 512
  templated:
    image: redis:7
    cpus: \${REDIS_CPUS}
`;
  const file = parseCompose(yaml);
  assert.ok(auditCompose(file).every((f) => f.rule !== "HL013"));
  const strict = auditCompose(file, { strict: true }).filter(
    (f) => f.rule === "HL013",
  );
  // zero means "no limit" to Docker, and cpu_shares is a weight, not a cap
  assert.deepEqual(strict.map((f) => f.service).sort(), [
    "unlimited",
    "web",
    "weighted",
  ]);
  assert.ok(strict.every((f) => f.severity === "low"));
});

test("HL014 (opt-in): a locally built image tagged :latest or untagged is flagged only with strict", () => {
  const yaml = `services:
  app:
    build: .
    image: myapp:latest
  worker:
    build: ./worker
    image: myworker
  api:
    build: ./api
    image: myapi:1.4.2
  plain:
    build: ./plain
  pulled:
    image: redis:latest
`;
  const file = parseCompose(yaml);
  assert.ok(auditCompose(file).every((f) => f.rule !== "HL014"));
  const strict = auditCompose(file, { strict: true }).filter(
    (f) => f.rule === "HL014",
  );
  // a pulled :latest is HL009's; a build with no image: line names nothing to pin
  assert.deepEqual(strict.map((f) => f.service).sort(), ["app", "worker"]);
  assert.ok(strict.every((f) => f.severity === "low"));
});

test("HL015: pid: host is high, ipc: host is medium, sharing with one container is fine", () => {
  const yaml = `services:
  agent:
    image: monitor:1.2
    restart: unless-stopped
    pid: host
  shm:
    image: app:2.0
    restart: unless-stopped
    ipc: host
  sidecar:
    image: debug:1.0
    restart: unless-stopped
    pid: "service:agent"
    ipc: "service:agent"
`;
  const f = auditCompose(parseCompose(yaml)).filter((x) => x.rule === "HL015");
  assert.deepEqual(
    f.map((x) => [x.service, x.severity]),
    [
      ["agent", "high"],
      ["shm", "medium"],
    ],
  );
});

test("HL016: raw memory devices are high, whole disks medium, GPU and USB nodes clean", () => {
  const yaml = `services:
  mem:
    image: tool:1.0
    restart: unless-stopped
    devices:
      - /dev/mem:/dev/mem
  disk:
    image: backup:2.1
    restart: unless-stopped
    devices:
      - "/dev/sdb:/dev/sdb:r"
      - source: /dev/nvme0n1p2
        target: /dev/data
  media:
    image: jellyfin/jellyfin:10.9.0
    restart: unless-stopped
    devices:
      - /dev/dri:/dev/dri
      - /dev/ttyUSB0
`;
  const f = auditCompose(parseCompose(yaml)).filter((x) => x.rule === "HL016");
  assert.deepEqual(
    f.map((x) => [x.service, x.severity]),
    [
      ["mem", "high"],
      ["disk", "medium"],
      ["disk", "medium"],
    ],
  );
});

test("HL017: userns_mode: host is flagged, anything else is not", () => {
  const yaml = `services:
  app:
    image: app:1.0
    restart: unless-stopped
    userns_mode: host
  other:
    image: app:1.0
    restart: unless-stopped
`;
  const f = auditCompose(parseCompose(yaml)).filter((x) => x.rule === "HL017");
  assert.deepEqual(
    f.map((x) => [x.service, x.severity]),
    [["app", "medium"]],
  );
});

test("HL018 (opt-in): a service without no-new-privileges is flagged only with strict", () => {
  const yaml = `services:
  plain:
    image: app:1.0
  colon:
    image: app:1.0
    security_opt: ["no-new-privileges:true"]
  equals:
    image: app:1.0
    security_opt: ["no-new-privileges=true"]
  bare:
    image: app:1.0
    security_opt: ["no-new-privileges"]
  off:
    image: app:1.0
    security_opt: ["no-new-privileges:false"]
`;
  const file = parseCompose(yaml);
  assert.ok(auditCompose(file).every((f) => f.rule !== "HL018"));
  const strict = auditCompose(file, { strict: true }).filter(
    (f) => f.rule === "HL018",
  );
  assert.deepEqual(strict.map((f) => f.service).sort(), ["off", "plain"]);
  assert.ok(strict.every((f) => f.severity === "low"));
});

test("HL021 (opt-in): a writable root filesystem is flagged only with strict", () => {
  const yaml = `services:
  plain:
    image: app:1.0
  ro:
    image: app:1.0
    read_only: true
    tmpfs: [/tmp]
  rw:
    image: app:1.0
    read_only: false
`;
  const file = parseCompose(yaml);
  assert.ok(auditCompose(file).every((f) => f.rule !== "HL021"));
  const strict = auditCompose(file, { strict: true }).filter(
    (f) => f.rule === "HL021",
  );
  assert.deepEqual(strict.map((f) => f.service).sort(), ["plain", "rw"]);
  assert.ok(strict.every((f) => f.severity === "low"));
  assert.ok(strict.every((f) => /tmpfs/.test(f.fix)));
});

test("HL019: cgroup: host is flagged, private or unset is not", () => {
  const yaml = `services:
  app:
    image: app:1.0
    restart: unless-stopped
    cgroup: host
  quiet:
    image: app:1.0
    restart: unless-stopped
    cgroup: private
  other:
    image: app:1.0
    restart: unless-stopped
`;
  const f = auditCompose(parseCompose(yaml)).filter((x) => x.rule === "HL019");
  assert.deepEqual(
    f.map((x) => [x.service, x.severity]),
    [["app", "medium"]],
  );
});

test("HL022: uts: host is flagged, a hostname of its own or unset is not", () => {
  const yaml = `services:
  app:
    image: app:1.0
    restart: unless-stopped
    uts: host
  named:
    image: app:1.0
    restart: unless-stopped
    hostname: named
  other:
    image: app:1.0
    restart: unless-stopped
`;
  const f = auditCompose(parseCompose(yaml)).filter((x) => x.rule === "HL022");
  assert.deepEqual(
    f.map((x) => [x.service, x.severity]),
    [["app", "low"]],
  );
});

test("HL020: a secret written on the command line is flagged, in every way compose takes a command", () => {
  const yaml = `services:
  cache:
    image: redis:7.4
    command: redis-server --appendonly yes --requirepass hunter2
  runner:
    image: runner:1.0
    entrypoint: ["runner", "--token=abc123"]
  script:
    image: app:1.0
    command: ["sh", "-c", "app --db-password 'correct horse' --port 80"]
`;
  const f = auditCompose(parseCompose(yaml)).filter((x) => x.rule === "HL020");
  assert.deepEqual(
    f.map((x) => [x.service, x.severity, x.message.match(/--[\w-]+/)?.[0]]),
    [
      ["cache", "high", "--requirepass"],
      ["runner", "high", "--token"],
      ["script", "high", "--db-password"],
    ],
  );
  assert.ok(f.every((x) => !/hunter2|abc123|horse/.test(x.message + x.fix)));
});

test("HL020: a secret in a healthcheck's test is flagged too, in both forms compose takes", () => {
  const yaml = `services:
  db:
    image: mariadb:11.4
    healthcheck:
      test: ["CMD", "mysqladmin", "ping", "-h", "localhost", "--password=hunter2"]
  api:
    image: api:1.0
    healthcheck:
      test: curl -fsS http://localhost/health --header x --token abc123
  ok:
    image: app:1.0
    healthcheck:
      test: ["CMD-SHELL", "app check --password \${DB_PASSWORD}"]
`;
  const f = auditCompose(parseCompose(yaml)).filter((x) => x.rule === "HL020");
  assert.deepEqual(
    f.map((x) => [x.service, x.severity, x.message.match(/--[\w-]+/)?.[0]]),
    [
      ["api", "high", "--token"],
      ["db", "high", "--password"],
    ],
  );
  assert.ok(f.every((x) => /healthcheck/.test(x.message)));
  assert.ok(f.every((x) => !/hunter2|abc123/.test(x.message + x.fix)));
});

test("HL020: references, files, switches and a flag with no value aren't secrets", () => {
  const yaml = `services:
  app:
    image: app:1.0
    command:
      - app
      - --password=\${DB_PASSWORD}
      - --token
      - $$TOKEN
      - --private-key=/run/secrets/key
      - --password-file=/run/secrets/db
      - --use-token=true
      - --secret
      - --verbose
      - --password
`;
  const f = auditCompose(parseCompose(yaml)).filter((x) => x.rule === "HL020");
  assert.deepEqual(f, []);
});

test("HL003: a password written inside a connection URL is flagged, whatever the variable is called", () => {
  const yaml = `services:
  app:
    image: app:1.0
    environment:
      DATABASE_URL: postgres://app:hunter2@db:5432/app
      CACHE: redis://:abc123@cache:6379/0
  worker:
    image: worker:1.0
    environment:
      - BROKER=amqp://guest:guest@queue//
  ok:
    image: app:1.0
    environment:
      DATABASE_URL: postgres://app:\${DB_PASSWORD}@db/app
      QUEUE_URL: amqp://app:$QUEUE_PASSWORD@queue/
      REGISTRY: https://app@registry.example.com/v2
      WITH_PORT: http://web:8080/path@v2
      PLAIN: https://example.com/a:b@c
`;
  const f = auditCompose(parseCompose(yaml)).filter((x) => x.rule === "HL003");
  assert.deepEqual(
    f.map((x) => [x.service, x.severity, x.message]),
    [
      [
        "app",
        "high",
        "Hardcoded secret in environment: DATABASE_URL (a password inside the URL)",
      ],
      [
        "app",
        "high",
        "Hardcoded secret in environment: CACHE (a password inside the URL)",
      ],
      [
        "worker",
        "high",
        "Hardcoded secret in environment: BROKER (a password inside the URL)",
      ],
    ],
  );
  assert.ok(f.every((x) => !/hunter2|abc123|guest/.test(x.message + x.fix)));
});

test("HL003: a URL in a variable already named as a secret is one finding, not two", () => {
  const yaml = `services:
  app:
    image: app:1.0
    environment:
      DB_PASSWORD: postgres://app:hunter2@db/app
`;
  const f = auditCompose(parseCompose(yaml)).filter((x) => x.rule === "HL003");
  assert.deepEqual(
    f.map((x) => x.message),
    ["Hardcoded secret in environment: DB_PASSWORD"],
  );
});

test("HL003: Tailscale's auth key, a passphrase and Rails' SECRET_KEY_BASE are secrets too", () => {
  const yaml = `services:
  tailscale:
    image: tailscale/tailscale:v1.90.6
    environment:
      - TS_AUTHKEY=example-auth-key-not-real
  borgmatic:
    image: ghcr.io/borgmatic-collective/borgmatic:2.0.7
    environment:
      BORG_PASSPHRASE: correct-horse-battery
  mastodon:
    image: ghcr.io/mastodon/mastodon:v4.4.3
    environment:
      SECRET_KEY_BASE: 0f8e2c9b7a6d5e4f3a2b1c0d
  ok:
    image: app:1.0
    environment:
      TS_AUTHKEY: \${TS_AUTHKEY}
      BORG_PASSPHRASE_FD: "3"
      BORG_PASSCOMMAND: cat /run/secrets/borg
      SECRET_KEY_BASE: \${SECRET_KEY_BASE}
`;
  const f = auditCompose(parseCompose(yaml)).filter((x) => x.rule === "HL003");
  assert.deepEqual(
    f.map((x) => [x.service, x.message]),
    [
      ["borgmatic", "Hardcoded secret in environment: BORG_PASSPHRASE"],
      ["mastodon", "Hardcoded secret in environment: SECRET_KEY_BASE"],
      ["tailscale", "Hardcoded secret in environment: TS_AUTHKEY"],
    ],
  );
});

test("HL002: the rootful Podman and the containerd sockets are root on the host too", () => {
  const yaml = `services:
  a:
    image: quay.io/podman/stable:v5.3
    volumes:
      - /run/podman/podman.sock:/run/podman/podman.sock
  b:
    image: ghcr.io/example/agent:1.0
    volumes:
      - /var/run/containerd/containerd.sock:/run/containerd/containerd.sock
  c:
    image: ghcr.io/example/agent:1.0
    volumes:
      - type: bind
        source: /run/containerd/
        target: /run/containerd
  d:
    image: nginx:1.27
    volumes:
      - /run/user/1000/podman/podman.sock:/var/run/docker.sock
      - /run/containerd-config:/etc/app
`;
  const found = auditCompose(parseCompose(yaml));
  assert.deepEqual(
    found.filter((f) => f.rule === "HL002").map((f) => [f.service, f.message]),
    [
      ["a", "Mounts the Podman socket (equivalent to root on the host)"],
      ["b", "Mounts the containerd socket (equivalent to root on the host)"],
      [
        "c",
        "Mounts /run/containerd/, which holds the containerd socket (equivalent to root on the host)",
      ],
    ],
  );
});

test("HL008: a deploy restart_policy with condition: none is no restart policy, even beside restart:", () => {
  const yaml = `services:
  a:
    image: app:1.0
    restart: unless-stopped
    deploy:
      restart_policy:
        condition: none
  b:
    image: app:1.0
    deploy:
      restart_policy:
        condition: on-failure
`;
  const f = auditCompose(parseCompose(yaml)).filter((x) => x.rule === "HL008");
  assert.deepEqual(
    f.map((x) => x.service),
    ["a"],
  );
  assert.match(f[0].fix, /condition: any/);
});

test("HL003 and HL020: a secret written as a variable's default is flagged, an empty or nested default isn't", () => {
  const yaml = `services:
  db:
    image: postgres:17.2
    environment:
      POSTGRES_PASSWORD: \${POSTGRES_PASSWORD:-changeme}
  app:
    image: app:1.0
    environment:
      - DATABASE_URL=postgres://\${DB_USER:-app}:\${DB_PASSWORD-changeme}@db/app
  cache:
    image: redis:7.4
    command: redis-server --requirepass \${REDIS_PASSWORD:-changeme}
    healthcheck:
      test: ["CMD", "redis-cli", "--password=\${REDIS_PASSWORD:-changeme}", "ping"]
  ok:
    image: app:1.0
    command: app --token \${TOKEN:-} serve
    environment:
      DB_PASSWORD: \${DB_PASSWORD:-}
      API_KEY: \${API_KEY:?set it}
      ADMIN_PASSWORD: \${ADMIN_PASSWORD:-\${DB_PASSWORD}}
      DATABASE_URL: postgres://\${DB_USER:-app}:\${DB_PASSWORD}@db/app
`;
  const f = auditCompose(parseCompose(yaml)).filter(
    (x) => x.rule === "HL003" || x.rule === "HL020",
  );
  assert.deepEqual(
    f.map((x) => [x.service, x.rule]),
    [
      ["app", "HL003"],
      ["cache", "HL020"],
      ["cache", "HL020"],
      ["db", "HL003"],
    ],
  );
});

test("HL003: a database image's password switches aren't secrets, but allowing no password is flagged", () => {
  const yaml = `services:
  on:
    image: bitnami/mariadb:11.4
    environment:
      ALLOW_EMPTY_PASSWORD: "yes"
  off:
    image: bitnami/mariadb:11.4
    environment:
      ALLOW_EMPTY_PASSWORD: "no"
  db:
    image: mariadb:11.4
    environment:
      MYSQL_ALLOW_EMPTY_PASSWORD: "no"
      MARIADB_ALLOW_EMPTY_ROOT_PASSWORD: "1"
      MYSQL_RANDOM_ROOT_PASSWORD: "yes"
      MYSQL_ROOT_PASSWORD: "yes"
`;
  const f = auditCompose(parseCompose(yaml)).filter((x) => x.rule === "HL003");
  assert.deepEqual(f.map((x) => `${x.service}: ${x.message}`).sort(), [
    "db: Allows an empty database password: MARIADB_ALLOW_EMPTY_ROOT_PASSWORD",
    "db: Allows an empty database password: MYSQL_ALLOW_EMPTY_PASSWORD",
    "db: Hardcoded secret in environment: MYSQL_ROOT_PASSWORD",
    "on: Allows an empty database password: ALLOW_EMPTY_PASSWORD",
  ]);
});
