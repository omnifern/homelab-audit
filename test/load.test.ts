import { test } from "node:test";
import assert from "node:assert/strict";
import { parseCompose, uncheckedDocuments } from "../src/load.ts";

test("normalizes the port short, long, and numeric forms", () => {
  const ports = parseCompose(`
services:
  a:
    ports:
      - "8080:80"
      - "127.0.0.1:9090:90"
      - "70"
      - 71
      - target: 100
        published: 8100
        host_ip: 0.0.0.0
`).services[0].ports;
  assert.equal(ports[0].hostIp, undefined);
  assert.equal(ports[0].containerPort, 80);
  assert.equal(ports[1].hostIp, "127.0.0.1");
  assert.equal(ports[1].containerPort, 90);
  assert.equal(ports[2].containerPort, 70);
  assert.equal(ports[3].containerPort, 71);
  assert.equal(ports[4].hostIp, "0.0.0.0");
  assert.equal(ports[4].containerPort, 100);
});

test("reads an IPv6 host_ip written without brackets", () => {
  const ports = parseCompose(`
services:
  a:
    ports:
      - "::1:6000:6000"
      - ":::5432:5432"
      - "[::1]:6001:6001"
`).services[0].ports;
  assert.equal(ports[0].hostIp, "::1");
  assert.equal(ports[0].containerPort, 6000);
  assert.equal(ports[1].hostIp, "::");
  assert.equal(ports[1].containerPort, 5432);
  assert.equal(ports[2].hostIp, "::1");
  assert.equal(ports[2].containerPort, 6001);
});

test("reads a port whose parts Compose fills in from variables", () => {
  const ports = parseCompose(`
services:
  a:
    ports:
      - "\${DB_PORT:-5432}:5432"
      - "127.0.0.1:\${PORT:-8080}:80"
      - "\${BIND_IP:-127.0.0.1}:\${PORT:-8081}:81"
`).services[0].ports;
  assert.equal(ports[0].hostIp, undefined);
  assert.equal(ports[0].containerPort, 5432);
  assert.equal(ports[1].hostIp, "127.0.0.1");
  assert.equal(ports[1].containerPort, 80);
  assert.equal(ports[2].hostIp, "127.0.0.1");
  assert.equal(ports[2].containerPort, 81);
});

test("reads a port's address and container port from their variables' defaults", () => {
  const ports = parseCompose(`
services:
  a:
    ports:
      - "\${BIND_IP:-0.0.0.0}:5432:5432"
      - "5432:\${PG_PORT:-5432}"
      - "\${BIND_IP}:5432:5432"
      - target: \${PG_PORT:-5432}
        published: 5432
        host_ip: \${BIND_IP:-127.0.0.1}
`).services[0].ports;
  assert.equal(ports[0].hostIp, "0.0.0.0");
  assert.equal(ports[1].containerPort, 5432);
  // no default: what it will be isn't in the file
  assert.equal(ports[2].hostIp, "${BIND_IP}");
  assert.equal(ports[3].containerPort, 5432);
  assert.equal(ports[3].hostIp, "127.0.0.1");
});

test("normalizes environment as both map and list", () => {
  const map = parseCompose(`
services:
  a:
    environment:
      FOO: bar
      NUM: 5
      EMPTY:
`).services[0].env;
  assert.deepEqual(
    map.find((e) => e.key === "FOO"),
    { key: "FOO", value: "bar" },
  );
  assert.equal(map.find((e) => e.key === "NUM")?.value, "5");
  assert.equal(map.find((e) => e.key === "EMPTY")?.value, undefined);

  const list = parseCompose(`
services:
  a:
    environment:
      - FOO=bar
      - BARE
`).services[0].env;
  assert.deepEqual(list[0], { key: "FOO", value: "bar" });
  assert.deepEqual(list[1], { key: "BARE" });
});

test("normalizes volumes and the read-only flag", () => {
  const volumes = parseCompose(`
services:
  a:
    volumes:
      - ./data:/data
      - /etc/localtime:/etc/localtime:ro
      - named:/var/lib
      - type: bind
        source: /srv
        target: /srv
        read_only: true
`).services[0].volumes;
  assert.deepEqual(volumes[0], {
    raw: "./data:/data",
    source: "./data",
    target: "/data",
    readOnly: false,
  });
  assert.equal(volumes[1].readOnly, true);
  assert.equal(volumes[2].source, "named");
  assert.equal(volumes[3].source, "/srv");
  assert.equal(volumes[3].readOnly, true);
});

test("reads a volume whose host path is a variable with a default", () => {
  const volumes = parseCompose(`
services:
  a:
    volumes:
      - \${DOCKER_SOCK:-/var/run/docker.sock}:/var/run/docker.sock:ro
      - \${DATA_DIR-/srv/data}/app:/data
      - \${CONFIG_DIR}:/config:ro
      - type: bind
        source: \${ETC_DIR:-/etc}
        target: /host/etc
`).services[0].volumes;
  assert.deepEqual(volumes[0], {
    raw: "${DOCKER_SOCK:-/var/run/docker.sock}:/var/run/docker.sock:ro",
    source: "/var/run/docker.sock",
    target: "/var/run/docker.sock",
    readOnly: true,
  });
  assert.equal(volumes[1].source, "/srv/data/app");
  assert.equal(volumes[1].target, "/data");
  assert.equal(volumes[2].source, "${CONFIG_DIR}");
  assert.equal(volumes[2].readOnly, true);
  assert.equal(volumes[3].source, "/etc");
});

test("detects a restart policy from the deploy block", () => {
  const service = parseCompose(`
services:
  a:
    deploy:
      restart_policy:
        condition: on-failure
`).services[0];
  assert.equal(service.hasRestartPolicy, true);
});

test("a deploy restart_policy decides over restart:, and condition: none never restarts", () => {
  const [none, overridden, any] = parseCompose(`
services:
  a:
    deploy:
      restart_policy:
        condition: none
  b:
    restart: unless-stopped
    deploy:
      restart_policy:
        condition: none
  c:
    restart: "no"
    deploy:
      restart_policy:
        condition: any
`).services;
  assert.equal(none.hasRestartPolicy, false);
  assert.equal(overridden.hasRestartPolicy, false);
  assert.equal(any.hasRestartPolicy, true);
});

test("treats restart: no as having no policy", () => {
  const service = parseCompose(`
services:
  a:
    restart: "no"
`).services[0];
  assert.equal(service.hasRestartPolicy, false);
});

test("reads settings a service takes from an anchor with a << merge key", () => {
  const [db, cache] = parseCompose(`
x-defaults: &defaults
  privileged: true
  restart: unless-stopped
x-ports: &ports
  ports:
    - "5432:5432"
services:
  db:
    <<: [*defaults, *ports]
    image: postgres:16
  cache:
    <<: *defaults
    privileged: false
`).services;
  assert.equal(db.privileged, true);
  assert.equal(db.restart, "unless-stopped");
  assert.equal(db.ports[0].containerPort, 5432);
  assert.equal(db.image, "postgres:16");
  assert.equal(cache.privileged, false);
  assert.equal(cache.hasRestartPolicy, true);
});

test("refuses YAML it can't read instead of auditing what's left of it", () => {
  // The unclosed quote swallows the lines after it, `privileged: true` included.
  const unclosed = `
services:
  web:
    image: "nginx:1.27
    restart: always
    privileged: true
`;
  assert.throws(() => parseCompose(unclosed), /Missing closing "quote/);
  const twice = `
services:
  web:
    privileged: true
    privileged: false
`;
  assert.throws(() => parseCompose(twice), /Map keys must be unique/);
});

test("still reads Compose's own tags and a file of several documents", () => {
  const file = parseCompose(`
services:
  web:
    image: nginx:1.27
    ports: !reset []
    volumes: !override
      - /:/host
---
services: {}
`);
  assert.equal(file.services[0].volumes[0].source, "/");
});

test("counts the documents after the first that hold something", () => {
  const one = "services:\n  web:\n    image: nginx:1.27\n";
  assert.equal(uncheckedDocuments(one), 0);
  assert.equal(uncheckedDocuments("---\n" + one), 0);
  assert.equal(uncheckedDocuments(one + "---\n"), 0);
  assert.equal(uncheckedDocuments(one + "---\n# nothing\n"), 0);
  assert.equal(uncheckedDocuments(one + "---\n" + one), 1);
});
