import type { Finding, Rule } from "./types.ts";

const SENSITIVE_PORTS = new Map<number, string>([
  [1433, "SQL Server"],
  [2375, "Docker API"],
  [2376, "Docker API"],
  [3306, "MySQL"],
  [5432, "PostgreSQL"],
  [5672, "RabbitMQ"],
  [5984, "CouchDB"],
  [6379, "Redis"],
  [9200, "Elasticsearch"],
  [11211, "Memcached"],
  [15672, "RabbitMQ management"],
  [27017, "MongoDB"],
]);

const WILDCARD_IPS = new Set(["", "0.0.0.0", "::", "::0", "0.0.0.0/0"]);

// TS_AUTHKEY is Tailscale's, *_PASSPHRASE unlocks an encrypted repo (BORG_PASSPHRASE), SECRET_KEY_BASE signs Rails sessions.
const SECRET_KEY =
  /(pass(word|wd|phrase)?|secret|token|authkey|api[_-]?key|access[_-]?key|private[_-]?key|_key|secret_key_base)$/i;

// Switches the database images read, not passwords: MYSQL_RANDOM_ROOT_PASSWORD=yes has the image make one up, and
// ALLOW_EMPTY_PASSWORD=yes lets it start with none. Bitnami's images read yes or no there; the official ones'
// MYSQL_ALLOW_EMPTY_PASSWORD and MARIADB_ALLOW_EMPTY_ROOT_PASSWORD are on with any value, "no" included.
const RANDOM_PASSWORD = /(^|_)RANDOM(_ROOT)?_PASSWORD$/i;
const EMPTY_PASSWORD = /(^|_)ALLOW_EMPTY(_ROOT)?_PASSWORD$/i;
const SWITCHED_OFF = /^\s*(no|false|0)\s*$/i;

// Docker takes a capability with or without its CAP_ prefix: CAP_SYS_ADMIN is SYS_ADMIN.
const DANGEROUS_CAPS =
  /^(CAP_)?(SYS_ADMIN|NET_ADMIN|ALL|SYS_PTRACE|SYS_MODULE)$/i;
const HIGH_CAPS = /^(CAP_)?(SYS_ADMIN|ALL|SYS_MODULE)$/i;

const SENSITIVE_ROOTS = ["/etc", "/root", "/var/run", "/proc", "/sys", "/boot"];
const BENIGN_MOUNTS = new Set(["/etc/localtime", "/etc/timezone"]);

// A container runtime's API socket, and the directory that holds it. Each is root on the host: whoever can talk to
// it can start a privileged container. The rootful Podman socket and containerd's are the same hand-over as
// Docker's; a rootless Podman socket (/run/user/<uid>/podman) carries only that user's rights, so it isn't here.
// /var/run is a symlink to /run on current distros, so both spellings are the same socket.
const RUNTIME_SOCKETS: ReadonlyArray<{
  runtime: string;
  socket: string;
  dir: string;
}> = [
  { runtime: "Docker", socket: "/run/docker.sock", dir: "/run" },
  { runtime: "Podman", socket: "/run/podman/podman.sock", dir: "/run/podman" },
  {
    runtime: "containerd",
    socket: "/run/containerd/containerd.sock",
    dir: "/run/containerd",
  },
];

const withoutTrailingSlash = (path: string): string =>
  path.length > 1 ? path.replace(/\/+$/, "") : path;

const underRun = (path: string): string =>
  path === "/var/run" || path.startsWith("/var/run/")
    ? path.slice("/var".length)
    : path;

// Mounting the directory hands over the socket inside it, `:ro` or not: cAdvisor's documented `/var/run:/var/run:ro`.
function runtimeSocketMount(
  source: string,
): { kind: "socket" | "dir"; runtime: string } | undefined {
  const path = underRun(withoutTrailingSlash(source));
  for (const r of RUNTIME_SOCKETS) {
    if (path === r.socket) return { kind: "socket", runtime: r.runtime };
    if (path === r.dir) return { kind: "dir", runtime: r.runtime };
  }
  return undefined;
}

const isWildcard = (hostIp: string | undefined): boolean =>
  hostIp === undefined || WILDCARD_IPS.has(hostIp);

const isLiteralSecret = (value: string | undefined): boolean =>
  value !== undefined &&
  value.trim() !== "" &&
  !value.includes("${") &&
  !/^\$[A-Za-z]/.test(value);

// A connection string carries its password inline whatever the variable is called:
// DATABASE_URL=postgres://app:hunter2@db/app, REDIS_URL=redis://:hunter2@cache:6379.
const URL_PASSWORD = /^[a-z][a-z0-9+.-]*:\/\/[^\s:@/]*:([^\s@/]+)@/i;

const hasUrlPassword = (value: string | undefined): boolean =>
  isLiteralSecret(value?.trim().match(URL_PASSWORD)?.[1]);

const SECRET_FLAG =
  /^--?([\w.-]*(pass(word|wd)?|secret|token|api[_-]?key|access[_-]?key|private[_-]?key)|requirepass|masterauth)$/i;

// A path (`--private-key /run/secrets/key`), a switch (`--use-token true`) or anything the shell or Compose fills in
// isn't a secret written down.
const isWrittenSecret = (value: string | undefined): boolean =>
  value !== undefined &&
  value !== "" &&
  !/^(-|\.{0,2}\/|true$|false$)/i.test(value) &&
  !value.includes("$");

/** The flags whose secret is written out, as `--flag value` or `--flag=value`. */
function secretFlags(args: string[]): string[] {
  return args.flatMap((arg, i) => {
    const eq = arg.indexOf("=");
    const flag = eq === -1 ? arg : arg.slice(0, eq);
    const value = eq === -1 ? args[i + 1] : arg.slice(eq + 1);
    return SECRET_FLAG.test(flag) && isWrittenSecret(value) ? [flag] : [];
  });
}

function imageTag(image: string): string | undefined {
  if (image.includes("@")) return "digest";
  const lastSlash = image.lastIndexOf("/");
  const lastColon = image.lastIndexOf(":");
  return lastColon > lastSlash ? image.slice(lastColon + 1) : undefined;
}

export const rules: Rule[] = [
  {
    id: "HL001",
    check: (s): Finding[] =>
      s.privileged
        ? [
            {
              rule: "HL001",
              severity: "high",
              service: s.name,
              message: "Runs in privileged mode (full access to host devices)",
              fix: "Remove `privileged: true`; grant only the specific `cap_add` it needs",
            },
          ]
        : [],
  },
  {
    id: "HL002",
    check: (s): Finding[] =>
      s.volumes.flatMap((v): Finding[] => {
        const source = v.source;
        const mount =
          source === undefined ? undefined : runtimeSocketMount(source);
        if (mount === undefined) return [];
        return [
          mount.kind === "socket"
            ? {
                rule: "HL002",
                severity: "high",
                service: s.name,
                message: `Mounts the ${mount.runtime} socket (equivalent to root on the host)`,
                fix: `Avoid mounting the ${mount.runtime} socket; if a tool truly needs it, front it with a least-privilege socket proxy`,
              }
            : {
                rule: "HL002",
                severity: "high",
                service: s.name,
                message: `Mounts ${source}, which holds the ${mount.runtime} socket (equivalent to root on the host)`,
                fix: "Mount only the file or subdirectory it needs; if it truly needs the socket, front it with a least-privilege socket proxy",
              },
        ];
      }),
  },
  {
    id: "HL003",
    check: (s): Finding[] =>
      s.env.flatMap((e): Finding[] => {
        if (RANDOM_PASSWORD.test(e.key)) return [];
        if (EMPTY_PASSWORD.test(e.key))
          return !isLiteralSecret(e.value) ||
            (/^ALLOW/i.test(e.key) && SWITCHED_OFF.test(e.value ?? ""))
            ? []
            : [
                {
                  rule: "HL003",
                  severity: "high",
                  service: s.name,
                  message: `Allows an empty database password: ${e.key}`,
                  fix: "Remove it and set the password from a `${VAR}` reference or a Docker secret",
                },
              ];
        const named =
          SECRET_KEY.test(e.key) &&
          !/public/i.test(e.key) &&
          isLiteralSecret(e.value);
        if (named)
          return [
            {
              rule: "HL003",
              severity: "high",
              service: s.name,
              message: `Hardcoded secret in environment: ${e.key}`,
              fix: "Move it to a git-ignored `.env` file, Docker secrets, or a `${VAR}` reference from the host env",
            },
          ];
        if (hasUrlPassword(e.value))
          return [
            {
              rule: "HL003",
              severity: "high",
              service: s.name,
              message: `Hardcoded secret in environment: ${e.key} (a password inside the URL)`,
              fix: "Put a `${VAR}` reference where the password is (`postgres://app:${DB_PASSWORD}@db/app`) and set it in a git-ignored `.env` file",
            },
          ];
        return [];
      }),
  },
  {
    id: "HL004",
    check: (s): Finding[] =>
      s.capAdd
        .filter((c) => DANGEROUS_CAPS.test(c))
        .map((c): Finding => ({
          rule: "HL004",
          severity: HIGH_CAPS.test(c) ? "high" : "medium",
          service: s.name,
          message: `Adds dangerous capability: ${c}`,
          fix: "Drop it unless required; prefer the narrowest capability that works",
        })),
  },
  {
    id: "HL005",
    check: (s): Finding[] =>
      s.ports
        .filter((p) => isWildcard(p.hostIp))
        .map((p): Finding => {
          const datastore =
            p.containerPort !== undefined
              ? SENSITIVE_PORTS.get(p.containerPort)
              : undefined;
          const label =
            p.containerPort !== undefined
              ? `port ${p.containerPort}`
              : `port ${p.raw}`;
          const bind = p.containerPort ?? "PORT";
          return {
            rule: "HL005",
            severity: datastore ? "high" : "medium",
            service: s.name,
            message: datastore
              ? `${datastore} ${label} is published to all interfaces (0.0.0.0)`
              : `Published ${label} is bound to all interfaces (0.0.0.0)`,
            fix: `Bind to a specific host, e.g. "127.0.0.1:${bind}:${bind}", or put it behind a reverse proxy`,
          };
        }),
  },
  {
    id: "HL006",
    check: (s): Finding[] =>
      s.networkMode === "host"
        ? [
            {
              rule: "HL006",
              severity: "medium",
              service: s.name,
              message:
                "Uses host network mode (no network isolation from the host)",
              fix: "Use a bridge network and publish only the ports you need",
            },
          ]
        : [],
  },
  {
    // pid: host lets the container see every process on the host and, as root, signal or ptrace them;
    // ipc: host shares the host's shared memory and semaphores. "service:x" / "container:x" share with one container.
    id: "HL015",
    check: (s): Finding[] => [
      ...(s.pidMode === "host"
        ? [
            {
              rule: "HL015",
              severity: "high" as const,
              service: s.name,
              message:
                "Shares the host's process namespace (`pid: host`): it can see and signal every process on the host",
              fix: 'Remove `pid: host`; to watch another container, use `pid: "service:<name>"` instead',
            },
          ]
        : []),
      ...(s.ipcMode === "host"
        ? [
            {
              rule: "HL015",
              severity: "medium" as const,
              service: s.name,
              message:
                "Shares the host's IPC namespace (`ipc: host`): host shared memory and semaphores are readable",
              fix: 'Remove `ipc: host`, or share with one container (`ipc: "service:<name>"`)',
            },
          ]
        : []),
    ],
  },
  {
    // /dev/mem, /dev/kmem and /dev/port are raw host memory and I/O ports; a whole disk or partition lets the
    // container read every file on it regardless of permissions. GPU and USB nodes (/dev/dri, /dev/ttyUSB0) are fine.
    id: "HL016",
    check: (s): Finding[] =>
      s.devices.flatMap((d): Finding[] => {
        if (/^\/dev\/(?:mem|kmem|port)$/.test(d))
          return [
            {
              rule: "HL016",
              severity: "high",
              service: s.name,
              message: `Passes the host's raw memory device into the container: ${d}`,
              fix: `Remove ${d} from devices:; nothing in a container should need it`,
            },
          ];
        if (
          /^\/dev\/(?:sd[a-z]+\d*|hd[a-z]+\d*|vd[a-z]+\d*|xvd[a-z]+\d*|nvme\d+n\d+(?:p\d+)?|mmcblk\d+(?:p\d+)?|disk\/.+)$/.test(
            d,
          )
        )
          return [
            {
              rule: "HL016",
              severity: "medium",
              service: s.name,
              message: `Passes a raw host disk into the container: ${d} (every file on it is readable)`,
              fix: "Mount the directory it needs as a volume instead of the whole device",
            },
          ];
        return [];
      }),
  },
  {
    // On a daemon set up with userns-remap, the container's root is an unprivileged host user; userns_mode: host
    // opts this one service out, so its root is the host's root again (and a breakout lands as root).
    id: "HL017",
    check: (s): Finding[] =>
      s.usernsMode === "host"
        ? [
            {
              rule: "HL017",
              severity: "medium",
              service: s.name,
              message:
                "Opts out of user-namespace remapping (`userns_mode: host`): root in the container is root on the host",
              fix: "Remove `userns_mode: host` so the daemon's userns-remap applies to this service too",
            },
          ]
        : [],
  },
  {
    // Arguments also show up in `docker ps` and in the host's process list, which environment values don't.
    id: "HL020",
    // A healthcheck's test runs the same way, every interval, and `docker inspect` prints it.
    check: (s): Finding[] =>
      [
        ...secretFlags(s.args).map((flag) => ({
          flag,
          where: "on the command line",
        })),
        ...secretFlags(s.healthcheckArgs).map((flag) => ({
          flag,
          where: "in its healthcheck",
        })),
      ].map(({ flag, where }): Finding => ({
        rule: "HL020",
        severity: "high",
        service: s.name,
        message: `Hardcoded secret ${where}: ${flag} (anyone who can run \`ps\` on the host can read it)`,
        fix: "Use the image's config file or `_FILE` option with Docker secrets; a `${VAR}` reference at least keeps it out of this file",
      })),
  },
  {
    // cgroup: host shows the container the host's whole cgroup tree: every service's limits and usage, and, with
    // write access to /sys/fs/cgroup, a way to change them.
    id: "HL019",
    check: (s): Finding[] =>
      s.cgroupMode === "host"
        ? [
            {
              rule: "HL019",
              severity: "medium",
              service: s.name,
              message:
                "Shares the host's cgroup namespace (`cgroup: host`): it sees every container's limits and usage",
              fix: "Remove `cgroup: host`; the default (`private`) is what almost every service needs",
            },
          ]
        : [],
  },
  {
    // With CAP_SYS_ADMIN (HL004) the container can rename the host itself, which breaks
    // whatever on the LAN or in monitoring knows the machine by that name.
    id: "HL022",
    check: (s): Finding[] =>
      s.utsMode === "host"
        ? [
            {
              rule: "HL022",
              severity: "low",
              service: s.name,
              message:
                "Shares the host's hostname namespace (`uts: host`): it sees, and with CAP_SYS_ADMIN can change, the host's name",
              fix: "Remove `uts: host`; set `hostname:` if the service only needs a fixed name of its own",
            },
          ]
        : [],
  },
  {
    id: "HL007",
    check: (s): Finding[] =>
      s.volumes.flatMap((v): Finding[] => {
        const source = v.source;
        if (!source || !source.startsWith("/")) return [];
        if (runtimeSocketMount(source)) return [];
        if (source === "/")
          return [
            {
              rule: "HL007",
              severity: "high",
              service: s.name,
              message: `Mounts the entire host filesystem at ${v.target ?? "/"}`,
              fix: "Mount only the specific directory the service needs",
            },
          ];
        if (BENIGN_MOUNTS.has(source)) return [];
        const hit = SENSITIVE_ROOTS.find(
          (r) => source === r || source.startsWith(`${r}/`),
        );
        if (hit && !v.readOnly)
          return [
            {
              rule: "HL007",
              severity: "medium",
              service: s.name,
              message: `Writable mount of sensitive host path: ${source}`,
              fix: "Mount it read-only (`:ro`) or scope it to a subdirectory the service owns",
            },
          ];
        return [];
      }),
  },
  {
    id: "HL008",
    check: (s): Finding[] =>
      s.hasRestartPolicy
        ? []
        : [
            {
              rule: "HL008",
              severity: "low",
              service: s.name,
              message:
                "No restart policy (won't come back after a crash or host reboot)",
              fix: "Add `restart: unless-stopped`; a `deploy.restart_policy` overrides it, so give that `condition: any` instead",
            },
          ],
  },
  {
    id: "HL009",
    check: (s): Finding[] => {
      if (s.buildsLocally || !s.image) return [];
      const tag = imageTag(s.image);
      if (tag === undefined)
        return [
          {
            rule: "HL009",
            severity: "low",
            service: s.name,
            message: `Image is untagged (implicitly :latest): ${s.image}`,
            fix: "Pin a specific version tag for reproducible deploys",
          },
        ];
      if (tag === "latest")
        return [
          {
            rule: "HL009",
            severity: "low",
            service: s.name,
            message: `Image uses the :latest tag: ${s.image}`,
            fix: "Pin a specific version tag so updates are intentional",
          },
        ];
      return [];
    },
  },
  {
    id: "HL010",
    optIn: true,
    check: (s): Finding[] =>
      s.hasHealthcheck
        ? []
        : [
            {
              rule: "HL010",
              severity: "low",
              service: s.name,
              message:
                "No healthcheck in the compose file (the image may define one)",
              fix: "Add a `healthcheck:` so Docker knows when it is actually ready, not just running",
            },
          ],
  },
  {
    id: "HL011",
    optIn: true,
    check: (s): Finding[] =>
      s.hasMemoryLimit
        ? []
        : [
            {
              rule: "HL011",
              severity: "low",
              service: s.name,
              message:
                "No memory limit (a leak can take the whole host's memory)",
              fix: "Set `mem_limit:` (or `deploy.resources.limits.memory`) to what it needs plus headroom",
            },
          ],
  },
  {
    // systempaths=unconfined drops the runtime's masks over /proc/kcore, /proc/keys and /sys/firmware, and makes
    // /proc/sys writable: host kernel memory and settings a container otherwise can't reach.
    id: "HL012",
    check: (s): Finding[] =>
      s.securityOpt
        .filter((o) =>
          /^(seccomp|apparmor|systempaths)\s*[:=]\s*unconfined$|^label\s*[:=]\s*disable$/i.test(
            o.trim(),
          ),
        )
        .map((o) => ({
          rule: "HL012",
          severity: "medium",
          service: s.name,
          message: `\`security_opt: ${o.trim()}\` turns off a kernel guard the container runtime applies by default`,
          fix: "Remove it; if one syscall or path is the problem, allow just that with a custom profile",
        })),
  },
  {
    id: "HL013",
    optIn: true,
    check: (s): Finding[] =>
      s.hasCpuLimit
        ? []
        : [
            {
              rule: "HL013",
              severity: "low",
              service: s.name,
              message:
                "No CPU limit (a runaway loop can starve everything else on the host)",
              fix: "Set `cpus:` (or `deploy.resources.limits.cpus`), e.g. `cpus: 1.5`",
            },
          ],
  },
  {
    // Without no-new-privileges a setuid binary in the image (su, sudo, ping on old images) can still raise the
    // process's privileges; with it, exec can never gain more than the process started with. Fires on most compose
    // files, so it is opt-in like HL010/HL011/HL013.
    id: "HL018",
    optIn: true,
    check: (s): Finding[] =>
      s.securityOpt.some((o) =>
        /^no-new-privileges(?:\s*[:=]\s*true)?$/i.test(o.trim()),
      )
        ? []
        : [
            {
              rule: "HL018",
              severity: "low",
              service: s.name,
              message:
                "Processes can gain privileges through setuid binaries (no `no-new-privileges:true`)",
              fix: 'Add `security_opt: ["no-new-privileges:true"]`',
            },
          ],
  },
  {
    // A writable root filesystem lets anything that gets code execution drop tools or rewrite the app in place,
    // and survive a restart. Most images write somewhere (/tmp, a cache), so it fires on most services: opt-in.
    id: "HL021",
    optIn: true,
    check: (s): Finding[] =>
      s.readOnlyRootfs
        ? []
        : [
            {
              rule: "HL021",
              severity: "low",
              service: s.name,
              message:
                "Root filesystem is writable (no `read_only: true`): an intruder can change the app in place",
              fix: "Add `read_only: true` and give the paths it writes a `tmpfs:` (e.g. `/tmp`) or a volume",
            },
          ],
  },
  {
    id: "HL014",
    optIn: true,
    check: (s): Finding[] => {
      if (!s.buildsLocally || !s.image) return [];
      const tag = imageTag(s.image);
      if (tag !== undefined && tag !== "latest") return [];
      return [
        {
          rule: "HL014",
          severity: "low",
          service: s.name,
          message: `Built locally and tagged ${tag === undefined ? "with no tag (implicitly :latest)" : ":latest"}: ${s.image}`,
          fix: "Tag each build with a version (`image: myapp:1.4.2`) so you can roll back to the last good one",
        },
      ];
    },
  },
];
