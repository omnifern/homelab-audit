import { readFileSync } from "node:fs";
import { isMap, isScalar, parseAllDocuments, parseDocument } from "yaml";
import type { ComposeFile, EnvVar, Port, Service, Volume } from "./types.ts";

export function loadCompose(path: string): ComposeFile {
  return parseCompose(readFileSync(path, "utf8"), path);
}

export function parseCompose(text: string, path = "compose"): ComposeFile {
  // Compose files share settings through `<<: *anchor`, a YAML 1.1 merge key the yaml package leaves off by default.
  const document = parseDocument(text, { merge: true });
  // parseDocument collects syntax errors instead of throwing, and toJS() then drops whatever it couldn't read, so a
  // broken file would audit as clean. Several documents in one file are valid Compose, not a syntax error.
  const broken = document.errors.find((e) => e.code !== "MULTIPLE_DOCS");
  if (broken) throw broken;
  const doc = document.toJS() as unknown;
  const services: Service[] = [];
  const raw = isObject(doc) ? doc.services : undefined;
  const ignores = ignoreComments(text, document);
  if (isObject(raw)) {
    for (const [name, value] of Object.entries(raw)) {
      services.push({
        ...normalizeService(name, isObject(value) ? value : {}),
        ignore: ignores.get(name) ?? [],
      });
    }
  }
  return { path, services };
}

// How many documents after the first hold anything. Compose merges them into the first; only the first is audited.
export function uncheckedDocuments(text: string): number {
  return parseAllDocuments(text, { merge: true })
    .slice(1)
    .filter((d) => !(isScalar(d.contents) && d.contents.value === null))
    .filter((d) => d.contents !== null).length;
}

const IGNORE = /#\s*homelab-audit:\s*ignore\s+((?:HL\d{3}[\s,]*)+)/gi;

// Rules silenced per service by a `# homelab-audit: ignore HL001, HL005` comment in its block or on the lines
// directly above its name. Comments are gone once the YAML is parsed, so this reads the text by node position.
function ignoreComments(
  text: string,
  document: ReturnType<typeof parseDocument>,
): Map<string, string[]> {
  const out = new Map<string, string[]>();
  const services = document.get("services", true);
  if (!isMap(services)) return out;
  for (const pair of services.items) {
    if (!isScalar(pair.key) || !pair.key.range) continue;
    let start = text.lastIndexOf("\n", pair.key.range[0] - 1) + 1;
    while (start > 0) {
      const prevStart = text.lastIndexOf("\n", start - 2) + 1;
      if (!text.slice(prevStart, start).trim().startsWith("#")) break;
      start = prevStart;
    }
    const valueRange = (
      pair.value as { range?: [number, number, number] } | null
    )?.range;
    const end = valueRange ? valueRange[2] : pair.key.range[2];
    const rules = new Set<string>();
    for (const m of text.slice(start, end).matchAll(IGNORE)) {
      for (const id of m[1].match(/HL\d{3}/gi) ?? [])
        rules.add(id.toUpperCase());
    }
    if (rules.size) out.set(String(pair.key.value), [...rules].sort());
  }
  return out;
}

function isObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function normalizeService(name: string, s: Record<string, unknown>): Service {
  const deploy = isObject(s.deploy) ? s.deploy : {};
  const restart = typeof s.restart === "string" ? s.restart : undefined;
  // A deploy restart_policy, when set, replaces `restart:`; its `condition: none` never restarts.
  const policy = deploy.restart_policy;
  const hasRestartPolicy =
    policy !== undefined && policy !== null
      ? !(isObject(policy) && ["none", "no"].includes(String(policy.condition)))
      : restart !== undefined && restart !== "no";
  return {
    name,
    image: typeof s.image === "string" ? s.image : undefined,
    buildsLocally: s.build !== undefined,
    ports: normalizePorts(s.ports),
    env: normalizeEnv(s.environment),
    volumes: normalizeVolumes(s.volumes),
    capAdd: normalizeStringList(s.cap_add),
    securityOpt: normalizeStringList(s.security_opt),
    args: [s.entrypoint, s.command]
      .flatMap(normalizeStringList)
      .flatMap(words)
      .map(withDefaults),
    healthcheckArgs: healthcheckWords(s.healthcheck),
    privileged: s.privileged === true,
    readOnlyRootfs: s.read_only === true,
    networkMode:
      typeof s.network_mode === "string" ? s.network_mode : undefined,
    pidMode: typeof s.pid === "string" ? s.pid : undefined,
    ipcMode: typeof s.ipc === "string" ? s.ipc : undefined,
    devices: normalizeDevices(s.devices),
    usernsMode: typeof s.userns_mode === "string" ? s.userns_mode : undefined,
    cgroupMode: typeof s.cgroup === "string" ? s.cgroup : undefined,
    utsMode: typeof s.uts === "string" ? s.uts : undefined,
    restart,
    hasRestartPolicy,
    hasHealthcheck: runsHealthcheck(s.healthcheck),
    hasMemoryLimit: hasMemoryLimit(s, deploy),
    hasCpuLimit: hasCpuLimit(s, deploy),
  };
}

// "HOST[:CONTAINER[:PERMS]]" strings, or the long form's { source }
function normalizeDevices(v: unknown): string[] {
  if (!Array.isArray(v)) return [];
  return v.flatMap((e): string[] => {
    if (typeof e === "string") return [e.split(":")[0]];
    if (
      e &&
      typeof e === "object" &&
      typeof (e as { source?: unknown }).source === "string"
    )
      return [(e as { source: string }).source];
    return [];
  });
}

function normalizeStringList(v: unknown): string[] {
  if (Array.isArray(v))
    return v.filter((e): e is string => typeof e === "string");
  if (typeof v === "string") return [v];
  return [];
}

function words(line: string): string[] {
  return (line.match(/(?:"[^"]*"|'[^']*'|[^\s"'])+/g) ?? []).map((w) =>
    w.replace(/["']/g, ""),
  );
}

function toPort(v: unknown): number | undefined {
  const n = parseInt(String(v), 10);
  return Number.isNaN(n) ? undefined : n;
}

function normalizePorts(v: unknown): Port[] {
  if (!Array.isArray(v)) return [];
  return v.map((entry): Port => {
    if (typeof entry === "number")
      return { raw: String(entry), containerPort: entry };
    if (typeof entry === "string") return parsePortString(entry);
    if (isObject(entry)) {
      return {
        raw: JSON.stringify(entry),
        hostIp:
          typeof entry.host_ip === "string"
            ? withDefaults(entry.host_ip)
            : undefined,
        containerPort: toPort(withDefaults(String(entry.target))),
      };
    }
    return { raw: String(entry) };
  });
}

function parsePortString(s: string): Port {
  const addr = withDefaults(s).split("/")[0];
  // Compose wraps an IPv6 host_ip in brackets, e.g. [::1]:8080:80
  const bracket = addr.match(/^\[([^\]]+)\]:(.+)$/);
  if (bracket) {
    const tail = bracket[2].split(":");
    return {
      raw: s,
      hostIp: bracket[1],
      containerPort: toPort(tail[tail.length - 1]),
    };
  }
  // A colon inside `${VAR:?message}` is Compose's, not a separator: "${DB_PORT:?unset}:5432" is two fields.
  const parts = addr.split(/:(?![^{]*\})/);
  if (parts.length === 1) return { raw: s, containerPort: toPort(parts[0]) };
  if (parts.length === 2) return { raw: s, containerPort: toPort(parts[1]) };
  // An unbracketed IPv6 host_ip ("::1:6000:6000") holds colons of its own: the last two fields are the ports.
  return {
    raw: s,
    hostIp: parts.slice(0, -2).join(":"),
    containerPort: toPort(parts[parts.length - 1]),
  };
}

function normalizeEnv(v: unknown): EnvVar[] {
  if (Array.isArray(v)) {
    return v
      .filter((e): e is string => typeof e === "string")
      .map((e) => {
        const idx = e.indexOf("=");
        return idx === -1
          ? { key: e }
          : { key: e.slice(0, idx), value: withDefaults(e.slice(idx + 1)) };
      });
  }
  if (isObject(v)) {
    return Object.entries(v).map(([key, value]) => ({
      key,
      value:
        value === null || value === undefined
          ? undefined
          : withDefaults(String(value)),
    }));
  }
  return [];
}

function normalizeVolumes(v: unknown): Volume[] {
  if (!Array.isArray(v)) return [];
  return v.map((entry): Volume => {
    if (typeof entry === "string") return parseVolumeString(entry);
    if (isObject(entry)) {
      return {
        raw: JSON.stringify(entry),
        source:
          typeof entry.source === "string"
            ? withDefaults(entry.source)
            : undefined,
        target: typeof entry.target === "string" ? entry.target : undefined,
        readOnly: entry.read_only === true,
      };
    }
    return { raw: String(entry), readOnly: false };
  });
}

function parseVolumeString(s: string): Volume {
  // Splitting on ":" assumes Linux paths; a Windows drive-letter source would mis-split.
  // A colon inside `${VAR:-default}` is Compose's, not a separator.
  const parts = s.split(/:(?![^{]*\})/);
  if (parts.length === 1) return { raw: s, target: parts[0], readOnly: false };
  const mode = parts.length >= 3 ? parts[2] : "";
  return {
    raw: s,
    source: withDefaults(parts[0]),
    target: parts[1],
    readOnly: /(^|,)ro(,|$)/.test(mode),
  };
}

// What Compose uses when the variable is unset: `${DOCKER_SOCK:-/var/run/docker.sock}` is the Docker socket,
// `${BIND_IP:-0.0.0.0}` publishes a port on every interface, and `${DB_PASSWORD:-changeme}` is a password in the file.
const withDefaults = (text: string): string =>
  text.replace(/\$\{\w+:?-([^}]*)\}/g, "$1");

function healthcheckWords(h: unknown): string[] {
  if (!isObject(h)) return [];
  const test = normalizeStringList(h.test);
  const form = String(test[0] ?? "").toUpperCase();
  return (form === "CMD" || form === "CMD-SHELL" ? test.slice(1) : test)
    .flatMap(words)
    .map(withDefaults);
}

function runsHealthcheck(h: unknown): boolean {
  if (!isObject(h) || h.disable === true) return false;
  const test = h.test;
  if (Array.isArray(test))
    return !(test.length > 0 && String(test[0]).toUpperCase() === "NONE");
  return typeof test === "string" ? test.trim() !== "" : false;
}

/** A CPU cap Docker enforces. `cpu_shares` is only a weight under contention, so it is not one. */
function hasCpuLimit(
  s: Record<string, unknown>,
  deploy: Record<string, unknown>,
): boolean {
  const resources = isObject(deploy.resources) ? deploy.resources : {};
  const limits = isObject(resources.limits) ? resources.limits : {};
  return [s.cpus, s.cpu_quota, limits.cpus].some((v) => {
    if (typeof v !== "number" && typeof v !== "string") return false;
    const n = Number(v);
    // an unresolved ${VAR} is taken as set: its value is the user's to give
    return Number.isNaN(n) ? String(v).trim() !== "" : n > 0;
  });
}

function hasMemoryLimit(
  s: Record<string, unknown>,
  deploy: Record<string, unknown>,
): boolean {
  if (
    s.mem_limit !== undefined &&
    s.mem_limit !== null &&
    s.mem_limit !== 0 &&
    s.mem_limit !== "0"
  )
    return true;
  const resources = isObject(deploy.resources) ? deploy.resources : {};
  const limits = isObject(resources.limits) ? resources.limits : {};
  return limits.memory !== undefined && limits.memory !== null;
}
