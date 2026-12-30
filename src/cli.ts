#!/usr/bin/env node
import { existsSync, readFileSync, realpathSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { parse } from "yaml";
import { auditCompose, countBySeverity } from "./audit.ts";
import { parseCompose, uncheckedDocuments } from "./load.ts";
import { renderReport } from "./render.ts";
import { rules } from "./rules.ts";
import { SEVERITY_ORDER } from "./types.ts";
import type { Finding, Severity } from "./types.ts";

const VERSION = "homelab-audit 0.1.0";

const USAGE = [
  "usage: homelab-audit [compose-file...] [--json] [--fail-on high|medium|low|none] [--no-color]",
  "                     [--ignore HL008,HL009] [--strict]",
  "",
  "Rules listed under `ignore:` in ./.homelab-audit.yml are left out as if passed to --ignore.",
  "",
  "Audits docker-compose files for common security and reliability foot-guns.",
  "Defaults to a compose file in the current directory when none is given.",
  "Exit: 0 clean/under threshold, 1 findings at/above --fail-on (default high), 2 usage/read error.",
].join("\n");

const DEFAULT_FILES = [
  "docker-compose.yml",
  "docker-compose.yaml",
  "compose.yml",
  "compose.yaml",
];

export interface Flags {
  paths: string[];
  json: boolean;
  failOn: Severity | "none";
  noColor: boolean;
  ignore: string[];
  strict: boolean;
  help: boolean;
  version: boolean;
}

export function parseFlags(args: string[]): Flags {
  const paths: string[] = [];
  let json = false;
  let failOn: Severity | "none" = "high";
  let noColor = false;
  const ignore = new Set<string>();
  let strict = false;
  let help = false;
  let version = false;
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--json") json = true;
    else if (a === "--no-color") noColor = true;
    else if (a === "--strict") strict = true;
    else if (a === "--help" || a === "-h") help = true;
    else if (a === "--version" || a === "-v") version = true;
    else if (a === "--ignore") {
      for (const id of (args[++i] ?? "").split(","))
        if (id.trim()) ignore.add(id.trim().toUpperCase());
    } else if (a === "--fail-on") {
      const v = args[++i];
      if (v !== "high" && v !== "medium" && v !== "low" && v !== "none")
        throw new Error(
          `--fail-on needs high, medium, low or none, not ${v === undefined ? "nothing" : `"${v}"`}`,
        );
      failOn = v;
    } else paths.push(a);
  }
  return {
    paths,
    json,
    failOn,
    noColor,
    ignore: [...ignore].sort(),
    strict,
    help,
    version,
  };
}

export const IGNORE_FILE = ".homelab-audit.yml";

export function readIgnoreFile(dir: string): string[] {
  const path = join(dir, IGNORE_FILE);
  if (!existsSync(path)) return [];
  const doc: unknown = parse(readFileSync(path, "utf8"));
  if (doc === null || doc === undefined) return [];
  const list =
    typeof doc === "object" && !Array.isArray(doc)
      ? (doc as Record<string, unknown>).ignore
      : undefined;
  if (list === undefined) return [];
  if (!Array.isArray(list) || list.some((id) => typeof id !== "string"))
    throw new Error("`ignore:` must be a list of rule ids");
  return list.map((id: string) => id.trim().toUpperCase()).filter(Boolean);
}

function discoverDefault(): string[] {
  const found = DEFAULT_FILES.find((f) => existsSync(f));
  return found ? [found] : [];
}

export function main(argv: string[]): number {
  let flags: Flags;
  try {
    flags = parseFlags(argv);
  } catch (err) {
    console.error(err instanceof Error ? err.message : String(err));
    return 2;
  }
  if (flags.help) {
    console.log(USAGE);
    return 0;
  }
  if (flags.version) {
    console.log(VERSION);
    return 0;
  }

  let fromFile: string[];
  try {
    fromFile = readIgnoreFile(process.cwd());
  } catch (err) {
    console.error(
      `cannot read ${IGNORE_FILE}: ${err instanceof Error ? err.message : String(err)}`,
    );
    return 2;
  }
  flags.ignore = [...new Set([...flags.ignore, ...fromFile])].sort();

  const ids = rules.map((r) => r.id);
  const unknown = flags.ignore.filter((id) => !ids.includes(id));
  if (unknown.length > 0) {
    console.error(
      `unknown rule ${unknown.join(", ")} (rules are ${ids[0]}..${ids[ids.length - 1]})`,
    );
    return 2;
  }

  const paths = flags.paths.length > 0 ? flags.paths : discoverDefault();
  if (paths.length === 0) {
    console.error(
      "no compose file given and none found in the current directory\n",
    );
    console.error(USAGE);
    return 2;
  }

  const reports: { path: string; findings: Finding[] }[] = [];
  for (const path of paths) {
    let text: string;
    try {
      text = readFileSync(path, "utf8");
    } catch {
      console.error(`cannot read ${path}`);
      return 2;
    }
    try {
      const findings = auditCompose(parseCompose(text, path), {
        strict: flags.strict,
      });
      reports.push({
        path,
        findings: findings.filter((f) => !flags.ignore.includes(f.rule)),
      });
      const unchecked = uncheckedDocuments(text);
      if (unchecked > 0)
        console.error(
          `${path}: only the first YAML document was checked, not the ${unchecked} after it`,
        );
    } catch (err) {
      console.error(
        `cannot parse ${path}: ${err instanceof Error ? err.message : String(err)}`,
      );
      return 2;
    }
  }

  const color =
    !flags.noColor && process.stdout.isTTY === true && !process.env.NO_COLOR;
  if (flags.json) {
    const payload = reports.map((r) => ({
      path: r.path,
      summary: countBySeverity(r.findings),
      findings: r.findings,
      ignored: flags.ignore,
    }));
    console.log(JSON.stringify(payload, null, 2));
  } else {
    console.log(
      reports
        .map((r) => renderReport(r.path, r.findings, color, flags.ignore))
        .join("\n\n"),
    );
  }

  const threshold =
    flags.failOn === "none" ? Infinity : SEVERITY_ORDER[flags.failOn];
  const worst = reports
    .flatMap((r) => r.findings)
    .reduce((max, f) => Math.max(max, SEVERITY_ORDER[f.severity]), 0);
  return worst >= threshold ? 1 : 0;
}

// npm installs the command as a link to this file: compared unresolved, it audited nothing and exited 0.
if (
  process.argv[1] &&
  realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)
) {
  process.exitCode = main(process.argv.slice(2));
}
