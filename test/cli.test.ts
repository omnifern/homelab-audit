import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { main, parseFlags, readIgnoreFile } from "../src/cli.ts";

const fixture = (name: string) =>
  fileURLToPath(new URL(`../fixtures/${name}`, import.meta.url));

function silent<T>(fn: () => T): T {
  const log = console.log;
  const err = console.error;
  console.log = () => {};
  console.error = () => {};
  try {
    return fn();
  } finally {
    console.log = log;
    console.error = err;
  }
}

test("parseFlags reads paths and options", () => {
  const f = parseFlags([
    "a.yml",
    "--json",
    "--fail-on",
    "medium",
    "--no-color",
  ]);
  assert.deepEqual(f.paths, ["a.yml"]);
  assert.equal(f.json, true);
  assert.equal(f.failOn, "medium");
  assert.equal(f.noColor, true);
});

test("parseFlags defaults fail-on to high", () => {
  assert.equal(parseFlags([]).failOn, "high");
});

test("main exits 1 on the insecure fixture and 0 on the clean one", () => {
  assert.equal(
    silent(() => main([fixture("insecure.yml"), "--json"])),
    1,
  );
  assert.equal(
    silent(() => main([fixture("clean.yml"), "--json"])),
    0,
  );
});

test("main respects --fail-on none (report only, never fails)", () => {
  assert.equal(
    silent(() =>
      main([fixture("insecure.yml"), "--fail-on", "none", "--json"]),
    ),
    0,
  );
});

test("main returns 2 for a --fail-on it doesn't know, instead of falling back to high", () => {
  for (const args of [["--fail-on", "med"], ["--fail-on"]])
    assert.equal(
      silent(() => main([fixture("clean.yml"), ...args])),
      2,
    );
  assert.throws(() => parseFlags(["--fail-on", "med"]), /not "med"/);
});

test("main returns 2 when the file is missing", () => {
  assert.equal(
    silent(() => main(["definitely-not-here.yml"])),
    2,
  );
});

test("main returns 2, not a clean report, when the file isn't valid YAML", () => {
  const dir = mkdtempSync(join(tmpdir(), "homelab-audit-"));
  try {
    const path = join(dir, "compose.yml");
    writeFileSync(
      path,
      'services:\n  web:\n    image: "nginx:1.27\n    privileged: true\n',
    );
    assert.equal(
      silent(() => main([path])),
      2,
    );
  } finally {
    rmSync(dir, { recursive: true });
  }
});

test("--ignore leaves out the rules you've accepted, repeatable or comma-separated", () => {
  assert.deepEqual(
    parseFlags(["--ignore", "hl009,HL008", "--ignore", " HL008 "]).ignore,
    ["HL008", "HL009"],
  );
  const lines: string[] = [];
  const log = console.log;
  console.log = (s: string) => lines.push(s);
  try {
    main([
      fixture("insecure.yml"),
      "--json",
      "--ignore",
      "HL001,HL002,HL003,HL004,HL005,HL006,HL007",
    ]);
  } finally {
    console.log = log;
  }
  const [report] = JSON.parse(lines.join("\n"));
  assert.ok(
    report.findings.every((f: { rule: string }) =>
      ["HL008", "HL009"].includes(f.rule),
    ),
  );
  assert.deepEqual(report.ignored.length, 7);
});

test("--ignore with a rule that doesn't exist is a usage error", () => {
  assert.equal(
    silent(() => main([fixture("insecure.yml"), "--ignore", "HL099"])),
    2,
  );
});

test("--strict turns on the opt-in rules", () => {
  assert.equal(parseFlags(["--strict"]).strict, true);
  assert.equal(parseFlags([]).strict, false);
});

function inDir<T>(files: Record<string, string>, fn: (dir: string) => T): T {
  const dir = mkdtempSync(join(tmpdir(), "homelab-audit-"));
  const cwd = process.cwd();
  for (const [name, text] of Object.entries(files))
    writeFileSync(join(dir, name), text);
  process.chdir(dir);
  try {
    return fn(dir);
  } finally {
    process.chdir(cwd);
    rmSync(dir, { recursive: true, force: true });
  }
}

const RISKY = `services:
  app:
    image: nginx:1.27
    restart: unless-stopped
    privileged: true
`;

test(".homelab-audit.yml leaves out the rules it lists, merged with --ignore", () => {
  inDir(
    { "compose.yml": RISKY, ".homelab-audit.yml": "ignore:\n  - hl001\n" },
    (dir) => {
      assert.deepEqual(readIgnoreFile(dir), ["HL001"]);
      const lines: string[] = [];
      const log = console.log;
      console.log = (s: string) => lines.push(s);
      try {
        assert.equal(main(["--json", "--ignore", "HL009"]), 0);
      } finally {
        console.log = log;
      }
      const [report] = JSON.parse(lines.join("\n"));
      assert.deepEqual(report.findings, []);
      assert.deepEqual(report.ignored, ["HL001", "HL009"]);
    },
  );
});

test("without an ignore file nothing is left out", () => {
  inDir({ "compose.yml": RISKY }, (dir) => {
    assert.deepEqual(readIgnoreFile(dir), []);
    assert.equal(
      silent(() => main(["--json"])),
      1,
    );
  });
});

test("a bad ignore file is a usage error, not a silent no-op", () => {
  inDir(
    { "compose.yml": RISKY, ".homelab-audit.yml": "ignore: HL001\n" },
    () => {
      assert.equal(
        silent(() => main(["--json"])),
        2,
      );
    },
  );
  inDir(
    { "compose.yml": RISKY, ".homelab-audit.yml": "ignore:\n  - HL999\n" },
    () => {
      assert.equal(
        silent(() => main(["--json"])),
        2,
      );
    },
  );
});

test("runs when it's started through a link, as npm installs a command", () => {
  const dir = mkdtempSync(join(tmpdir(), "homelab-audit-"));
  try {
    const link = join(dir, "homelab-audit");
    symlinkSync(fileURLToPath(new URL("../src/cli.ts", import.meta.url)), link);
    const run = spawnSync(
      process.execPath,
      [link, join(dir, "no-such-compose.yml")],
      { encoding: "utf8" },
    );
    assert.equal(run.status, 2, run.stderr);
  } finally {
    rmSync(dir, { recursive: true });
  }
});
