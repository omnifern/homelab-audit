# homelab-audit

[![CI](https://github.com/omnifern/homelab-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/omnifern/homelab-audit/actions/workflows/ci.yml)

A small CLI that reads a `docker-compose.yml` and flags common security and
reliability foot-guns before they bite you. It is a linter for your self-hosted
stack: no Docker daemon, no network, no telemetry. It reads the file and prints
a prioritized list of problems with a concrete fix for each.

![homelab-audit flags a privileged container, a password in the file, a database open on 0.0.0.0, host networking and a :latest tag](docs/demo.svg)

A real run on [`docs/demo/docker-compose.yml`](docs/demo/docker-compose.yml). Write-up: [ravuri.dev/work/homelab-audit](https://www.ravuri.dev/work/homelab-audit).

<details>
<summary>The same run as text</summary>

```
$ npx homelab-audit docs/demo/docker-compose.yml
homelab-audit  docs/demo/docker-compose.yml

  [HIGH] app  Runs in privileged mode (full access to host devices)
         -> Remove `privileged: true`; grant only the specific `cap_add` it needs
  [HIGH] db  Hardcoded secret in environment: POSTGRES_PASSWORD
         -> Move it to a git-ignored `.env` file, Docker secrets, or a `${VAR}` reference from the host env
  [HIGH] db  PostgreSQL port 5432 is published to all interfaces (0.0.0.0)
         -> Bind to a specific host, e.g. "127.0.0.1:5432:5432", or put it behind a reverse proxy
  [MED ] app  Uses host network mode (no network isolation from the host)
         -> Use a bridge network and publish only the ports you need
  [LOW ] cache  Image uses the :latest tag: redis:latest
         -> Pin a specific version tag so updates are intentional

  3 high, 1 medium, 1 low
```

</details>

## Why

Most homelab security problems are not exotic. They are the same handful of
defaults, copied from a random `docker-compose.yml` off the internet: a database
published to `0.0.0.0`, a password pasted straight into `environment:`, the
Docker socket mounted into a container that did not need it. `homelab-audit`
catches those in one command so you can fix them before something on your LAN
(or the internet) finds them first.

## Usage

No install needed:

```bash
npx homelab-audit                       # audits ./docker-compose.yml (or compose.yaml)
npx homelab-audit path/to/compose.yml   # audit a specific file
npx homelab-audit a.yml b.yml           # audit several files
npx homelab-audit --json                # machine-readable output
npx homelab-audit --fail-on medium      # exit non-zero on medium+ (for CI)
npx homelab-audit --ignore HL008,HL009  # leave out rules you've accepted, for every service
npx homelab-audit --strict              # also the opt-in rules that fire on most services
```

Requires Node 24+.

### Exit codes

| Code | Meaning |
|------|---------|
| `0`  | Clean, or only findings below the `--fail-on` threshold |
| `1`  | Findings at or above `--fail-on` (default `high`) |
| `2`  | Usage error, or a file could not be read/parsed |

That makes it a drop-in CI gate. Add it to a workflow and a hardcoded password
or an exposed database fails the build:

```yaml
- run: npx homelab-audit docker-compose.yml --fail-on high
```

### Ignoring a finding you've accepted

Put a comment in the service's block, or on the line above its name:

```yaml
services:
  # homelab-audit: ignore HL006   # needs host networking for DHCP
  adguard:
    image: adguard/adguardhome
    network_mode: host
```

Only that service is affected, and only the rules you name.

To leave a rule out everywhere, without touching the file, pass `--ignore` (repeat it or
use commas). The report says which rules it left out, and an id that isn't a rule is a
usage error rather than a silent no-op.

For the rules you leave out every time, list them in a `.homelab-audit.yml` next to where
you run it; they're merged with any `--ignore` you pass:

```yaml
ignore:
  - HL008   # restart policies are handled by the host
  - HL009
```

An unknown id or an `ignore:` that isn't a list is a usage error, same as on the command line.

## What it checks

| ID | Severity | Check |
|----|----------|-------|
| HL001 | high | Container runs `privileged: true` |
| HL002 | high | Mounts a container runtime's socket: Docker's (`/var/run/docker.sock` or `/run/docker.sock`), rootful Podman's (`/run/podman/podman.sock`) or containerd's (`/run/containerd/containerd.sock`), or the directory that holds it (`/run`, `/run/podman`, `/run/containerd`, under `/var/run` too). A rootless Podman socket is the user's own and isn't flagged |
| HL003 | high | Hardcoded secret in `environment:` (password/passphrase/token/key with a literal value, or a password inside a URL like `postgres://app:pw@db/app`), or a database allowed to start with no password (`ALLOW_EMPTY_PASSWORD=yes`) |
| HL004 | high / med | Dangerous `cap_add` (`SYS_ADMIN`, `ALL`, `SYS_MODULE` = high; others medium), with or without the `CAP_` prefix |
| HL005 | high / med | Port published to all interfaces (`0.0.0.0`); a known datastore port = high |
| HL006 | medium | `network_mode: host` |
| HL007 | high / med | Mounts `/` (high) or a writable sensitive host path like `/etc`, `/root` (medium) |
| HL008 | low | No restart policy (won't survive a crash or reboot) |
| HL009 | low | Image uses `:latest` or is untagged |
| HL010 | low | No `healthcheck:` in the compose file (opt-in: `--strict`) |
| HL011 | low | No memory limit (opt-in: `--strict`) |
| HL012 | medium | `security_opt` turns off seccomp, AppArmor, SELinux labels or the masked `/proc` and `/sys` paths (`seccomp:unconfined`, `systempaths=unconfined`, …) |
| HL013 | low | No CPU limit (opt-in: `--strict`) |
| HL014 | low | Built locally (`build:`) and tagged `:latest` or untagged (opt-in: `--strict`) |
| HL015 | high / med | Shares the host's process namespace (`pid: host`, high) or IPC namespace (`ipc: host`, medium) |
| HL016 | high / med | Passes a host device in: raw memory (`/dev/mem`, `/dev/kmem`, `/dev/port`, high) or a whole disk (`/dev/sda`, `/dev/nvme0n1`, medium) |
| HL017 | medium | Opts out of the daemon's user-namespace remapping (`userns_mode: host`) |
| HL018 | low | Processes can gain privileges through setuid binaries: no `no-new-privileges:true` (opt-in: `--strict`) |
| HL019 | medium | Shares the host's cgroup namespace (`cgroup: host`) |
| HL020 | high | Hardcoded secret in `command:`, `entrypoint:` or a `healthcheck:` test (`redis-server --requirepass hunter2`, `--token=…`) |
| HL021 | low | Root filesystem is writable: no `read_only: true` (opt-in: `--strict`) |
| HL022 | low | Shares the host's hostname namespace (`uts: host`) |

Findings are advice, not gospel. A reverse proxy is supposed to publish 80/443
to the world; `homelab-audit` still lists it so you can confirm it is intentional.

## Roadmap

Kept deliberately small for v0.1. Likely next, roughly in order:

- **Live mode** (`--live`): read actually-running containers via the Docker
  socket and audit real state, not just the declared file.
- **More opt-in rules** (behind `--strict`, like HL010, HL011, HL013, HL014, HL018 and HL021): checks
  that would fire on almost every service, so they stay out of the default output.
- **Container image**: `docker run ghcr.io/…/homelab-audit` so people can run it
  with Docker alone, no Node required.

Have a check you keep wishing existed? Open an issue.

## Development

```bash
npm install
npm test           # node --test, no network
npm run typecheck  # tsc --noEmit
npm run audit fixtures/insecure.yml
```

Runs directly on Node 24's native TypeScript type-stripping, so there is no build
step. See [CLAUDE.md](CLAUDE.md) for conventions.

## License

MIT
