# Security Policy

## Supported versions

Palisade is in early development. Only the latest minor version receives security fixes.

| Version | Supported |
|---------|-----------|
| 0.1.x   | ✅        |
| < 0.1   | ❌        |

## Reporting a vulnerability

**Please do not open public GitHub issues for security vulnerabilities.**

Report security issues privately via:

**GitHub Security Advisories** — https://github.com/pklooster/palisade/security/advisories/new
(This is the preferred and only channel right now. A dedicated security email may be added in v1.0.)

Include:
- A description of the issue and its impact.
- A minimal reproduction (CLI command, fixture, or test case).
- Affected version(s).
- Whether you'd like credit in the advisory.

### What to expect

| Phase | SLA |
|-------|-----|
| Acknowledgement | within 72 hours |
| Triage + severity | within 7 days |
| Fix in `main` | within 30 days for high/critical |
| Coordinated disclosure | 90 days from initial report, sooner if exploited |

We follow the [CVSS v3.1](https://www.first.org/cvss/) scoring system and will request a CVE for confirmed vulnerabilities via GitHub's CNA.

## Scope

In scope:
- The Palisade CLI and library (`src/palisade/`).
- The official GitHub Action under `.github/actions/scan/`.
- The official Docker image published from this repo.
- Detection rules under `src/palisade/scanners/rules/`.

Out of scope:
- Issues that require an attacker to already have local code execution on the same machine.
- Findings that depend on third-party plugins published outside this repo.
- DoS via crafted lockfiles larger than reasonable inputs — open a bug instead.
- False positives / false negatives in detection rules — open a regular issue.

## Hardening expectations

Palisade is designed to be safe to run against **untrusted input**:

- Lockfiles, Dockerfiles, and image tarballs are parsed **statically**; we never execute `postinstall` scripts, never invoke `docker run`, and never `eval` content from intel feeds.
- All network calls go through `httpx` with strict TLS verification and a per-feed allowlist.
- Intel feeds are cached in a single SQLite file under `~/.palisade/intel.db` (user-owned, mode 0600).
- The CLI does not write outside the configured workspace and cache dir.
- Secrets detected by the `secrets` scanner are **redacted** in evidence by default; the full secret is never logged.

If you can demonstrate a path that violates any of these guarantees, that is in-scope.

## Security defaults

- TLS verification is enabled and not configurable from CLI flags.
- The Docker image runs as a non-root user (`palisade`, UID/GID dynamic).
- The default GitHub Action requests minimum permissions: `contents: read` + `security-events: write`.
- No telemetry, no auto-update, no remote rule fetching.

## Credits

We will credit reporters in:
- The GitHub Security Advisory.
- The release notes for the fixed version.
- `CHANGELOG.md` under the security section.

Unless you ask to remain anonymous.
