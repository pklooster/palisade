# Threat Model

Palisade scans untrusted source code, lockfiles, container images, and YAML
configuration. This document enumerates the threats *Palisade itself* must
defend against, and the mitigations in place. We use STRIDE.

## Assets to protect

1. **The host machine** running Palisade (developer laptop, CI runner).
2. **The local intel cache** (`~/.palisade/intel.db`).
3. **The integrity of scan results** consumed by humans / CI gates.
4. **Credentials** Palisade may have access to (`GITHUB_TOKEN`, webhook secrets).

## Trust boundaries

```
┌───────── trusted ─────────┐    ┌─────── untrusted ────────┐
│  Palisade binary          │    │  Scanned repo contents    │
│  Intel cache (SQLite)     │    │  Lockfiles, Dockerfiles   │
│  User configuration       │    │  Image tarballs           │
│  Stdlib + pinned deps     │    │  GitHub Actions YAML      │
└───────────────────────────┘    │  Intel feed responses     │
                                 └──────────────────────────┘
```

Anything to the right is *parsed but never executed*.

## STRIDE

### Spoofing

| Threat | Mitigation |
|---|---|
| Attacker spoofs an intel feed (rogue OSV mirror) | All feed URLs hard-coded; TLS verification enforced; no env var to disable. |
| Malicious GitHub Action impersonates Palisade | Action is published from this repo only; users pin by SHA in their workflows. |
| Webhook recipient gets a forged payload | Webhook notifier supports HMAC-SHA256 signing with a shared secret. |

### Tampering

| Threat | Mitigation |
|---|---|
| Intel cache poisoned by malicious feed response | Cache is per-user, mode 0600; feeds validated against the canonical schema before insert; we accept feed data is trusted by the user. |
| Findings file tampered after generation | SARIF/JSON include stable fingerprints; consumers can sign downstream. |
| Crafted lockfile causes parser to write outside workspace | Parsing is pure (read-only `json.loads`, no `open()` with paths from the lockfile). |

### Repudiation

| Threat | Mitigation |
|---|---|
| User claims "Palisade ran" when it didn't | The orchestrator records `scanners_run`, `started_at`, `finished_at` in every `ScanRun`. CI logs preserve invocation. |

### Information disclosure

| Threat | Mitigation |
|---|---|
| Secrets in `evidence` get logged or shipped to a notifier | The `secrets` scanner runs `redact_secret()` before populating evidence. Tests assert raw secrets never appear. |
| GitHub token leaked into logs | Token only sent in `Authorization` header to api.github.com; never logged. |
| Scanned repo content uploaded to a third party | Palisade has no telemetry. Notifiers are opt-in and configured by the user. |

### Denial of service

| Threat | Mitigation |
|---|---|
| 100 GB lockfile triggers OOM | `MAX_FILE_BYTES` = 2 MB for secret scanning; lockfile parser caps memory via stdlib `json`. |
| Pathological regex causes catastrophic backtracking | Rules use bounded quantifiers (`{36}`, `{40}`, `{16,72}`); no rule has `.*?.*?` patterns. |
| Intel cache grows unbounded | Round-trip schema; periodic cleanup planned for v0.3. For now, users can `rm ~/.palisade/intel.db` to reset. |
| Image scan pulls a massive base image | Tarball is streamed; we don't load entire layers into memory unless decoding requires it. |

### Elevation of privilege

| Threat | Mitigation |
|---|---|
| Crafted `package.json` script gets executed | Palisade never runs `npm install`, `postinstall`, or any code from the scanned repo. Parsing only. |
| Malicious Docker image executes during scan | We shell out to `docker save` (which packs layers, doesn't run them). Layers are parsed as tarballs. No `docker run`. |
| Crafted YAML hits a deserialization gadget | We use `yaml.safe_load` only — never `yaml.load`. |
| Tarfile path traversal | `tarfile.extractfile()` returns a file object; we never call `extract()`/`extractall()`. |

## Non-goals

- Palisade is **not** a runtime defender. It doesn't sandbox the host, doesn't
  protect against zero-day kernel exploits, doesn't watch syscalls.
- Palisade does **not** verify package signatures yet (planned v0.2 via Sigstore).
- Palisade does **not** detect malware in arbitrary binaries — only via known
  signatures from intel feeds.

## Reporting

See [`SECURITY.md`](../SECURITY.md) for how to report vulnerabilities.
