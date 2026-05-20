# Architecture

Palisade is intentionally small. The core is a thin orchestrator; everything
interesting is a plugin. This document explains how the pieces fit together.

## High-level

```mermaid
flowchart LR
    CLI([CLI / GitHub Action]) --> Orchestrator
    Orchestrator -->|reads cfg| Config
    Orchestrator -->|loads via entry-points| Registry
    Orchestrator -->|invokes| Scanners
    Orchestrator -->|invokes| Reporters
    Orchestrator -->|invokes| Notifiers
    Orchestrator -->|reads| Cache[(IntelCache<br/>SQLite)]
    Feeds -->|refresh| Cache
    Scanners -->|read-only lookup| Cache
```

## Plugin types

| Type | Purpose | Contract |
|---|---|---|
| `Scanner` | Take a `Target`, emit `Finding`s | `palisade.scanners.base.Scanner` |
| `IntelFeed` | Populate the intel cache from an external source | `palisade.intel.base.IntelFeed` |
| `Reporter` | Render a `ScanRun` to a stream | `palisade.reporters.base.Reporter` |
| `Notifier` | Deliver findings to an external channel | `palisade.notifiers.base.Notifier` |

All four are discovered via `importlib.metadata.entry_points` so external packages
can register without modifying core.

## Scan sequence

```mermaid
sequenceDiagram
    participant CLI
    participant Orchestrator
    participant Scanner
    participant Cache
    participant Reporter
    participant Notifier

    CLI->>Orchestrator: scan_repo(path)
    Orchestrator->>Orchestrator: build ScanContext (workspace, cache lookup, config)
    loop for each enabled scanner
        Orchestrator->>Scanner: scan(target, ctx)
        Scanner->>Cache: find_advisories(eco, pkg, version) (read-only)
        Cache-->>Scanner: list[Advisory]
        Scanner-->>Orchestrator: Finding(s)
    end
    Orchestrator->>Reporter: render(run, sink)
    Orchestrator->>Notifier: notify(run, config)   # async fan-out
```

## Why scanners never make network calls

A scanner that fetches advisories at scan time means:
- No `--offline` mode.
- Non-deterministic tests.
- Rate limiting becomes the scanner's problem.
- Every plugin reimplements caching.

So scanners only read from `IntelLookup` (a read-only view over the SQLite cache).
Feeds (`palisade.intel.*`) handle network I/O. The split lets us:
- Run thousands of scans against a single cache refresh.
- Test scanners deterministically by seeding the cache from fixtures.
- Ship offline-capable enterprise deployments by mirroring the cache.

## Data model

See `src/palisade/models.py`. The two anchor types are `Finding` (what scanners
emit) and `Advisory` (the normalized vulnerability record stored in the cache).
Both round-trip to JSON Schema (see `docs/schemas/`).

## Configuration precedence

CLI flags > env vars > project config (`palisade.yaml`) > user config (`~/.palisade/config.yaml`) > built-in defaults.

## Intel cache schema (v1)

```text
advisories(id PK, ecosystem, package, severity, summary, json, modified, source, withdrawn)
aliases(alias PK, advisory_id FK)
affected(advisory_id FK, introduced, fixed, last_affected)
kev(cve_id PK, date_added, vendor, product, name, json)
scorecard(repo PK, score, json, fetched)
feed_state(name PK, etag, last_modified, last_synced)
```

Single SQLite file at `$PALISADE_CACHE_DIR/intel.db` (default `~/.palisade/intel.db`).
WAL mode so reads don't block during a refresh.

## Concurrency model

- Scanning a single target is **single-threaded** for now. The bottleneck for
  most repos is filesystem walk + regex, not CPU; threading adds complexity
  without much win at small scales. We may add parallelism in v0.4.
- Intel feeds are sequential (one at a time) to avoid GitHub rate limits.
- Notifiers fan out via `asyncio.gather()`; failures don't block other channels.

## Extension points (recap)

- Add an ecosystem → new `Scanner` + (maybe) extend `intel.normalize`.
- Add a feed → implement `IntelFeed`, register entry point.
- Add an output format → implement `Reporter`.
- Add a delivery channel → implement `Notifier`.

See [`plugin-authors.md`](plugin-authors.md) for the full guide.
