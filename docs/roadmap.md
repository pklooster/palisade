# Roadmap

Palisade is versioned with semantic versioning. The plugin API will stabilize
at v1.0; until then, public-API changes are documented in `CHANGELOG.md`.

## v0.1 — current

The MVP. Goal: useful for individual developers and small teams scanning
JavaScript projects, secrets, Dockerfiles, and remote GitHub repos.

- ✅ CLI with `scan repo|image|github`, `update-intel`, `list`, `rules`.
- ✅ Scanners: `npm`, `secrets`, `dockerfile`, `image`, `github`.
- ✅ Intel feeds: OSV, GHSA, NVD, CISA KEV, OpenSSF Scorecard.
- ✅ Reporters: text, JSON, SARIF 2.1.0, Markdown.
- ✅ Notifiers: GitHub Issue, Slack, Discord, Webhook.
- ✅ GitHub Action with SARIF upload.
- ✅ Tests + CI + Docker image.

## v0.1.x — bug-fix series

- Full `mypy --strict` compliance (v0.1 ships with practical typing only).
- Per-advisory commit → batched commits in the intel cache (the OSV npm sync
  is currently slow because of one transaction per advisory).
- Expand `POPULAR_NPM` typosquat reference list from ~80 names to the actual
  npm top-1k to reduce false positives.

## v0.2 — supply-chain depth

- PyPI ecosystem scanner (parse `requirements.txt`, `pyproject.toml`, `poetry.lock`, `Pipfile.lock`).
- Maven scanner (parse `pom.xml`, `build.gradle`).
- Sigstore / Rekor signature verification for npm + PyPI packages.
- CycloneDX 1.6 SBOM generation (`palisade generate-sbom`).
- SLSA provenance verification for GitHub-published artifacts.

## v0.3 — IaC & deeper Actions analysis

- Terraform scanner (HCL parsing, S3 public-read, IAM `*` actions).
- Kubernetes manifest scanner (`runAsNonRoot`, hostNetwork, privileged).
- Helm chart scanner (renders + scans).
- GitHub Actions YAML deep scan: dangerous expressions in `run:`,
  `pull_request_target` + `actions/checkout@${{ github.event.pull_request.head.ref }}`,
  unsanitized `inputs` propagation.
- ML-assisted secret detection (TruffleHog-style verified secrets).

## v0.4 — continuous operation

- `palisade watch github owner/repo` daemon.
- Webhook receiver (`palisade serve --webhook`) for push-driven scans.
- Differential PR scanning: only report findings introduced by a PR.
- Result aggregation across scans (delta reports).

## v0.5 — ecosystems

- Go (`go.mod` + `go.sum`).
- Ruby (Gemfile.lock).
- Rust (Cargo.lock).
- .NET (`packages.lock.json`).
- Composer / PHP.

## v1.0 — stable API + signed releases

- Plugin API frozen with semver guarantees for at least two minor versions.
- Signed releases (Sigstore for PyPI; cosign for Docker image).
- Reproducible builds.
- A community-maintained rule pack repository.

## Non-goals

The following are intentionally out of scope:

- **Web dashboard / SaaS backend.** If you want hosted, use Snyk/Sonatype/Wiz.
- **Runtime defense.** Palisade is static analysis. Falco / Tetragon are the
  right tools for runtime.
- **Offensive tooling / exploit code.** Defensive only.
- **Auto-remediation that opens PRs.** We surface findings; humans decide what
  to do. Dependabot handles auto-bumps; we don't compete there.

## Contributing to the roadmap

Open a [Discussion](https://github.com/pklooster/palisade/discussions) with
your use case before opening an issue. Concrete user stories ("I'm a maintainer
of X and I need Y because Z") move things forward; "add support for everything"
goes nowhere.
