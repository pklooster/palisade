# Palisade scan report

- **Scan ID**: `9f3a1c8c4e7e4c0b9b2c4f8e1a2b3c4d`
- **Started**: 2026-05-20T14:00:00+00:00
- **Finished**: 2026-05-20T14:00:08+00:00
- **Scanners run**: npm, secrets, dockerfile, github

## Summary

| Severity | Count |
|---|---|
| Critical | 1 |
| High | 1 |
| Medium | 2 |

## Findings

### CRITICAL: GitHub personal access token (classic or fine-grained)

- **Rule**: `secrets.github-pat` · **Scanner**: `secrets`
- **Where**: `config.env`:3

Detected github personal access token in config.env:3

**Evidence**:
```
GITHUB_TOKEN=ghp_****************************IJ
```

**Remediation**: Revoke the token at https://github.com/settings/tokens immediately.

### HIGH: Prototype pollution in lodash (lodash@4.17.10)

- **Rule**: `npm.vulnerable-dependency` · **Scanner**: `npm`
- **Where**: `npm:lodash@4.17.10` (from `package-lock.json`)

A specific function in lodash allows prototype pollution.

**Remediation**: Upgrade to 4.17.12.

**References**:
- https://github.com/advisories/GHSA-jf85-cpcp-j695

### MEDIUM: Explicit USER root or USER 0

- **Rule**: `dockerfile.user-root` · **Scanner**: `dockerfile`
- **Where**: `Dockerfile`:12

**Evidence**:
```
USER root
```

**Remediation**: Switch to a non-root user.

### MEDIUM: Unpinned GitHub Action: actions/checkout@v3

- **Rule**: `github.unpinned-action` · **Scanner**: `github`
- **Where**: `.github/workflows/ci.yml`:14

**Evidence**:
```
- uses: actions/checkout@v3
```

**Remediation**: Pin to a SHA: `uses: actions/checkout@<40-char-sha>  # v3`.
