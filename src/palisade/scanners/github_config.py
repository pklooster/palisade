"""GitHub repository posture scanner.

Checks:
  - Branch protection on default branch.
  - CODEOWNERS file presence.
  - Workflow permissions (top-level `permissions:` block).
  - Unpinned action references in .github/workflows/*.yml.

Token is read from $GITHUB_TOKEN / $GH_TOKEN. Unauthenticated runs work for
public repos with reduced rate limits.
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterable
from pathlib import Path

import yaml

from palisade.models import (
    Confidence,
    FileTarget,
    Finding,
    GitHubTarget,
    Reference,
    ScanContext,
    Severity,
    Target,
)
from palisade.utils.fingerprint import fingerprint
from palisade.utils.github_api import GitHubClient

# A "pinned" action ref is one that uses a 40-char SHA. `@v3` and `@main` are unpinned.
UNPINNED_ACTION = re.compile(r"uses:\s*([^\s@]+)@([^\s#]+)")
SHA_RE = re.compile(r"^[a-f0-9]{40}$")


class GitHubConfigScanner:
    name = "github"
    target_kinds = {"repo", "github"}

    def scan(self, target: Target, ctx: ScanContext) -> Iterable[Finding]:
        if isinstance(target, GitHubTarget):
            yield from self._scan_remote(target, ctx)
        elif hasattr(target, "path"):
            yield from self._scan_local(Path(target.path))

    # ---- local: scan .github/workflows/*.yml --------------------------

    def _scan_local(self, root: Path) -> Iterable[Finding]:
        wf_dir = root / ".github" / "workflows"
        if not wf_dir.is_dir():
            return
        for wf in sorted(wf_dir.glob("*.y*ml")):
            rel = str(wf.relative_to(root))
            try:
                contents = wf.read_text()
            except OSError:
                continue
            try:
                parsed = yaml.safe_load(contents) or {}
            except yaml.YAMLError:
                parsed = {}
            if not isinstance(parsed, dict):
                parsed = {}
            yield from self._check_permissions(parsed, rel, wf)
            yield from self._check_unpinned_actions(contents, rel)

    def _check_permissions(self, parsed: dict, rel: str, wf: Path) -> Iterable[Finding]:
        if "permissions" not in parsed:
            yield Finding(
                rule_id="github.workflow-no-permissions",
                scanner=self.name,
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                title="GitHub Actions workflow has no top-level permissions",
                description=(
                    "Without an explicit `permissions:` block the workflow inherits"
                    " the default GITHUB_TOKEN permissions, which can be write-all."
                ),
                target=FileTarget(path=rel),
                evidence=[wf.name],
                remediation=(
                    "Add a top-level `permissions:` block scoped to the minimum needed,"
                    " e.g. `permissions: { contents: read }`."
                ),
                references=[
                    Reference(
                        url="https://docs.github.com/en/actions/security-guides/automatic-token-authentication"
                    )
                ],
                fingerprint=fingerprint("github.workflow-no-permissions", rel),
            )
        elif parsed.get("permissions") == "write-all":
            yield Finding(
                rule_id="github.workflow-write-all",
                scanner=self.name,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                title="GitHub Actions workflow grants write-all permissions",
                description="`permissions: write-all` grants all scopes to GITHUB_TOKEN.",
                target=FileTarget(path=rel),
                remediation="Scope to the minimum needed (e.g., `contents: read`).",
                fingerprint=fingerprint("github.workflow-write-all", rel),
            )

    def _check_unpinned_actions(self, contents: str, rel: str) -> Iterable[Finding]:
        for lineno, line in enumerate(contents.splitlines(), start=1):
            m = UNPINNED_ACTION.search(line)
            if not m:
                continue
            action, ref = m.group(1), m.group(2)
            if action.startswith("./") or action.startswith("docker://"):
                continue
            if SHA_RE.match(ref):
                continue
            yield Finding(
                rule_id="github.unpinned-action",
                scanner=self.name,
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                title=f"Unpinned GitHub Action: {action}@{ref}",
                description=(
                    f"Action `{action}` is referenced by tag/branch `{ref}` instead of a"
                    " 40-character commit SHA. A compromised maintainer could move the tag"
                    " to point at malicious code."
                ),
                target=FileTarget(path=rel, line=lineno),
                evidence=[line.strip()[:200]],
                remediation=(
                    f"Pin to a SHA: `uses: {action}@<40-char-sha>  # {ref}`."
                    " Use Dependabot to keep the pin updated."
                ),
                references=[
                    Reference(
                        url="https://docs.github.com/en/actions/security-guides/security-hardening-for-github-actions#using-third-party-actions"
                    )
                ],
                fingerprint=fingerprint("github.unpinned-action", rel, str(lineno), action, ref),
            )

    # ---- remote: hit the GitHub API -----------------------------------

    def _scan_remote(self, target: GitHubTarget, ctx: ScanContext) -> Iterable[Finding]:
        token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
        with GitHubClient(token=token) as client:
            repo = client.repo(target.owner, target.repo)
            if repo is None:
                return
            default_branch = repo.get("default_branch", "main")
            # Branch-protection API requires push access. Without a token we cannot
            # tell "no protection" from "API refused us" — skip the check rather
            # than emit a misleading HIGH finding.
            if token is None:
                yield Finding(
                    rule_id="github.branch-protection-check-skipped",
                    scanner=self.name,
                    severity=Severity.INFO,
                    confidence=Confidence.HIGH,
                    title="Branch protection check skipped (no GitHub token)",
                    description=(
                        "Set $GITHUB_TOKEN to enable the branch-protection check."
                        " Without auth the API returns 401 regardless of actual protection state."
                    ),
                    target=GitHubTarget(owner=target.owner, repo=target.repo, ref=default_branch),
                    remediation="Run with `GITHUB_TOKEN=<pat> palisade scan github ...`.",
                    fingerprint=fingerprint(
                        "github.branch-protection-check-skipped", target.owner, target.repo
                    ),
                )
            elif not client.branch_protection(target.owner, target.repo, default_branch):
                yield Finding(
                    rule_id="github.no-branch-protection",
                    scanner=self.name,
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    title=f"No branch protection on default branch ({default_branch})",
                    description=(
                        "The default branch is not protected; force-pushes and unreviewed"
                        " merges are possible."
                    ),
                    target=GitHubTarget(owner=target.owner, repo=target.repo, ref=default_branch),
                    remediation=(
                        "Enable branch protection: required reviews, no force-pushes,"
                        " and required status checks."
                    ),
                    references=[
                        Reference(
                            url="https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/about-protected-branches"
                        )
                    ],
                    fingerprint=fingerprint(
                        "github.no-branch-protection", target.owner, target.repo
                    ),
                )
            if not client.codeowners(target.owner, target.repo):
                yield Finding(
                    rule_id="github.no-codeowners",
                    scanner=self.name,
                    severity=Severity.LOW,
                    title="Repository has no CODEOWNERS file",
                    description="CODEOWNERS routes review requests to maintainers automatically.",
                    target=GitHubTarget(owner=target.owner, repo=target.repo),
                    remediation="Add a .github/CODEOWNERS file specifying review owners.",
                    fingerprint=fingerprint("github.no-codeowners", target.owner, target.repo),
                )
