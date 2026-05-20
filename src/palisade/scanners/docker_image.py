"""Docker image scanner.

Reads a local Docker image (or pulls one via `docker save`) and matches
installed OS packages against the intel cache.
"""

from __future__ import annotations

from collections.abc import Iterable

from palisade.models import (
    Confidence,
    Finding,
    ImageTarget,
    Reference,
    ScanContext,
    Severity,
    Target,
)
from palisade.utils.docker_io import docker_available, open_image
from palisade.utils.fingerprint import fingerprint

# Map OS package source → OSV ecosystem name.
ECO_MAP = {"dpkg": "Debian", "apk": "Alpine", "rpm": "RedHat"}


class DockerImageScanner:
    name = "image"
    target_kinds = {"image"}

    def scan(self, target: Target, ctx: ScanContext) -> Iterable[Finding]:
        if not isinstance(target, ImageTarget):
            return
        if not docker_available() and not _looks_like_path(target.reference):
            return
        lookup = ctx.intel_lookup
        try:
            ctx_mgr = open_image(target.reference)
        except Exception as e:
            yield _scan_error(target, str(e))
            return
        with ctx_mgr as inv:
            for pkg in inv.packages:
                eco = ECO_MAP.get(pkg.source, "Debian")
                if lookup is None:
                    continue
                try:
                    advisories = lookup.find_advisories(eco, pkg.name, pkg.version)
                except Exception:
                    advisories = []
                for adv in advisories:
                    cve_aliases = [a for a in adv.aliases if a.startswith("CVE-")]
                    kev = any(lookup.is_kev(cve) for cve in cve_aliases) if lookup else False
                    sev = adv.severity if isinstance(adv.severity, str) else adv.severity.value
                    yield Finding(
                        rule_id="image.vulnerable-os-package",
                        scanner=self.name,
                        severity=Severity(sev),
                        confidence=Confidence.HIGH,
                        title=f"{adv.summary or adv.id} ({pkg.name} {pkg.version})",
                        description=adv.details or adv.summary,
                        target=ImageTarget(
                            reference=target.reference,
                            os_package=pkg.name,
                            os_package_version=pkg.version,
                        ),
                        references=[
                            Reference(
                                url=r.url if hasattr(r, "url") else r["url"], source=adv.source
                            )
                            for r in adv.references[:10]
                        ],
                        remediation=(
                            f"Upgrade {pkg.name} to {', '.join(adv.fixed_versions)}"
                            f" or rebuild on a newer base image."
                            if adv.fixed_versions
                            else "Rebuild on a newer base image that no longer ships the affected version."
                        ),
                        cwe=list(adv.cwe),
                        metadata={"advisory_id": adv.id, "kev": kev, "source": pkg.source},
                        fingerprint=fingerprint(adv.id, pkg.name, pkg.version),
                    )


def _looks_like_path(ref: str) -> bool:
    return ref.endswith(".tar") or ("/" in ref and ":" not in ref)


def _scan_error(target: ImageTarget, message: str) -> Finding:
    return Finding(
        rule_id="image.scan-failed",
        scanner="image",
        severity=Severity.INFO,
        title="Image scan failed",
        description=message,
        target=target,
        remediation="Ensure docker is installed and the image reference is accessible.",
    )
