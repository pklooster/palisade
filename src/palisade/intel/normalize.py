"""Normalize OSV / GHSA / NVD records into our canonical Advisory model."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from palisade.models import (
    CVSS,
    Advisory,
    AffectedRange,
    Exploitability,
    Reference,
    Severity,
)

_OSV_TO_PKG_ECOSYSTEM = {
    "npm": "npm",
    "pypi": "PyPI",
    "go": "Go",
    "maven": "Maven",
    "rubygems": "RubyGems",
    "crates.io": "crates.io",
    "nuget": "NuGet",
    "packagist": "Packagist",
    "debian": "Debian",
    "alpine": "Alpine",
    "ubuntu": "Ubuntu",
}


def normalize_osv(record: dict[str, Any]) -> list[Advisory]:
    """One OSV record may cover multiple packages; emit one Advisory per (id, package)."""
    out: list[Advisory] = []
    osv_id = record["id"]
    summary = record.get("summary", "")
    details = record.get("details", "")
    published = _parse_dt(record.get("published"))
    modified = _parse_dt(record.get("modified"))
    aliases = list(record.get("aliases", []))
    severity = _severity_from_osv(record)
    cvss = _cvss_from_osv(record)
    refs = [Reference(url=r["url"], source="osv") for r in record.get("references", [])]
    cwe = _cwe_from_db_specific(record.get("database_specific", {}))
    withdrawn = "withdrawn" in record

    for affected in record.get("affected", []):
        pkg = affected.get("package", {})
        ecosystem = _OSV_TO_PKG_ECOSYSTEM.get(
            pkg.get("ecosystem", "").lower(), pkg.get("ecosystem", "")
        )
        name = pkg.get("name", "")
        if not name:
            continue
        ranges = _ranges_from_osv(affected.get("ranges", []))
        fixed = sorted({r.fixed for r in ranges if r.fixed})
        out.append(
            Advisory(
                id=osv_id,
                aliases=aliases,
                ecosystem=ecosystem,
                package=name,
                summary=summary,
                details=details,
                severity=severity,
                cvss=cvss,
                affected=ranges,
                fixed_versions=fixed,
                references=refs,
                published=published,
                modified=modified,
                source="osv",
                cwe=cwe,
                withdrawn=withdrawn,
                exploitability=Exploitability(),
            )
        )
    return out


def normalize_ghsa(record: dict[str, Any]) -> list[Advisory]:
    out: list[Advisory] = []
    ghsa_id = record["ghsa_id"]
    summary = record.get("summary", "")
    details = record.get("description", "")
    published = _parse_dt(record.get("published_at"))
    modified = _parse_dt(record.get("updated_at"))
    aliases = list(record.get("identifiers", []) or [])
    aliases = [a["value"] if isinstance(a, dict) else a for a in aliases]
    severity = _severity_from_ghsa(record.get("severity", "MEDIUM"))
    cvss = _cvss_from_ghsa(record.get("cvss") or {})
    refs = [Reference(url=r["url"], source="ghsa") for r in record.get("references", [])]
    cwe = [c.get("cwe_id", "") for c in record.get("cwes", []) if c.get("cwe_id")]

    for vuln in record.get("vulnerabilities", []):
        pkg = vuln.get("package", {})
        ecosystem = pkg.get("ecosystem", "")
        name = pkg.get("name", "")
        if not name:
            continue
        ranges = (
            [AffectedRange(introduced=vuln.get("first_patched_version", {}).get("identifier"))]
            if vuln.get("first_patched_version")
            else []
        )
        fixed = [r.introduced for r in ranges if r.introduced]
        out.append(
            Advisory(
                id=ghsa_id,
                aliases=aliases,
                ecosystem=ecosystem,
                package=name,
                summary=summary,
                details=details,
                severity=severity,
                cvss=cvss,
                affected=ranges,
                fixed_versions=fixed,
                references=refs,
                published=published,
                modified=modified,
                source="ghsa",
                cwe=cwe,
                withdrawn=False,
                exploitability=Exploitability(),
            )
        )
    return out


def normalize_nvd(record: dict[str, Any]) -> Advisory | None:
    """NVD CVE 2.0 record → Advisory. NVD is package-agnostic, so package='*'."""
    cve = record.get("cve", record)
    cve_id = cve.get("id")
    if not cve_id:
        return None
    descs = cve.get("descriptions", [])
    summary = next((d["value"] for d in descs if d.get("lang") == "en"), "")
    metrics = cve.get("metrics", {})
    cvss = _cvss_from_nvd(metrics)
    severity = _severity_from_cvss(cvss.score) if cvss else Severity.MEDIUM
    refs = [Reference(url=r["url"], source="nvd") for r in cve.get("references", [])]
    published = _parse_dt(cve.get("published"))
    modified = _parse_dt(cve.get("lastModified"))
    cwe: list[str] = []
    for w in cve.get("weaknesses", []):
        for d in w.get("description", []):
            if d.get("value"):
                cwe.append(d["value"])
    return Advisory(
        id=cve_id,
        aliases=[cve_id],
        ecosystem="*",
        package="*",
        summary=summary,
        details="",
        severity=severity,
        cvss=cvss,
        affected=[],
        fixed_versions=[],
        references=refs,
        published=published,
        modified=modified,
        source="nvd",
        cwe=cwe,
        withdrawn=cve.get("vulnStatus", "").lower() == "rejected",
        exploitability=Exploitability(),
    )


# ---- helpers -------------------------------------------------------------


def _ranges_from_osv(ranges: list[dict[str, Any]]) -> list[AffectedRange]:
    out: list[AffectedRange] = []
    for r in ranges:
        intro = fixed = last = limit = None
        for event in r.get("events", []):
            if "introduced" in event:
                intro = event["introduced"]
            if "fixed" in event:
                fixed = event["fixed"]
            if "last_affected" in event:
                last = event["last_affected"]
            if "limit" in event:
                limit = event["limit"]
        out.append(AffectedRange(introduced=intro, fixed=fixed, last_affected=last, limit=limit))
    return out


def _parse_dt(s: str | None) -> datetime | None:
    if not s:
        return None
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None


def _severity_from_osv(record: dict[str, Any]) -> Severity:
    db = record.get("database_specific", {})
    if "severity" in db:
        return _severity_from_string(db["severity"])
    sevs = record.get("severity", [])
    if sevs and isinstance(sevs, list):
        s = sevs[0]
        if s.get("type") == "CVSS_V3":
            return _severity_from_cvss(_cvss_score(s.get("score", "")))
    return Severity.MEDIUM


def _severity_from_ghsa(s: str) -> Severity:
    return _severity_from_string(s)


def _severity_from_string(s: str) -> Severity:
    s_low = s.lower()
    if s_low.startswith(("crit",)):
        return Severity.CRITICAL
    if s_low.startswith(("high",)):
        return Severity.HIGH
    if s_low.startswith(("med", "moder")):
        return Severity.MEDIUM
    if s_low.startswith(("low",)):
        return Severity.LOW
    return Severity.INFO


def _severity_from_cvss(score: float | None) -> Severity:
    if score is None:
        return Severity.MEDIUM
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    if score > 0:
        return Severity.LOW
    return Severity.INFO


def _cvss_score(vector: str) -> float | None:
    try:
        for part in vector.split("/"):
            if part.startswith("B:") or part.startswith("CVSS:"):
                continue
        return None
    except Exception:
        return None


def _cvss_from_osv(record: dict[str, Any]) -> CVSS | None:
    sevs = record.get("severity", [])
    for s in sevs or []:
        if s.get("type", "").startswith("CVSS"):
            vec = s.get("score", "")
            return CVSS(version=s["type"], vector=vec, score=0.0)
    return None


def _cvss_from_ghsa(payload: dict[str, Any]) -> CVSS | None:
    if not payload or "score" not in payload:
        return None
    return CVSS(
        version="3.1",
        vector=payload.get("vector_string", ""),
        score=float(payload["score"]),
    )


def _cvss_from_nvd(metrics: dict[str, Any]) -> CVSS | None:
    for key, version in (("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0")):
        items = metrics.get(key, [])
        if items:
            cvss = items[0].get("cvssData", {})
            return CVSS(
                version=version,
                vector=cvss.get("vectorString", ""),
                score=float(cvss.get("baseScore", 0.0)),
            )
    return None


def _cwe_from_db_specific(db: dict[str, Any]) -> list[str]:
    cwes = db.get("cwe_ids") or db.get("cwes") or []
    return [str(c) for c in cwes]


# ---- round-trip helpers --------------------------------------------------


def advisory_to_dict(adv: Advisory) -> dict[str, Any]:
    return adv.model_dump(mode="json")


def dict_to_advisory(data: dict[str, Any]) -> Advisory:
    return Advisory.model_validate(data)
