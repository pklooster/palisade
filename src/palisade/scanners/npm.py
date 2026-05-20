"""npm scanner: parses package.json + lockfiles, queries intel cache, applies heuristics."""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from palisade.models import (
    Confidence,
    FileTarget,
    Finding,
    PackageTarget,
    Reference,
    ScanContext,
    Severity,
    Target,
)
from palisade.scanners.base import load_rules
from palisade.utils.fingerprint import fingerprint

LOCKFILE_NAMES = ("package-lock.json", "npm-shrinkwrap.json")
# Top-1k npm packages used for typosquat detection. The shipped list is a
# minimal curated set; extend via `palisade.yaml -> scanners.npm.typosquat_list`.
POPULAR_NPM = {
    "react",
    "react-dom",
    "lodash",
    "express",
    "axios",
    "vue",
    "next",
    "webpack",
    "typescript",
    "eslint",
    "babel",
    "prettier",
    "jest",
    "mocha",
    "chai",
    "moment",
    "moment-timezone",
    "dayjs",
    "luxon",
    "ramda",
    "uuid",
    "chalk",
    "commander",
    "yargs",
    "minimist",
    "request",
    "node-fetch",
    "got",
    "undici",
    "socket.io",
    "mongoose",
    "sequelize",
    "knex",
    "pg",
    "mysql",
    "mysql2",
    "redis",
    "ioredis",
    "bcrypt",
    "bcryptjs",
    "jsonwebtoken",
    "passport",
    "dotenv",
    "winston",
    "pino",
    "morgan",
    "cors",
    "helmet",
    "body-parser",
    "multer",
    "joi",
    "yup",
    "zod",
    "ajv",
    "tslib",
    "fs-extra",
    "glob",
    "rimraf",
    "cross-env",
    "nodemon",
    "pm2",
    "tsx",
    "esbuild",
    "swc",
    "rollup",
    "vite",
    "parcel",
    "tailwindcss",
    "postcss",
    "autoprefixer",
    "stylelint",
    "husky",
    "lint-staged",
    "@types/node",
    "@types/react",
    "@types/express",
    "@types/lodash",
    "graphql",
    "apollo-server",
    "apollo-client",
    "prisma",
    "@prisma/client",
    "drizzle-orm",
    "kysely",
    "openai",
    "anthropic",
    "stripe",
    "twilio",
    "sendgrid",
}


class NpmLockfileScanner:
    name = "npm"
    target_kinds = {"repo"}

    def __init__(self) -> None:
        self._heuristics = {r["id"]: r for r in load_rules("npm_suspicious.yaml")}

    def scan(self, target: Target, ctx: ScanContext) -> Iterable[Finding]:
        if not hasattr(target, "path"):
            return
        root = Path(target.path)
        lookup = ctx.intel_lookup
        for lockfile in _find_lockfiles(root):
            try:
                payload = json.loads(lockfile.read_text())
            except (OSError, json.JSONDecodeError):
                continue
            rel = str(lockfile.relative_to(root))
            for name, version in _iter_lockfile_packages(payload):
                yield from self._scan_package(name, version, rel, lookup, ctx)
        pkg_json = root / "package.json"
        if pkg_json.is_file():
            yield from self._scan_package_json(pkg_json, root)

    def _scan_package(
        self,
        name: str,
        version: str,
        lockfile: str,
        lookup: Any,
        ctx: ScanContext,
    ) -> Iterable[Finding]:
        if name in POPULAR_NPM:
            pass  # don't run typosquat against itself
        else:
            close = _closest_popular(name)
            if close is not None:
                rule = self._heuristics["npm.typosquat"]
                yield Finding(
                    rule_id=rule["id"],
                    scanner=self.name,
                    severity=Severity(rule["severity"]),
                    confidence=Confidence.MEDIUM,
                    title=rule["description"],
                    description=f"`{name}` is similar to popular package `{close}`.",
                    target=PackageTarget(
                        ecosystem="npm", name=name, version=version, lockfile=lockfile
                    ),
                    remediation=rule["remediation"],
                    fingerprint=fingerprint(rule["id"], name, version),
                )

        if lookup is None:
            return
        try:
            advisories = lookup.find_advisories("npm", name, version)
        except Exception:
            advisories = []
        for adv in advisories:
            rule = self._heuristics["npm.vulnerable-dependency"]
            cve_aliases = [a for a in adv.aliases if a.startswith("CVE-")]
            kev = any(lookup.is_kev(cve) for cve in cve_aliases) if lookup else False
            sev = adv.severity if isinstance(adv.severity, str) else adv.severity.value
            yield Finding(
                rule_id=rule["id"],
                scanner=self.name,
                severity=Severity(sev),
                confidence=Confidence.HIGH,
                title=f"{adv.summary or adv.id} ({name}@{version})",
                description=adv.details or adv.summary,
                target=PackageTarget(
                    ecosystem="npm", name=name, version=version, lockfile=lockfile
                ),
                references=[
                    Reference(url=r.url if hasattr(r, "url") else r["url"], source=adv.source)
                    for r in adv.references[:10]
                ],
                remediation=(
                    f"Upgrade to {', '.join(adv.fixed_versions)}."
                    if adv.fixed_versions
                    else rule["remediation"]
                ),
                cwe=list(adv.cwe),
                metadata={"advisory_id": adv.id, "kev": kev},
                fingerprint=fingerprint(adv.id, name, version),
            )

    def _scan_package_json(self, path: Path, root: Path) -> Iterable[Finding]:
        try:
            payload = json.loads(path.read_text())
        except (OSError, json.JSONDecodeError):
            return
        scripts = payload.get("scripts", {}) or {}
        rel = str(path.relative_to(root))
        for hook in ("preinstall", "install", "postinstall"):
            cmd = scripts.get(hook)
            if not cmd:
                continue
            rule = self._heuristics["npm.postinstall-script"]
            yield Finding(
                rule_id=rule["id"],
                scanner=self.name,
                severity=Severity(rule["severity"]),
                confidence=Confidence.HIGH,
                title=f"{hook} script in package.json",
                description=f"`{hook}` runs: {cmd}",
                target=FileTarget(path=rel),
                evidence=[f"{hook}: {cmd[:200]}"],
                remediation=rule["remediation"],
                fingerprint=fingerprint(rule["id"], rel, hook),
            )
            if re.search(self._heuristics["npm.preinstall-fetches-remote"]["pattern"], cmd):
                fetch_rule = self._heuristics["npm.preinstall-fetches-remote"]
                yield Finding(
                    rule_id=fetch_rule["id"],
                    scanner=self.name,
                    severity=Severity(fetch_rule["severity"]),
                    confidence=Confidence.HIGH,
                    title=fetch_rule["description"],
                    description=f"`{hook}` fetches a remote URL: {cmd}",
                    target=FileTarget(path=rel),
                    evidence=[cmd[:200]],
                    remediation=fetch_rule["remediation"],
                    fingerprint=fingerprint(fetch_rule["id"], rel, hook),
                )


def _find_lockfiles(root: Path) -> list[Path]:
    out: list[Path] = []
    for name in LOCKFILE_NAMES:
        path = root / name
        if path.is_file():
            out.append(path)
    return out


def _iter_lockfile_packages(payload: dict) -> Iterable[tuple[str, str]]:
    # npm v7+ ("packages" key) and v6 ("dependencies" key).
    seen: set[tuple[str, str]] = set()
    pkgs = payload.get("packages") or {}
    for key, meta in pkgs.items():
        if not key:
            continue  # root package
        name = meta.get("name")
        if not name:
            # key looks like "node_modules/foo" or "node_modules/foo/node_modules/bar"
            name = key.rsplit("node_modules/", 1)[-1]
        version = meta.get("version")
        if name and version and (name, version) not in seen:
            seen.add((name, version))
            yield name, version
    for name, meta in (payload.get("dependencies") or {}).items():
        version = meta.get("version") if isinstance(meta, dict) else None
        if version and (name, version) not in seen:
            seen.add((name, version))
            yield name, version
        for sub_name, sub_version in _iter_v6_subs(meta):
            if (sub_name, sub_version) not in seen:
                seen.add((sub_name, sub_version))
                yield sub_name, sub_version


def _iter_v6_subs(meta: Any) -> Iterable[tuple[str, str]]:
    if not isinstance(meta, dict):
        return
    for sub_name, sub_meta in (meta.get("dependencies") or {}).items():
        if isinstance(sub_meta, dict) and "version" in sub_meta:
            yield sub_name, sub_meta["version"]
            yield from _iter_v6_subs(sub_meta)


def _closest_popular(name: str, max_distance: int = 2) -> str | None:
    if not name or len(name) < 4:
        return None
    name = name.lower()
    if name in POPULAR_NPM:
        return None
    for popular in POPULAR_NPM:
        if abs(len(popular) - len(name)) > max_distance:
            continue
        d = _levenshtein(name, popular, max_distance)
        if 0 < d <= max_distance:
            return popular
    return None


def _levenshtein(a: str, b: str, max_d: int) -> int:
    if a == b:
        return 0
    if abs(len(a) - len(b)) > max_d:
        return max_d + 1
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        cur = [i] + [0] * len(b)
        best_in_row = cur[0]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            best_in_row = min(best_in_row, cur[j])
        if best_in_row > max_d:
            return max_d + 1
        prev = cur
    return prev[-1]
