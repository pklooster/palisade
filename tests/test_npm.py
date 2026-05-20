from pathlib import Path

from palisade.models import RepoTarget
from palisade.scanners.npm import NpmLockfileScanner


def test_npm_scanner_finds_vulnerable_lodash(fixtures_dir, scan_ctx):
    target = RepoTarget(path=str(fixtures_dir / "vulnerable-npm-project"))
    scan_ctx.workspace = Path(target.path)
    findings = list(NpmLockfileScanner().scan(target, scan_ctx))
    assert any(f.rule_id == "npm.vulnerable-dependency" for f in findings), findings
    vuln = next(f for f in findings if f.rule_id == "npm.vulnerable-dependency")
    assert "lodash" in vuln.title.lower()


def test_npm_scanner_detects_typosquat(fixtures_dir, scan_ctx):
    target = RepoTarget(path=str(fixtures_dir / "vulnerable-npm-project"))
    findings = list(NpmLockfileScanner().scan(target, scan_ctx))
    assert any(f.rule_id == "npm.typosquat" for f in findings), findings


def test_npm_scanner_detects_postinstall(fixtures_dir, scan_ctx):
    target = RepoTarget(path=str(fixtures_dir / "vulnerable-npm-project"))
    findings = list(NpmLockfileScanner().scan(target, scan_ctx))
    assert any(f.rule_id == "npm.postinstall-script" for f in findings)
    assert any(f.rule_id == "npm.preinstall-fetches-remote" for f in findings)
