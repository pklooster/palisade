from pathlib import Path

from palisade.models import RepoTarget, ScanContext
from palisade.scanners.secrets import SecretScanner


def test_secrets_scanner_finds_aws_and_github(fixtures_dir, tmp_path):
    target = RepoTarget(path=str(fixtures_dir / "leaky-repo"))
    ctx = ScanContext(workspace=Path(target.path), config={}, offline=True, intel_lookup=None)
    findings = list(SecretScanner().scan(target, ctx))
    ids = {f.rule_id for f in findings}
    assert "secrets.aws-access-key" in ids
    assert "secrets.github-pat" in ids
    assert "secrets.private-key" in ids


def test_secrets_are_redacted_in_evidence(fixtures_dir):
    target = RepoTarget(path=str(fixtures_dir / "leaky-repo"))
    ctx = ScanContext(workspace=Path(target.path), config={}, offline=True, intel_lookup=None)
    findings = list(SecretScanner().scan(target, ctx))
    for f in findings:
        for line in f.evidence:
            assert "AKIAIOSFODNN7EXAMPLE" not in line
            assert "ghp_abcdefghijklmnopqrstuvwxyzABCDEFGHIJ" not in line


def test_fingerprint_is_stable(fixtures_dir):
    target = RepoTarget(path=str(fixtures_dir / "leaky-repo"))
    ctx = ScanContext(workspace=Path(target.path), config={}, offline=True, intel_lookup=None)
    a = sorted((f.rule_id, f.fingerprint) for f in SecretScanner().scan(target, ctx))
    b = sorted((f.rule_id, f.fingerprint) for f in SecretScanner().scan(target, ctx))
    assert a == b
