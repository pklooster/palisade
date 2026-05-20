from pathlib import Path

from palisade.models import RepoTarget, ScanContext
from palisade.scanners.dockerfile import DockerfileScanner


def test_dockerfile_scanner_flags_bad_dockerfile(fixtures_dir):
    target = RepoTarget(path=str(fixtures_dir / "bad-dockerfile"))
    ctx = ScanContext(workspace=Path(target.path), config={}, offline=True, intel_lookup=None)
    findings = list(DockerfileScanner().scan(target, ctx))
    ids = {f.rule_id for f in findings}
    assert "dockerfile.latest-tag" in ids
    assert "dockerfile.add-from-http" in ids
    assert "dockerfile.secret-in-env" in ids
    assert "dockerfile.user-root" in ids
    assert "dockerfile.curl-pipe-sh" in ids
