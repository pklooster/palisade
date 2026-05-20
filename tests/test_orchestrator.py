from pathlib import Path

from palisade.config import Config
from palisade.orchestrator import Palisade


def _config(tmp_path: Path, enabled: list[str]) -> Config:
    cfg = Config()
    cfg.intel.cache_dir = str(tmp_path / "cache")
    cfg.intel.offline = True
    cfg.scanners.enabled = enabled
    return cfg


def test_orchestrator_discovers_builtin_scanners(tmp_path):
    p = Palisade(_config(tmp_path, ["npm"]))
    names = p.list_scanners()
    for expected in ("npm", "secrets", "dockerfile", "image", "github"):
        assert expected in names


def test_orchestrator_scan_clean_repo(tmp_path):
    (tmp_path / "ok.txt").write_text("hello world")
    p = Palisade(_config(tmp_path, ["npm", "secrets", "dockerfile"]))
    run = p.scan_repo(tmp_path)
    assert run.findings == []
    assert run.errors == []
    assert "secrets" in run.scanners_run


def test_orchestrator_skips_unknown_scanner(tmp_path):
    p = Palisade(_config(tmp_path, ["nonexistent"]))
    run = p.scan_repo(tmp_path)
    assert run.errors == []
