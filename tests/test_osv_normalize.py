import json

from palisade.intel.normalize import normalize_osv
from palisade.models import Severity


def test_normalize_osv_sample(fixtures_dir):
    record = json.loads((fixtures_dir / "osv_sample.json").read_text())
    advisories = normalize_osv(record)
    assert len(advisories) == 1
    adv = advisories[0]
    assert adv.id == "GHSA-fixture-0001"
    assert adv.ecosystem == "npm"
    assert adv.package == "lodash"
    assert "CVE-2019-10744" in adv.aliases
    sev = adv.severity if isinstance(adv.severity, str) else adv.severity.value
    assert Severity(sev) == Severity.HIGH
    assert adv.affected and adv.affected[0].fixed == "4.17.12"
    assert "CWE-1321" in adv.cwe


def test_cache_finds_advisory_for_vulnerable_version(seeded_cache):
    found = seeded_cache.find_advisories("npm", "lodash", "4.17.10")
    assert len(found) == 1
    assert found[0].id == "GHSA-fixture-0001"


def test_cache_skips_fixed_version(seeded_cache):
    found = seeded_cache.find_advisories("npm", "lodash", "4.17.21")
    assert found == []
