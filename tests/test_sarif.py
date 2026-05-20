import io
import json

from palisade.models import (
    FileTarget,
    Finding,
    ScanRun,
    Severity,
)
from palisade.reporters.sarif import SARIFReporter


def test_sarif_minimum_schema_fields():
    run = ScanRun(
        findings=[
            Finding(
                rule_id="test.rule",
                scanner="test",
                severity=Severity.HIGH,
                title="Test finding",
                target=FileTarget(path="src/app.py", line=10),
                remediation="Do the thing.",
            )
        ],
        scanners_run=["test"],
    )
    buf = io.StringIO()
    SARIFReporter().render(run, buf)
    payload = json.loads(buf.getvalue())
    assert payload["$schema"].startswith("https://json.schemastore.org/sarif")
    assert payload["version"] == "2.1.0"
    assert len(payload["runs"]) == 1
    sarif_run = payload["runs"][0]
    assert sarif_run["tool"]["driver"]["name"] == "Palisade"
    assert sarif_run["tool"]["driver"]["rules"][0]["id"] == "test.rule"
    assert sarif_run["results"][0]["ruleId"] == "test.rule"
    assert sarif_run["results"][0]["level"] == "error"
    assert sarif_run["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"] == 10


def test_sarif_empty_run_is_well_formed():
    run = ScanRun()
    buf = io.StringIO()
    SARIFReporter().render(run, buf)
    payload = json.loads(buf.getvalue())
    assert payload["runs"][0]["results"] == []
    assert payload["runs"][0]["tool"]["driver"]["rules"] == []
