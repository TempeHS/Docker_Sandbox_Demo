"""Tests for reading Safety results in the static analyser."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from analyser.static_analyser import SecurityToolRunner  # noqa: E402

BANNER = "\n+=====+\nDEPRECATED: this command (`check`)\n+=====+\n"
VULN = {
    "vulnerability_id": "1",
    "package_name": "werkzeug",
    "analyzed_version": "2.3.7",
    "vulnerable_spec": ["<3.0.3"],
    "advisory": "Debugger flaw",
    "CVE": "CVE-2024-34069",
}


def run_with_output(monkeypatch, tmp_path, output):
    (tmp_path / "requirements.txt").write_text("Werkzeug==2.3.7\n")
    runner = SecurityToolRunner()
    runner.tools_available["safety"] = True
    monkeypatch.setattr(
        subprocess, "run",
        lambda *a, **k: subprocess.CompletedProcess(a, 64, output, ""))
    return runner.run_safety(str(tmp_path))


@pytest.mark.parametrize("wrap", ["", BANNER])
def test_findings_are_read_with_or_without_banner(monkeypatch, tmp_path, wrap):
    report = json.dumps({"vulnerabilities": [VULN]}, indent=4)
    findings = run_with_output(monkeypatch, tmp_path, wrap + report + wrap)
    assert len(findings) == 1
    assert findings[0].title == (
        "Vulnerable dependency: werkzeug 2.3.7 (CVE-2024-34069)")
    assert findings[0].rule_id == "1"
    assert "<3.0.3" in findings[0].remediation


@pytest.mark.parametrize("output", ["", BANNER, "{}", BANNER + "{broken"])
def test_unreadable_output_is_logged_as_error(
        monkeypatch, tmp_path, caplog, output):
    assert run_with_output(monkeypatch, tmp_path, output) == []
    assert "Could not read Safety results" in caplog.text
