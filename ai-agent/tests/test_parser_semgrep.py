from pathlib import Path
import sys

AI_AGENT_DIR = Path(__file__).resolve().parents[1]
if str(AI_AGENT_DIR) not in sys.path:
    sys.path.insert(0, str(AI_AGENT_DIR))

from parser import SASTParser


def test_parse_standard_semgrep_report_preserves_metadata():
    report = {
        "results": [
            {
                "check_id": "python.lang.security.audit.exec-detected",
                "path": "app/main.py",
                "start": {"line": 42},
                "extra": {
                    "severity": "ERROR",
                    "lines": "exec(user_input)",
                    "message": "Detected use of exec().",
                },
            }
        ]
    }

    findings = SASTParser.parse_raw_report(report)

    assert len(findings) == 1
    finding = findings[0]
    assert finding.source_tool == "semgrep"
    assert finding.severity == "HIGH"
    assert finding.file_path == "app/main.py"
    assert finding.line_number == 42
    assert finding.code_snippet == "exec(user_input)"
    assert finding.evidence == "Detected use of exec()."
