import pytest
from parser import SASTParser, redact_sensitive_data
from schemas import NormalizedFinding

def test_redact_sensitive_data():
    sample = "api_key = 'mock_live_key_1234567890abcdef12345678' and email=test@example.com"
    redacted = redact_sensitive_data(sample)
    assert "[REDACTED_SECRET]" in redacted
    assert "[REDACTED_PII]" in redacted
    assert "sk_live_" not in redacted
    assert "test@example.com" not in redacted

def test_parser_normalization_and_prioritization():
    raw_report = {
        "tool": "test-scanner",
        "findings": [
            {
                "rule_id": "RULE-LOW",
                "severity": "LOW",
                "file": "app.js",
                "line": 10,
                "code": "console.log('test');",
                "evidence": "Low finding"
            },
            {
                "rule_id": "RULE-CRIT",
                "severity": "CRITICAL",
                "file": "server.js",
                "line": 20,
                "code": "eval(req.body.code);",
                "evidence": "Critical finding"
            }
        ]
    }
    findings = SASTParser.parse_raw_report(raw_report)
    assert len(findings) == 2
    # Verify prioritization sorting (Critical first)
    assert findings[0].severity == "CRITICAL"
    assert findings[1].severity == "LOW"
    assert findings[0].rule_id == "RULE-CRIT"
