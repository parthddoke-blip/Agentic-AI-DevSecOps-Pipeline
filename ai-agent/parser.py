import re
import json
from typing import List, Dict, Any
from schemas import NormalizedFinding

SECRET_PATTERNS = [
    re.compile(r'api[_-]?key\s*[:=]\s*["\']?[a-zA-Z0-9_\-]{16,}[-\'"]?', re.IGNORECASE),
    re.compile(r'password\s*[:=]\s*["\']?[^\s\'"]+["\']?', re.IGNORECASE),
    re.compile(r'bearer\s+[a-zA-Z0-9_\-\.]{20,}', re.IGNORECASE),
    re.compile(r'sk_live_[0-9a-zA-Z]{24}', re.IGNORECASE),
]

PII_PATTERNS = [
    re.compile(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b'),
    re.compile(r'\b\d{3}-\d{2}-\d{4}\b'), # SSN
]

def redact_sensitive_data(text: str) -> str:
    if not text:
        return text
    redacted = text
    for pattern in SECRET_PATTERNS:
        redacted = pattern.sub("[REDACTED_SECRET]", redacted)
    for pattern in PII_PATTERNS:
        redacted = pattern.sub("[REDACTED_PII]", redacted)
    return redacted

class SASTParser:
    @staticmethod
    def parse_raw_report(raw_data: Dict[str, Any]) -> List[NormalizedFinding]:
        findings = []
        # Support various JSON formats (Semgrep, SonarQube, custom SARIF-like)
        raw_findings = raw_data.get("findings", raw_data.get("results", raw_data.get("runs", [{}])[0].get("results", [])))
        
        for idx, item in enumerate(raw_findings):
            source_tool = item.get("tool", raw_data.get("tool", "generic_sast"))
            rule_id = item.get("rule_id", item.get("check_id", item.get("ruleId", f"RULE-{idx+1}")))
            severity_raw = str(item.get("severity", item.get("level", "MEDIUM"))).upper()
            
            # Map severity
            severity_map = {
                "CRITICAL": "CRITICAL",
                "HIGH": "HIGH",
                "ERROR": "HIGH",
                "MEDIUM": "MEDIUM",
                "WARNING": "MEDIUM",
                "LOW": "LOW",
                "NOTE": "INFO",
                "INFO": "INFO"
            }
            severity = severity_map.get(severity_raw, "MEDIUM")
            
            file_path = item.get("file", item.get("path", item.get("filename", "unknown_file")))
            line_number = item.get("line", item.get("start_line", item.get("line_number")))
            
            code_snippet = redact_sensitive_data(str(item.get("code", item.get("snippet", ""))))
            evidence = redact_sensitive_data(str(item.get("evidence", item.get("message", "No explicit evidence provided"))))
            
            finding_id = f"{source_tool}-{rule_id}-{file_path}-{line_number or 0}"
            # Clean finding_id
            finding_id = re.sub(r'[^a-zA-Z0-9_\-\.]', '_', finding_id)

            affected_component = item.get("component", file_path)
            exploitability_indicator = item.get("exploitability", "Unknown")

            finding = NormalizedFinding(
                finding_id=finding_id,
                source_tool=source_tool,
                rule_id=str(rule_id),
                severity=severity,
                file_path=str(file_path),
                line_number=int(line_number) if line_number is not None else None,
                code_snippet=code_snippet,
                evidence=evidence,
                affected_component=str(affected_component),
                exploitability_indicator=str(exploitability_indicator)
            )
            findings.append(finding)

        return SASTParser.deduplicate_and_prioritize(findings)

    @staticmethod
    def parse_zap_report(zap_data: Dict[str, Any]) -> List[NormalizedFinding]:
        findings = []
        # ZAP baseline scan typically uses a structure where findings are under site[].alerts[]
        sites = zap_data.get("site", [])
        for site in sites:
            alerts = site.get("alerts", [])
            for alert in alerts:
                # Map ZAP risk/reliability levels
                risk = alert.get("risk", "Medium")
                severity_map = {
                    "High": "HIGH",
                    "Medium": "MEDIUM",
                    "Low": "LOW",
                    "Informational": "INFO"
                }
                severity = severity_map.get(risk, "MEDIUM")
                
                finding_id = f"ZAP-{alert.get('pluginId')}-{alert.get('alert')}"
                finding_id = re.sub(r'[^a-zA-Z0-9_\-\.]', '_', finding_id)
                
                # ZAP might report multiple instances, take the first one for location
                instances = alert.get("instances", [])
                location = instances[0] if instances else {}
                file_path = location.get("uri", "unknown_url")
                
                finding = NormalizedFinding(
                    finding_id=finding_id,
                    source_tool="ZAP",
                    rule_id=str(alert.get("pluginId")),
                    severity=severity,
                    file_path=file_path,
                    line_number=None, # ZAP alerts don't have line numbers
                    code_snippet=None,
                    evidence=redact_sensitive_data(alert.get("desc", "No description")),
                    affected_component=file_path,
                    exploitability_indicator=alert.get("otherInfo", "Unknown")
                )
                findings.append(finding)
        return findings
