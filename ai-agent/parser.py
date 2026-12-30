import re
from typing import Any, Dict, List, Optional
from schemas import NormalizedFinding

SECRET_PATTERNS = [
    re.compile(r'api[_-]?key\s*[:=]\s*["\']?[a-zA-Z0-9_\-]{16,}[-\'"]?', re.IGNORECASE),
    re.compile(r'password\s*[:=]\s*["\']?[^\s\'"]+["\']?', re.IGNORECASE),
    re.compile(r'bearer\s+[a-zA-Z0-9_\-\.]{20,}', re.IGNORECASE),
    re.compile(r'sk_live_[0-9a-zA-Z]{24}', re.IGNORECASE),
]

PII_PATTERNS = [
    re.compile(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b'),
    re.compile(r'\b\d{3}-\d{2}-\d{4}\b'),  # SSN
]

SEVERITY_MAP = {
    "CRITICAL": "CRITICAL",
    "HIGH": "HIGH",
    "ERROR": "HIGH",
    "MEDIUM": "MEDIUM",
    "WARNING": "MEDIUM",
    "LOW": "LOW",
    "NOTE": "INFO",
    "INFO": "INFO",
}

SEVERITY_WEIGHTS = {
    "CRITICAL": 5,
    "HIGH": 4,
    "MEDIUM": 3,
    "LOW": 2,
    "INFO": 1,
}


def redact_sensitive_data(text: str) -> str:
    if not text:
        return text
    redacted = text
    for pattern in SECRET_PATTERNS:
        redacted = pattern.sub("[REDACTED_SECRET]", redacted)
    for pattern in PII_PATTERNS:
        redacted = pattern.sub("[REDACTED_PII]", redacted)
    return redacted


def _parse_line_number(value: Any) -> Optional[int]:
    if value is None or isinstance(value, bool):
        return None
    try:
        parsed = int(value)
        return parsed if parsed >= 0 else None
    except (TypeError, ValueError):
        return None


def _extract_raw_findings(raw_data: Any) -> List[Dict[str, Any]]:
    if not isinstance(raw_data, dict):
        return []

    if isinstance(raw_data.get("findings"), list):
        findings = []
        for item in raw_data["findings"]:
            if not isinstance(item, dict):
                raise ValueError("Each finding entry must be an object")
            findings.append(item)
        return findings

    if isinstance(raw_data.get("results"), list):
        semgrep_findings: List[Dict[str, Any]] = []
        for item in raw_data["results"]:
            if not isinstance(item, dict):
                raise ValueError("Each finding entry must be an object")
            enriched = dict(item)
            if "check_id" in item or "extra" in item:
                enriched.setdefault("tool", "semgrep")
                enriched.setdefault("rule_id", item.get("check_id"))
                enriched.setdefault("file_path", item.get("path"))

                start = item.get("start")
                if isinstance(start, dict) and start.get("line") is not None:
                    enriched.setdefault("line_number", start.get("line"))

                extra = item.get("extra")
                if isinstance(extra, dict):
                    if extra.get("severity"):
                        enriched.setdefault("severity", extra["severity"])
                    if extra.get("lines"):
                        enriched.setdefault("code_snippet", extra["lines"])
                    if extra.get("message"):
                        enriched.setdefault("evidence", extra["message"])

            semgrep_findings.append(enriched)
        return semgrep_findings

    runs = raw_data.get("runs")
    if isinstance(runs, list):
        sarif_findings: List[Dict[str, Any]] = []
        for run in runs:
            if not isinstance(run, dict):
                continue
            tool_name = (
                run.get("tool", {})
                .get("driver", {})
                .get("name")
                if isinstance(run.get("tool"), dict)
                else None
            )
            results = run.get("results")
            if not isinstance(results, list):
                continue
            for res in results:
                if not isinstance(res, dict):
                    continue
                enriched = dict(res)
                if tool_name and "tool" not in enriched:
                    enriched["tool"] = tool_name

                locations = res.get("locations")
                if isinstance(locations, list) and locations and isinstance(locations[0], dict):
                    phys = locations[0].get("physicalLocation", {})
                    if isinstance(phys, dict):
                        artifact = phys.get("artifactLocation", {})
                        if isinstance(artifact, dict) and artifact.get("uri"):
                            enriched.setdefault("file_path", artifact["uri"])
                        region = phys.get("region", {})
                        if isinstance(region, dict) and region.get("startLine") is not None:
                            enriched.setdefault("line_number", region["startLine"])
                        snippet = region.get("snippet", {}) if isinstance(region, dict) else {}
                        if isinstance(snippet, dict) and snippet.get("text"):
                            enriched.setdefault("code_snippet", snippet["text"])

                message = res.get("message")
                if isinstance(message, dict) and message.get("text"):
                    enriched.setdefault("evidence", message["text"])

                sarif_findings.append(enriched)
        return sarif_findings

    return []


class SASTParser:
    
    @staticmethod
    def parse_raw_report(raw_data: Dict[str, Any]) -> List[NormalizedFinding]:
        if not isinstance(raw_data, dict):
            raise ValueError("SAST report must be a JSON object")

        raw_findings = _extract_raw_findings(raw_data)
        if not isinstance(raw_findings, list):
            raise ValueError("SAST report findings must be an array")

        is_semgrep_report = "version" in raw_data and "results" in raw_data
        findings: List[NormalizedFinding] = []

        for idx, item in enumerate(raw_findings):
            if not isinstance(item, dict):
                raise ValueError(f"SAST report finding at index {idx} must be an object")

            extra = item.get("extra") if isinstance(item.get("extra"), dict) else {}
            start = item.get("start") if isinstance(item.get("start"), dict) else {}

            default_tool = "semgrep" if is_semgrep_report else "generic_sast"
            source_tool = str(
                item.get("tool")
                or raw_data.get("tool")
                or extra.get("tool")
                or default_tool
            )

            rule_id = str(
                item.get("rule_id")
                or item.get("check_id")
                or item.get("ruleId")
                or extra.get("rule_id")
                or f"RULE-{idx + 1}"
            )

            severity_raw = str(
                item.get("severity")
                or item.get("level")
                or extra.get("severity")
                or "MEDIUM"
            ).upper()
            severity = SEVERITY_MAP.get(severity_raw, "MEDIUM")

            file_path = str(
                item.get("file_path")
                or item.get("file")
                or item.get("path")
                or item.get("filename")
                or start.get("path")
                or "unknown_file"
            )

            raw_line = (
                item.get("line_number")
                if item.get("line_number") is not None
                else item.get("line")
                if item.get("line") is not None
                else item.get("start_line")
                if item.get("start_line") is not None
                else start.get("line")
            )
            line_number = _parse_line_number(raw_line)
            line_token = line_number if line_number is not None else 0

            raw_snippet = (
                item.get("code_snippet")
                or item.get("code")
                or item.get("snippet")
                or extra.get("lines")
                or ""
            )
            raw_evidence = (
                item.get("evidence")
                or item.get("message")
                or extra.get("message")
                or "No explicit evidence provided"
            )

            code_snippet = redact_sensitive_data(str(raw_snippet))
            evidence = redact_sensitive_data(str(raw_evidence))

            finding_id = f"{source_tool}-{rule_id}-{file_path}-{line_token}"
            finding_id = re.sub(r"[^A-Za-z0-9_.-]", "_", finding_id)

            affected_component = str(item.get("component") or file_path)
            exploitability_indicator = str(
                item.get("exploitability") or extra.get("exploitability") or "unknown"
            )

            findings.append(
                NormalizedFinding(
                    finding_id=finding_id,
                    source_tool=source_tool,
                    rule_id=rule_id,
                    severity=severity,
                    file_path=file_path,
                    line_number=line_number,
                    code_snippet=code_snippet,
                    evidence=evidence,
                    affected_component=affected_component,
                    exploitability_indicator=exploitability_indicator,
                )
            )

        return SASTParser.deduplicate_and_prioritize(findings)
           
    @staticmethod
    def deduplicate_and_prioritize(findings: List[NormalizedFinding]) -> List[NormalizedFinding]:
        seen = set()
        unique_findings: List[NormalizedFinding] = []
        for f in findings:
            if f.finding_id not in seen:
                seen.add(f.finding_id)
                unique_findings.append(f)

        unique_findings.sort(key=lambda x: SEVERITY_WEIGHTS.get(x.severity, 0), reverse=True)
        return unique_findings
