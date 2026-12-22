import json
import os
from parser import SASTParser
from triage import TriageEngine
from test_generator import TestGenerator

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

def main():
    print("=== Agentic AI DevSecOps Pipeline: Triage & Test Demo ===")
    
    sample_path = os.path.join("data", "sample_sast.json")
    if not os.path.exists(sample_path):
        print(f"Sample file not found at {sample_path}")
        return

    with open(sample_path, "r") as f:
        raw_report = json.load(f)

    print("\n[1] Parsing & Normalizing SAST Findings...")
    findings = SASTParser.parse_raw_report(raw_report)
    print(f"Parsed {len(findings)} normalized finding(s).")

    for finding in findings:
        print(f" - Finding ID: {finding.finding_id} | Severity: {finding.severity} | Rule: {finding.rule_id}")

    api_key = os.getenv("LLM_API_KEY") or os.getenv("GEMINI_API_KEY")
    engine = TriageEngine()

    print("\n[2] Triaging Findings...")
    for finding in findings:
        print(f"\nTriaging {finding.finding_id}...")
        if not api_key:
            print("  (No LLM API key configured. Triage engine will safely fall back to needs_human_review)")
        
        result = engine.triage_finding(finding)
        print(f"  Assessment: {result.assessment}")
        print(f"  Confidence: {result.confidence}")
        print(f"  Uncertainty: {result.uncertainty}")
        print(f"  Remediation: {result.remediation_suggestion}")

        print(f"\n[3] Generating Candidate Security Tests...")
        test_res = TestGenerator.generate_tests(finding, pr_diff_summary="Modified server.js handling query parameters.")
        print(f"  Is Safe: {test_res.is_safe}")
        print(f"  Test Ideas: {test_res.test_ideas}")
        if test_res.candidate_tests:
            print(f"  Candidate Test:\n{test_res.candidate_tests[0]}")

    print("\n=== Demo Complete ===")

if __name__ == "__main__":
    main()
