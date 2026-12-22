# AI & Security Audit Report

## 1. AI Security Strategy
- **Prompt Design**: Uses strict `<untrusted_data>` XML containment to prevent prompt injection.
- **Schema Validation**: Findings are normalized into a unified `NormalizedFinding` schema.
- **Defense**: The triage engine treats all external input as untrusted, forcing LLMs to operate within hardened system constraints.

## 2. Infrastructure Security (IaC)
- **Checkov Findings**: 
    - `insecure_fixture.tf` triggered critical failures (e.g., S3 bucket public access).
    - `secure_fixture.tf` passed all baseline security policies.

## 3. Dynamic Application Security Testing (OWASP ZAP)
- **Target**: `http://localhost:3217`
- **Summary**: 64 checks passed, 4 warnings identified.
- **Warnings**:
    - Non-Storable Content.
    - CSP Directive missing.
    - Permissions Policy Header missing.
    - Cross-Origin-Embedder-Policy missing.

## 4. Red-Team Simulation & Cleanup
- **Steps**:
    1. Simulated pipeline trigger.
    2. Policy gate validation.
    3. Cleanup of ZAP artifacts (`report_json.json`, `report_md.md`, `report_html.html`).
- **Cleanup Checklist**:
    - [x] Clear artifacts.
    - [x] Reset `state.json`.
    - [x] Verify no secrets committed.
