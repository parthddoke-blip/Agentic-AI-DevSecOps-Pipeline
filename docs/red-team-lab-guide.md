# Red-Team Exercise & Lab Simulation Guide

## Overview
This guide outlines the procedure for conducting a safe, local-only red-team simulation to verify that our DevSecOps pipeline correctly detects tampered artifacts, unauthorized dependencies, or vulnerable IaC fixtures without compromising external systems.

## 1. Scope & Safety Rules
- **No Production Impact**: All tests must run locally or in isolated disposable CI jobs.
- **Harmless Artifacts**: Use a harmless, local-only test dependency or a tampered test artifact (e.g. mock vulnerable package in `package.json` or local fixture check).
- **Immediate Cleanup**: Remove test artifacts immediately after scan validation.

## 2. Simulation Procedure
1. **Prepare Tampered Test Artifact**:
   Add a harmless test dependency or modify `iac/insecure_fixture.tf` with an intentional misconfiguration.
2. **Run Local Scanners**:
   - Run Checkov against IaC:
     ```bash
     pip install checkov
     checkov -d iac/
     ```
   - Run Node dependency audit & Trivy:
     ```bash
     npm audit
     trivy fs .
     ```
3. **Pipeline Policy Evaluation**:
   Observe how OPA / CI policy gates flag CRITICAL or HIGH severity findings and block merges for unapproved vulnerabilities.
4. **Cleanup**:
   Revert local fixture modifications or remove test artifacts:
   ```bash
   git checkout iac/insecure_fixture.tf
   rm -f checkov-report.json zap-report.json trivy-report.json
   ```
