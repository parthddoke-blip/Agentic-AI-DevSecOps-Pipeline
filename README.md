# Agentic AI DevSecOps & Supply Chain Security Pipeline

An intelligent, security-focused DevSecOps platform designed to strengthen the software development lifecycle through automated security scanning, Software Bill of Materials (SBOM) generation, cryptographic artifact signing, AI-powered vulnerability analysis, and policy-based deployment enforcement.

The project aims to build a secure and automated CI/CD pipeline that identifies vulnerabilities, analyzes security findings, verifies software artifacts, and prevents insecure deployments.

## Project Objectives

- Build a hardened CI/CD pipeline using GitHub Actions.
- Automate application testing and security validation.
- Generate CycloneDX Software Bill of Materials (SBOM).
- Integrate Sigstore Cosign for cryptographic artifact signing.
- Implement Agentic AI for intelligent SAST alert triage.
- Use Open Policy Agent (OPA) for security policy enforcement.
- Perform Dynamic Application Security Testing (DAST).
- Identify Infrastructure as Code (IaC) misconfigurations.
- Develop a unified security dashboard.

## Technology Stack

| Technology | Purpose |
|---|---|
| Node.js | Application backend |
| HTML, CSS, JavaScript | Dashboard frontend |
| Git & GitHub | Version control and collaboration |
| GitHub Actions | CI/CD automation |
| Docker | Application containerization |
| npm audit | Dependency vulnerability scanning |
| CycloneDX | SBOM generation |
| Syft | Software inventory generation |
| Cosign / Sigstore | Artifact signing and verification |
| Semgrep | Static Application Security Testing |
| LangChain / OpenAI API | AI-powered security analysis |
| Open Policy Agent | Security policy enforcement |
| OWASP ZAP | Dynamic security testing |
| Checkov | Infrastructure security scanning |

Some technologies are planned integrations and are not yet fully implemented.

## Project Architecture

The intended pipeline follows this sequence:

1. Developer pushes code to GitHub.
2. GitHub Actions triggers the CI/CD workflow.
3. Application dependencies are installed.
4. Automated unit tests are executed.
5. Security scanners inspect the application.
6. An SBOM is generated.
7. Docker builds the application image.
8. Cosign signs and verifies software artifacts.
9. Agentic AI analyzes security findings.
10. OPA evaluates security policies.
11. DAST and IaC checks provide additional validation.
12. Approved artifacts can proceed to deployment.
13. Security results are displayed through the dashboard.

## Directory Structure

```text
Agentic-AI-DevSecOps-Pipeline/
│
├── .github/
│   └── workflows/
│       └── ci.yml
│
├── data/
│   ├── seed.json
│   └── state.json
│
├── public/
│   ├── app.js
│   ├── index.html
│   └── styles.css
│
├── scripts/
│   ├── generate-sbom.js
│   ├── run-security-scan.js
│   ├── security-scan.js
│   └── website-check.js
│
├── test/
│   └── server.test.js
│
├── Dockerfile
├── .dockerignore
├── .gitignore
├── package.json
├── package-lock.json
├── README.md
└── server.js
```

Additional directories will be introduced as the team integrates the AI agent, OPA policies, DAST, IaC scanning, and dashboard modules.

## Requirements

- Node.js 20 or newer
- npm
- Git
- Docker Desktop
- GitHub account

## Installation and Local Setup

### 1. Clone the repository

```bash
git clone https://github.com/parthddoke-blip/Agentic-AI-DevSecOps-Pipeline.git
```

### 2. Navigate to the project

```bash
cd Agentic-AI-DevSecOps-Pipeline
```

### 3. Install dependencies

```bash
npm ci
```

### 4. Start the application

```bash
npm start
```

Open your browser:

http://localhost:3217

## Docker Setup

The project includes a Dockerfile for containerizing the Node.js application.

### Build Docker Image

```bash
docker build -t agentic-devsecops:latest .
```

### Run Docker Container

```bash
docker run -d -p 3217:3217 --name devsecops-app agentic-devsecops:latest
```

### Check Running Containers

```bash
docker ps
```

### Stop Container

```bash
docker stop devsecops-app
```

### Remove Container

```bash
docker rm devsecops-app
```

## CI/CD Pipeline

GitHub Actions automates the initial validation process.

The CI workflow is designed to execute:

- Source code checkout.
- Node.js environment setup.
- Dependency installation.
- Automated unit testing.
- Local security scanning.
- CycloneDX SBOM generation.
- SBOM artifact upload.
- Docker image building.

### Workflow Triggers

The workflow supports:

- Push events to the main branch.
- Push events to feature branches.
- Pull requests targeting main.
- Manual execution through GitHub Actions.

### Security Practices

- Least-privilege GitHub Actions permissions.
- Feature branches for independent development.
- Pull request reviews before merging.
- Pinned GitHub Actions versions.
- No hardcoded credentials or API keys.
- Docker container execution using a non-root user.

## Security Scanning

The current application includes local security checks.

### Dependency Scanning

Uses npm audit to identify known vulnerabilities in project dependencies.

### Source Code Checks

Local pattern-based checks identify potential:

- Hardcoded credentials.
- Private-key headers.
- Dynamic code evaluation.
- Shell-command execution.

These checks are preliminary security checks, not a replacement for comprehensive SAST tools.

### Website Configuration Check

The application includes a passive HTTPS configuration check for authorized public websites.

## Software Bill of Materials (SBOM)

The CI workflow creates two CycloneDX SBOMs:

- `artifacts/sbom.cdx.json` inventories the application and its npm dependencies from
  `package.json` and `package-lock.json`. The lockfile is required; generation
  fails if it is missing. This repository currently has no third-party npm
  dependencies, so the application SBOM has no library components.
- `artifacts/container-sbom.cdx.json` is generated by Syft from the built Docker
  image. It includes packages detected in the image, including Alpine OS
  packages and the Node.js runtime.

Generate the application SBOM locally:

```bash
npm run sbom
```

To generate the container SBOM locally, install Docker and Syft, then run:

```bash
docker build --tag sentinel-supply-chain:sbom .
syft sentinel-supply-chain:sbom -o cyclonedx-json=artifacts/container-sbom.cdx.json
```

The CI workflow uploads both files together as the `cyclonedx-sboms` artifact.
The container inventory reflects the image built in that workflow run.

## API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| GET | /api/health | Service health |
| GET | /api/dashboard | Dashboard summary |
| GET | /api/findings | Security findings |
| POST | /api/findings/:id/triage | Finding triage |
| POST | /api/scans | Run security scans |
| POST | /api/website-check | Authorized website configuration check |
| POST | /api/pipeline | Run simulated pipeline |
| GET | /api/sbom | Generate CycloneDX SBOM |

## Development and Testing

Run application tests:

```bash
npm test
```

Run security checks:

```bash
npm run scan
```

Generate SBOM:

```bash
npm run sbom
```

## Team Development

The project follows a feature-branch development workflow.

Main integration branch:

```text
main
```

Member 1 development branch:

```text
feature/cicd-pipeline
```

Team members should:

1. Clone the shared repository.
2. Create their assigned feature branch.
3. Work within their assigned module.
4. Commit and push changes.
5. Create a pull request.
6. Obtain teammate review.
7. Merge approved changes into main.

## Four-Week Project Roadmap

| Week | Development Activities |
|---|---|
| Week 1 | CI/CD hardening, Docker, SBOM generation, Cosign signing |
| Week 2 | Agentic AI alert triage, SAST integration, OPA policies |
| Week 3 | AI-driven security test generation, DAST, IaC scanning, dependency updates |
| Week 4 | Security dashboard, supply-chain red-team exercise, deployment verification |

## Current Scope and Limitations

This project is under active development.

The existing application provides a local security dashboard, dependency auditing, lightweight source checks, passive website configuration checks, CycloneDX SBOM generation, and a simulated pipeline view.

The following capabilities are planned or undergoing integration:

- Complete Docker build and runtime validation.
- Automated artifact signing and verification using Cosign.
- Dedicated SAST integration.
- Agentic AI vulnerability triage.
- Automated security test generation.
- OPA-based deployment enforcement.
- DAST and IaC scanning.
- Automated dependency remediation.
- Unified security reporting and dashboard integration.

The existing pipeline simulation must not be treated as actual production deployment approval.

Do not expose the starter dashboard to untrusted networks or use it as the sole security approval mechanism for production systems.

## Project Goal

To develop an integrated, intelligent, and automated DevSecOps platform that improves software supply-chain security through continuous validation, AI-assisted security analysis, SBOM transparency, cryptographic verification, and zero-trust deployment policies.

---

**Project:** Agentic AI DevSecOps & Supply Chain Security Pipeline

**Repository:** https://github.com/parthddoke-blip/Agentic-AI-DevSecOps-Pipeline
