# Sentinel Supply Chain

A local-first DevSecOps and software supply-chain security dashboard. It brings a pipeline overview, finding triage, a dependency inventory, and a CycloneDX SBOM into one responsive interface.

> **Demo mode:** scan and pipeline actions use clearly labeled sample checks. They do not execute external scanners, access a GitHub repository, deploy code, or call an AI service. Triage uses transparent local rules. Connect and configure real tools before relying on this for security decisions.

## Requirements

- Node.js 20 or newer
- npm

## Run locally

```sh
npm start
```

Open [http://localhost:3217](http://localhost:3217). The server binds to localhost by default. To choose another port or explicitly bind elsewhere:

```sh
PORT=4000 npm start
HOST=0.0.0.0 PORT=4000 npm start
```

The dashboard API is served by the same process:

- `GET /api/health` — service status
- `GET /api/dashboard` — summary, recent findings, and activity
- `GET /api/findings` — findings; optional `severity` and `status` filters
- `POST /api/findings/:id/triage` — explain and save a local heuristic triage
- `POST /api/scans` — run the sample scan workflow
- `POST /api/pipeline` — run the sample CI policy gates
- `GET /api/sbom` — generate a CycloneDX 1.5 SBOM from the package manifest/lockfile

## Development and validation

```sh
npm test
npm run sbom
```

`npm run sbom` writes `artifacts/sbom.json`. The generated inventory includes the application and packages recorded in `package-lock.json`; it does not claim to scan container images, source code, or infrastructure. The CI workflow runs the tests, audits production dependencies, generates the SBOM, and uploads it as an artifact.

## Production considerations

This project is a functional starter, not a production security platform. The included sample findings and scan/pipeline results are illustrative. Before production use, connect maintained scanners (for example, SAST, dependency, IaC, and DAST tools), verify signed build provenance, authenticate and authorize users, protect persisted data, and review all policies and tool outputs. Do not treat heuristic triage as an AI security review or an approval to ship.
