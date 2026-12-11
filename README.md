# Sentinel Supply Chain

A local-first DevSecOps and software supply-chain dashboard. It provides a responsive findings view, dependency inventory, CycloneDX SBOM, and on-demand local security checks.

## Requirements

- Node.js 20 or newer
- npm and network access to the npm registry for dependency advisory data

## Run locally

```sh
npm start
```

Open [http://localhost:3217](http://localhost:3217). The server binds to localhost by default.

Select **Run local scan** to perform:

- `npm audit --omit=dev` against this project's lockfile. npm contacts its configured registry for advisory data; no source files are uploaded by this check.
- Local source rules for possible hard-coded credentials, private-key headers, dynamic code evaluation, and shell-command execution. Source files are inspected locally; detected secret values are not included in finding output.

No API key is needed. The scan does not install or update packages, exploit findings, contact an application target, or change source files. If npm/registry access is unavailable, the scan fails visibly instead of reporting a false success.

Select **Website check** to run a small, passive configuration check against a public HTTPS site that you own or are explicitly authorized to test. It makes only two HTTPS `GET` requests (the origin homepage and `/robots.txt`); paths and queries in the entered URL are ignored. It checks common response-security headers and cookie flags, and lists up to five same-origin homepage links without visiting them. It does not follow redirects, exploit vulnerabilities, submit forms, crawl pages, or change the target. Private/local IPs and custom ports are rejected, and this endpoint is available only to local-machine clients. Use it only with authorization.

## API

- `GET /api/health` — service status
- `GET /api/dashboard` — summary, findings, and activity
- `GET /api/findings` — findings; optional `severity` and `status` filters
- `POST /api/findings/:id/triage` — save local severity-based review guidance
- `POST /api/scans` — run dependency audit and local source rules
- `POST /api/website-check` — run the authorized passive HTTPS configuration check; JSON body: `{"url":"https://your-site.example","authorized":true}`
- `POST /api/pipeline` — run the explicitly simulated pipeline gates
- `GET /api/sbom` — generate a CycloneDX 1.5 SBOM from the package manifest/lockfile

## Development and validation

```sh
npm test
npm run scan
npm run sbom
```

`npm run scan` prints a JSON report and exits unsuccessfully if the scan cannot complete or detects high/critical findings. `npm run sbom` writes `artifacts/sbom.json`.

## Scope and limitations

The dependency check uses npm's advisory database. The source checks are lightweight pattern rules, not a substitute for a maintained SAST or secret-scanning product; they can miss issues and produce false positives. The website check is deliberately passive and is not a DAST or penetration test; it does not verify authorization. The pipeline view is still a simulation: it does not build, sign, or deploy artifacts. There is no container scan, IaC policy engine, hosted AI service, authentication, or multi-user authorization. Do not expose this starter dashboard to an untrusted network or use it alone to approve production releases.
