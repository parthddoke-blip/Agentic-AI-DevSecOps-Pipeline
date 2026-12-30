# Tool Versions & Supply Chain Reference (Member 2)

- **Syft:** v1.11.0 (Used for CycloneDX SBOM generation from source and container images)
- **Cosign:** v2.4.0 (Used for OCI container image signing and SBOM attestation)
- **Node.js:** v20.x
- **Docker:** v24+

## Commands
- Generate Source SBOM: `npm run sbom`
- Generate Container SBOM: `syft agentic-pipeline:latest -o cyclonedx-json=artifacts/container-sbom.json`
- Sign Image: `cosign sign --key cosign.key agentic-pipeline:latest`