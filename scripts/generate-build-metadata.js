const fs = require("node:fs");
const path = require("node:path");

function createBuildMetadata({
  repository,
  serverUrl,
  commitSha,
  runId,
  runAttempt,
  workflow,
  generatedAt = new Date()
}) {
  for (const [name, value] of Object.entries({ repository, serverUrl, commitSha, runId, runAttempt, workflow })) {
    if (!value) throw new Error(`Missing required build metadata value: ${name}`);
  }

  const baseUrl = serverUrl.replace(/\/+$/, "");
  return {
    schemaVersion: 1,
    repository,
    commitSha,
    image: {
      reference: `sentinel-supply-chain:${commitSha}`,
      tag: commitSha
    },
    workflow: {
      name: workflow,
      runId,
      runAttempt: Number(runAttempt),
      url: `${baseUrl}/${repository}/actions/runs/${runId}`
    },
    generatedAt: generatedAt.toISOString(),
    reports: [
      {
        artifact: "security-report",
        files: ["artifacts/security-report.json"]
      },
      {
        artifact: "cyclonedx-sboms",
        files: ["artifacts/sbom.cdx.json", "artifacts/container-sbom.cdx.json"]
      }
    ]
  };
}

function writeBuildMetadata(projectRoot = path.join(__dirname, ".."), environment = process.env) {
  const metadata = createBuildMetadata({
    repository: environment.GITHUB_REPOSITORY,
    serverUrl: environment.GITHUB_SERVER_URL,
    commitSha: environment.GITHUB_SHA,
    runId: environment.GITHUB_RUN_ID,
    runAttempt: environment.GITHUB_RUN_ATTEMPT,
    workflow: environment.GITHUB_WORKFLOW
  });
  const outputPath = path.join(projectRoot, "artifacts", "build-metadata.json");
  fs.mkdirSync(path.dirname(outputPath), { recursive: true });
  fs.writeFileSync(outputPath, `${JSON.stringify(metadata, null, 2)}\n`);
  return outputPath;
}

if (require.main === module) {
  const outputPath = writeBuildMetadata();
  console.log(`Build metadata written to ${path.relative(path.join(__dirname, ".."), outputPath)}`);
}

module.exports = { createBuildMetadata, writeBuildMetadata };
