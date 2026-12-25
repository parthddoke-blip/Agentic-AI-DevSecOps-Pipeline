const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { createBuildMetadata, writeBuildMetadata } = require("../scripts/generate-build-metadata");

test("build metadata includes the exact image tag, run URL, and report artifacts", () => {
  const metadata = createBuildMetadata({
    repository: "parthddoke-blip/Agentic-AI-DevSecOps-Pipeline",
    serverUrl: "https://github.com/",
    commitSha: "abc123",
    runId: "456",
    runAttempt: "2",
    workflow: "Security baseline",
    generatedAt: new Date("2026-12-25T00:00:00.000Z")
  });

  assert.equal(metadata.commitSha, "abc123");
  assert.equal(metadata.image.reference, "sentinel-supply-chain:abc123");
  assert.equal(metadata.workflow.runAttempt, 2);
  assert.equal(metadata.workflow.url, "https://github.com/parthddoke-blip/Agentic-AI-DevSecOps-Pipeline/actions/runs/456");
  assert.equal(metadata.generatedAt, "2026-12-25T00:00:00.000Z");
  assert.deepEqual(metadata.reports.map((report) => report.artifact), ["security-report", "cyclonedx-sboms"]);
});

test("build metadata rejects missing workflow context", () => {
  assert.throws(() => createBuildMetadata({}), /Missing required build metadata value: repository/);
});

test("build metadata is written as JSON to the artifacts directory", (context) => {
  const projectRoot = fs.mkdtempSync(path.join(os.tmpdir(), "sentinel-build-metadata-"));
  context.after(() => fs.rmSync(projectRoot, { recursive: true, force: true }));
  const outputPath = writeBuildMetadata(projectRoot, {
    GITHUB_REPOSITORY: "owner/repository",
    GITHUB_SERVER_URL: "https://github.com",
    GITHUB_SHA: "def456",
    GITHUB_RUN_ID: "789",
    GITHUB_RUN_ATTEMPT: "1",
    GITHUB_WORKFLOW: "Security baseline"
  });

  assert.equal(path.relative(projectRoot, outputPath), path.join("artifacts", "build-metadata.json"));
  assert.equal(JSON.parse(fs.readFileSync(outputPath, "utf8")).commitSha, "def456");
});
