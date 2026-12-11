const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { createAppServer } = require("../server");
const { createSbom } = require("../scripts/generate-sbom");

async function withServer(run) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "sentinel-test-"));
  const server = createAppServer({ dataFile: path.join(directory, "state.json") });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  try {
    await run(`http://127.0.0.1:${address.port}`);
  } finally {
    await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
    fs.rmSync(directory, { recursive: true, force: true });
  }
}

test("serves dashboard summary and sample findings", async () => {
  await withServer(async (baseUrl) => {
    const response = await fetch(`${baseUrl}/api/dashboard`);
    const dashboard = await response.json();
    assert.equal(response.status, 200);
    assert.equal(dashboard.summary.openFindings, 5);
    assert.equal(dashboard.summary.severityCounts.high, 2);
    assert.equal(dashboard.summary.sbomComponents, 1);
    assert.ok(Date.now() - new Date(dashboard.summary.lastPipelineAt).getTime() < 8 * 60_000);
    assert.equal(dashboard.recentFindings.length, 5);
  });
});

test("validates finding filters and triages locally without closing a finding", async () => {
  await withServer(async (baseUrl) => {
    const invalidFilter = await fetch(`${baseUrl}/api/findings?severity=urgent`);
    assert.equal(invalidFilter.status, 400);

    const triageResponse = await fetch(`${baseUrl}/api/findings/SEC-1042/triage`, { method: "POST", body: "{}" });
    const { finding } = await triageResponse.json();
    assert.equal(triageResponse.status, 200);
    assert.equal(finding.status, "in_progress");
    assert.equal(finding.triage.engine, "local-rules");
    assert.match(finding.triage.rationale, /not an AI verdict/);

    const missing = await fetch(`${baseUrl}/api/findings/NOT-REAL/triage`, { method: "POST", body: "{}" });
    assert.equal(missing.status, 404);
  });
});

test("simulated scan and pipeline explicitly do not claim deployment", async () => {
  await withServer(async (baseUrl) => {
    const scan = await fetch(`${baseUrl}/api/scans`, { method: "POST", body: "{}" });
    const scanResult = await scan.json();
    assert.equal(scanResult.mode, "demo");
    assert.equal(scanResult.status, "completed");

    const pipeline = await fetch(`${baseUrl}/api/pipeline`, { method: "POST", body: "{}" });
    const pipelineResult = await pipeline.json();
    assert.equal(pipelineResult.status, "passed");
    assert.equal(pipelineResult.deployed, false);
    assert.equal(pipelineResult.gates[3].status, "not_configured");
  });
});

test("SBOM includes the root application and resolved lockfile components", () => {
  const sbom = createSbom(
    { name: "demo-app", version: "1.2.0", dependencies: { "safe-lib": "^2.0.0" } },
    { packages: { "": { name: "demo-app", version: "1.2.0" }, "node_modules/safe-lib": { version: "2.1.0", name: "safe-lib" } } },
    new Date("2025-01-01T00:00:00.000Z")
  );
  assert.equal(sbom.bomFormat, "CycloneDX");
  assert.equal(sbom.specVersion, "1.5");
  assert.equal(sbom.metadata.component.name, "demo-app");
  assert.equal(sbom.components[0].name, "safe-lib");
  assert.deepEqual(sbom.dependencies.at(-1).dependsOn, ["safe-lib@2.1.0"]);
});

test("serves the dashboard with a restrictive content security policy", async () => {
  await withServer(async (baseUrl) => {
    const response = await fetch(baseUrl);
    assert.equal(response.status, 200);
    assert.match(response.headers.get("content-security-policy"), /default-src 'self'/);
    assert.match(await response.text(), /Local demo workspace/);
  });
});
