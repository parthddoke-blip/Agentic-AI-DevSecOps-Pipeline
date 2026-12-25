const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { createAppServer } = require("../server");
const { createSbom, generateSbom } = require("../scripts/generate-sbom");
const { mapAuditFindings, scanRepository, scanSource } = require("../scripts/security-scan");
const { checkWebsite, formatHttpsRequestError, isPublicIp, makePinnedLookup, resolvePublicAddress } = require("../scripts/website-check");

async function withServer(run, options = {}) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "sentinel-test-"));
  const server = createAppServer({ dataFile: path.join(directory, "state.json"), ...options });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  try {
    await run(`http://127.0.0.1:${address.port}`);
  } finally {
    await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
    fs.rmSync(directory, { recursive: true, force: true });
  }
}

test("starts with no fabricated findings before the first local scan", async () => {
  await withServer(async (baseUrl) => {
    const response = await fetch(`${baseUrl}/api/dashboard`);
    const dashboard = await response.json();
    assert.equal(response.status, 200);
    assert.equal(dashboard.summary.openFindings, 0);
    assert.equal(dashboard.summary.scanCount, 0);
    assert.equal(dashboard.summary.lastScanAt, null);
    assert.equal(dashboard.summary.sbomComponents, 1);
    assert.equal(dashboard.recentFindings.length, 0);
  });
});

test("migrates older demo-only state to a clean local-scan workspace", async () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "sentinel-migration-"));
  const dataFile = path.join(directory, "state.json");
  fs.writeFileSync(dataFile, JSON.stringify({
    findings: [{ id: "SEC-DEMO", status: "open" }],
    activities: [{ title: "Demo activity" }],
    lastScanAt: "2025-01-01T00:00:00.000Z",
    lastPipelineAt: "2025-01-01T00:00:00.000Z",
    pipelineStatus: "passed",
    scanCount: 18
  }));
  const server = createAppServer({ dataFile });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    const address = server.address();
    const dashboard = await (await fetch(`http://127.0.0.1:${address.port}/api/dashboard`)).json();
    assert.equal(dashboard.summary.openFindings, 0);
    assert.equal(dashboard.summary.scanCount, 0);
    assert.equal(dashboard.summary.pipelineStatus, "not_run");
    assert.equal(JSON.parse(fs.readFileSync(dataFile, "utf8")).schemaVersion, 1);
  } finally {
    await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
    fs.rmSync(directory, { recursive: true, force: true });
  }
});

test("validates finding filters and triages locally without closing a finding", async () => {
  const finding = {
    id: "SRC-1234567890",
    title: "Test finding",
    description: "Test finding requiring manual review.",
    severity: "high",
    source: "Source rules",
    package: null,
    file: "src.js:2",
    status: "open",
    confidence: 0.7,
    createdAt: "2026-12-11T00:00:00.000Z",
    triage: null
  };
  await withServer(async (baseUrl) => {
    const invalidFilter = await fetch(`${baseUrl}/api/findings?severity=urgent`);
    assert.equal(invalidFilter.status, 400);

    await fetch(`${baseUrl}/api/scans`, { method: "POST", body: "{}" });
    const triageResponse = await fetch(`${baseUrl}/api/findings/${finding.id}/triage`, { method: "POST", body: "{}" });
    const { finding: triaged } = await triageResponse.json();
    assert.equal(triageResponse.status, 200);
    assert.equal(triaged.status, "in_progress");
    assert.equal(triaged.triage.engine, "local-rules");
    assert.match(triaged.triage.rationale, /not an AI verdict/);

    const missing = await fetch(`${baseUrl}/api/findings/NOT-REAL/triage`, { method: "POST", body: "{}" });
    assert.equal(missing.status, 404);
  }, {
    scanRunner: async () => ({
      status: "completed",
      mode: "local",
      completedAt: new Date().toISOString(),
      checks: [],
      summary: { findings: 1, dependencyFindings: 0, sourceFindings: 1, filesScanned: 1, truncated: false, durationMs: 1 },
      findings: [finding]
    })
  });
});

test("runs a local scan, persists actual results, and retains scan details", async () => {
  const scanResult = {
    status: "completed",
    mode: "local",
    completedAt: "2026-12-11T00:00:00.000Z",
    checks: [
      { name: "npm audit", status: "passed", detail: "0 vulnerable packages reported" },
      { name: "Source rules", status: "review", detail: "1 source/config file checked; 1 finding" }
    ],
    summary: { findings: 1, dependencyFindings: 0, sourceFindings: 1, filesScanned: 1, truncated: false, durationMs: 8 },
    findings: [{
      id: "SRC-1234567890",
      title: "dynamic code execution",
      description: "Test finding requiring manual review.",
      severity: "high",
      source: "Source rules",
      package: null,
      file: "src.js:2",
      status: "open",
      confidence: 0.7,
      createdAt: "2026-12-11T00:00:00.000Z",
      triage: null
    }]
  };
  await withServer(async (baseUrl) => {
    const response = await fetch(`${baseUrl}/api/scans`, { method: "POST", body: "{}" });
    const result = await response.json();
    assert.equal(response.status, 200);
    assert.equal(result.mode, "local");
    assert.equal(result.summary.sourceFindings, 1);

    const dashboard = await (await fetch(`${baseUrl}/api/dashboard`)).json();
    assert.equal(dashboard.summary.openFindings, 1);
    assert.equal(dashboard.summary.scanCount, 1);
    assert.equal(dashboard.recentFindings[0].id, "SRC-1234567890");
  }, { scanRunner: async () => scanResult });
});

test("reports scan failures rather than persisting a success-shaped result", async () => {
  await withServer(async (baseUrl) => {
    const response = await fetch(`${baseUrl}/api/scans`, { method: "POST", body: "{}" });
    const body = await response.json();
    assert.equal(response.status, 503);
    assert.match(body.error, /registry unavailable/);
    const dashboard = await (await fetch(`${baseUrl}/api/dashboard`)).json();
    assert.equal(dashboard.summary.scanCount, 0);
    assert.equal(dashboard.summary.lastScanAt, null);
  }, {
    scanRunner: async () => {
      throw Object.assign(new Error("npm registry unavailable"), { status: 503 });
    }
  });
});

test("website checks require authorization and reject non-public or non-HTTPS targets", async () => {
  await assert.rejects(checkWebsite({ url: "https://example.com", authorized: false }), { status: 400 });
  await assert.rejects(checkWebsite({ url: "http://example.com", authorized: true }), { status: 400 });
  await assert.rejects(checkWebsite({ url: "https://127.0.0.1", authorized: true }), { status: 400 });
  await assert.rejects(checkWebsite({ url: "https://example.com:8443", authorized: true }), { status: 400 });
  assert.equal(isPublicIp("127.0.0.1"), false);
  assert.equal(isPublicIp("10.0.0.1"), false);
  assert.equal(isPublicIp("::1"), false);
  assert.equal(isPublicIp("93.184.216.34"), true);
  assert.equal(isPublicIp("2606:4700:4700::1111"), true);
  await assert.rejects(resolvePublicAddress("service.local"), { status: 400 });
});

test("website check reports actionable HTTPS connection failure reasons", () => {
  const certificateError = formatHttpsRequestError({ code: "ERR_TLS_CERT_ALTNAME_INVALID" });
  assert.equal(certificateError.status, 502);
  assert.match(certificateError.message, /ERR_TLS_CERT_ALTNAME_INVALID/);
  assert.match(certificateError.message, /does not match the hostname/);

  const networkError = formatHttpsRequestError({ code: "ECONNRESET" });
  assert.match(networkError.message, /proxy or firewall/);
});

test("pinned DNS lookup supports Node's single-address and all-address callback formats", () => {
  const lookup = makePinnedLookup({ address: "93.184.216.34", family: 4 });
  lookup("example.com", { all: true }, (error, addresses) => {
    assert.equal(error, null);
    assert.deepEqual(addresses, [{ address: "93.184.216.34", family: 4 }]);
  });
  lookup("example.com", {}, (error, address, family) => {
    assert.equal(error, null);
    assert.equal(address, "93.184.216.34");
    assert.equal(family, 4);
  });
});

test("website check makes only homepage and robots requests and reports passive observations", async () => {
  const requestedPaths = [];
  const result = await checkWebsite(
    { url: "https://example.com/account?session=private#section", authorized: true },
    {
      resolvePublicAddress: async () => ({ address: "93.184.216.34", family: 4 }),
      fetchDocument: async (url) => {
        requestedPaths.push(url.pathname);
        if (url.pathname === "/robots.txt") {
          return { statusCode: 200, headers: {}, body: "User-agent: *" };
        }
        return {
          statusCode: 200,
          headers: {
            "content-security-policy": "default-src 'self'",
            "set-cookie": ["sid=secret; Secure; HttpOnly; SameSite=Lax"]
          },
          body: '<a href="/about">About</a><a href="https://other.example/">External</a>'
        };
      }
    }
  );
  assert.deepEqual(requestedPaths, ["/", "/robots.txt"]);
  assert.equal(result.mode, "safe-passive");
  assert.equal(result.checks.find((check) => check.name === "HTTPS/TLS").status, "passed");
  assert.equal(result.checks.find((check) => check.name === "Cookie flags").status, "passed");
  assert.deepEqual(result.checks.find((check) => check.name === "Same-origin links").paths, ["/about"]);
  assert.equal(result.target, "https://example.com");
  assert.match(result.limits, /path or query in the input URL was ignored/);
  assert.doesNotMatch(JSON.stringify(result), /session=private/);
});

test("website check does not follow redirects", async () => {
  let requests = 0;
  await assert.rejects(checkWebsite(
    { url: "https://example.com", authorized: true },
    {
      resolvePublicAddress: async () => ({ address: "93.184.216.34", family: 4 }),
      fetchDocument: async () => {
        requests += 1;
        return { statusCode: 302, headers: { location: "https://elsewhere.example/" }, body: "" };
      }
    }
  ), { status: 400 });
  assert.equal(requests, 1);
});

test("website check API passes the explicit authorization request to its runner", async () => {
  await withServer(async (baseUrl) => {
    const response = await fetch(`${baseUrl}/api/website-check`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: "https://example.com", authorized: true })
    });
    assert.equal(response.status, 200);
    assert.equal((await response.json()).mode, "safe-passive");
  }, {
    websiteCheckRunner: async (body) => {
      assert.deepEqual(body, { url: "https://example.com", authorized: true });
      return { status: "completed", mode: "safe-passive" };
    }
  });
});

test("source rules detect risky code and ignore excluded generated directories", (context) => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "sentinel-source-scan-"));
  context.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  fs.mkdirSync(path.join(directory, "node_modules"), { recursive: true });
  fs.mkdirSync(path.join(directory, "artifacts"), { recursive: true });
  const secret = ["0123456789abcdef", "01234567"].join("");
  const dynamicCall = ["ev", "al(input);"].join("");
  const shellCall = ["ex", "ec(input);"].join("");
  const envAssignment = ["API_KEY=", secret].join("");
  fs.writeFileSync(
    path.join(directory, "src.js"),
    [`const api_key = "${secret}";`, dynamicCall, shellCall].join("\n")
  );
  fs.writeFileSync(path.join(directory, ".env"), envAssignment);
  fs.writeFileSync(path.join(directory, "node_modules", "ignored.js"), dynamicCall);
  fs.writeFileSync(path.join(directory, "artifacts", "ignored.js"), dynamicCall);

  const result = scanSource(directory);
  assert.equal(result.filesScanned, 2);
  assert.deepEqual(new Set(result.findings.map((finding) => finding.severity)), new Set(["high", "medium"]));
  assert.equal(result.findings.length, 4);
  assert.ok(result.findings.every((finding) => !finding.description.includes(secret)));
});

test("source rules ignore redacted or synthetic credential examples", (context) => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "sentinel-placeholder-scan-"));
  context.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  fs.writeFileSync(
    path.join(directory, "sample.json"),
    `{"code":"const apiKey = 'REDACTED_API_KEY_FOR_TESTING';"}\n`
  );

  const result = scanSource(directory);
  assert.equal(result.findings.length, 0);
});

test("maps npm audit advisories into findings without exposing advisory URLs", () => {
  const findings = mapAuditFindings({
    vulnerabilities: {
      "sample-package": {
        severity: "moderate",
        range: "<2.0.0",
        via: [{ title: "Example advisory", url: "https://example.invalid/advisory" }],
        fixAvailable: true
      }
    }
  });
  assert.equal(findings.length, 1);
  assert.equal(findings[0].severity, "medium");
  assert.match(findings[0].description, /Example advisory/);
  assert.doesNotMatch(findings[0].description, /example\.invalid/);
});

test("scanRepository combines source checks with npm audit results", async (context) => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "sentinel-repository-scan-"));
  context.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  fs.writeFileSync(path.join(directory, "app.js"), "const ready = true;\n");
  const result = await scanRepository({
    root: directory,
    audit: async () => ({ vulnerabilities: {} })
  });
  assert.equal(result.mode, "local");
  assert.equal(result.findings.length, 0);
  assert.equal(result.summary.filesScanned, 1);
  assert.equal(result.checks[0].status, "passed");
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

test("SBOM generation fails when the lockfile is missing", (context) => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "sentinel-sbom-"));
  context.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  fs.writeFileSync(
    path.join(directory, "package.json"),
    JSON.stringify({ name: "demo-app", version: "1.0.0" })
  );

  assert.throws(() => generateSbom(directory), /package-lock\.json is required/);
});

test("SBOM generation writes inventory from the package lockfile", (context) => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "sentinel-sbom-"));
  context.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  fs.writeFileSync(
    path.join(directory, "package.json"),
    JSON.stringify({ name: "demo-app", version: "1.0.0" })
  );
  fs.writeFileSync(
    path.join(directory, "package-lock.json"),
    JSON.stringify({ packages: { "node_modules/safe-lib": { name: "safe-lib", version: "2.1.0" } } })
  );

  const outputPath = generateSbom(directory);
  assert.equal(path.basename(outputPath), "sbom.cdx.json");
  const sbom = JSON.parse(fs.readFileSync(outputPath, "utf8"));
  assert.equal(sbom.components[0].name, "safe-lib");
});

test("serves the dashboard with a restrictive content security policy", async () => {
  await withServer(async (baseUrl) => {
    const response = await fetch(baseUrl);
    assert.equal(response.status, 200);
    assert.match(response.headers.get("content-security-policy"), /default-src 'self'/);
    assert.match(await response.text(), /Real local checks/);
  });
});
