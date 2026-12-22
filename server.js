const fs = require("node:fs");
const path = require("node:path");
const http = require("node:http");
const { createSbom } = require("./scripts/generate-sbom");
const { scanRepository } = require("./scripts/security-scan");
const { checkWebsite } = require("./scripts/website-check");

const ROOT = __dirname;
const STATIC_ROOT = path.join(ROOT, "public");
const DEFAULT_DATA_FILE = path.join(ROOT, "data", "state.json");
const MAX_BODY_BYTES = 16 * 1024;
const SEVERITIES = ["critical", "high", "medium", "low"];

function createStore(dataFile) {
  fs.mkdirSync(path.dirname(dataFile), { recursive: true });
  if (!fs.existsSync(dataFile)) {
    const seed = JSON.parse(fs.readFileSync(path.join(ROOT, "data", "seed.json"), "utf8"));
    fs.writeFileSync(dataFile, `${JSON.stringify(seed, null, 2)}\n`, { mode: 0o600 });
  }
  const state = JSON.parse(fs.readFileSync(dataFile, "utf8"));

  function persist() {
    const tempPath = `${dataFile}.${process.pid}.tmp`;
    fs.writeFileSync(tempPath, `${JSON.stringify(state, null, 2)}\n`, { mode: 0o600 });
    fs.renameSync(tempPath, dataFile);
  }

  if (state.schemaVersion !== 1) {
    state.schemaVersion = 1;
    state.findings = [];
    state.activities = [];
    state.lastScanAt = null;
    state.lastPipelineAt = null;
    state.pipelineStatus = "not_run";
    state.scanCount = 0;
    persist();
  }

  return { state, persist };
}

function countBySeverity(findings) {
  return Object.fromEntries(
    SEVERITIES.map((severity) => [
      severity,
      findings.filter((finding) => finding.severity === severity && finding.status !== "resolved").length
    ])
  );
}

function makeDashboard(state) {
  const activeFindings = state.findings.filter((finding) => finding.status !== "resolved");
  return {
    summary: {
      openFindings: activeFindings.length,
      severityCounts: countBySeverity(state.findings),
      riskScore: Math.min(
        100,
        activeFindings.reduce((score, finding) => {
          const weights = { critical: 30, high: 18, medium: 9, low: 3 };
          return score + (weights[finding.severity] || 0);
        }, 0)
      ),
      sbomComponents: getManifestComponentCount() + 1,
      pipelineStatus: state.pipelineStatus,
      lastScanAt: state.lastScanAt,
      lastPipelineAt: state.lastPipelineAt,
      scanCount: state.scanCount
    },
    recentFindings: [...state.findings]
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
      .slice(0, 5),
    activities: state.activities.slice(0, 6)
  };
}

function getManifestComponentCount() {
  const lockPath = path.join(ROOT, "package-lock.json");
  if (!fs.existsSync(lockPath)) return 0;
  const lockfile = JSON.parse(fs.readFileSync(lockPath, "utf8"));
  return Object.keys(lockfile.packages || {}).filter((key) => key.length > 0).length;
}

function createTriage(finding) {
  const recommendations = {
    critical: "Block release and verify the affected asset is isolated before remediation.",
    high: "Prioritize a fix before the next release and verify the change with the relevant scanner.",
    medium: "Schedule remediation and confirm the finding against the source or dependency manifest.",
    low: "Record an owner and address this in the normal maintenance cycle."
  };
  return {
    label: finding.severity === "critical" || finding.severity === "high" ? "prioritize" : "review",
    rationale: `${finding.source} reported a ${finding.severity}-severity issue in ${finding.file}. This recommendation is a local severity-based heuristic, not an AI verdict.`,
    recommendation: recommendations[finding.severity],
    confidence: Math.min(finding.confidence, 0.95),
    generatedAt: new Date().toISOString(),
    engine: "local-rules"
  };
}

function addActivity(state, title, detail, kind) {
  state.activities.unshift({
    id: `evt-${Date.now()}`,
    title,
    detail,
    kind,
    createdAt: new Date().toISOString()
  });
  state.activities = state.activities.slice(0, 12);
}

function sendJson(response, status, value) {
  response.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store, no-cache, must-revalidate, proxy-revalidate",
    "Pragma": "no-cache",
    "Expires": "0",
    "X-Content-Type-Options": "nosniff",
    "Permissions-Policy": "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()",
    "Cross-Origin-Embedder-Policy": "require-corp",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Content-Security-Policy": "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; object-src 'none'; form-action 'self'"
  });
  response.end(JSON.stringify(value));
}

function readJson(request) {
  return new Promise((resolve, reject) => {
    let body = "";
    request.on("data", (chunk) => {
      body += chunk;
      if (Buffer.byteLength(body) > MAX_BODY_BYTES) {
        reject(Object.assign(new Error("Request body exceeds 16 KB"), { status: 413 }));
        request.destroy();
      }
    });
    request.on("end", () => {
      if (!body) return resolve({});
      try {
        resolve(JSON.parse(body));
      } catch {
        reject(Object.assign(new Error("Request body must be valid JSON"), { status: 400 }));
      }
    });
    request.on("error", reject);
  });
}

function createAppServer(options = {}) {
  const { state, persist } = createStore(options.dataFile || process.env.DATA_FILE || DEFAULT_DATA_FILE);
  const scanRunner = options.scanRunner || scanRepository;
  const websiteCheckRunner = options.websiteCheckRunner || checkWebsite;
  let scanInFlight = false;
  let websiteCheckInFlight = false;
  const server = http.createServer(async (request, response) => {
    const url = new URL(request.url, "http://localhost");
    const pathname = url.pathname;
    try {
      if (pathname.startsWith("/api/")) {
        if (request.method === "GET" && pathname === "/api/health") {
          return sendJson(response, 200, { status: "ok", mode: "local-scan" });
        }
        if (request.method === "GET" && pathname === "/api/dashboard") {
          return sendJson(response, 200, makeDashboard(state));
        }
        if (request.method === "GET" && pathname === "/api/findings") {
          let findings = [...state.findings];
          const severity = url.searchParams.get("severity");
          const status = url.searchParams.get("status");
          if (severity && !SEVERITIES.includes(severity)) {
            return sendJson(response, 400, { error: "Unsupported severity filter" });
          }
          if (severity) findings = findings.filter((finding) => finding.severity === severity);
          if (status) findings = findings.filter((finding) => finding.status === status);
          return sendJson(response, 200, { findings });
        }
        if (request.method === "GET" && pathname === "/api/sbom") {
          const manifest = JSON.parse(fs.readFileSync(path.join(ROOT, "package.json"), "utf8"));
          const lockPath = path.join(ROOT, "package-lock.json");
          const lockfile = fs.existsSync(lockPath)
            ? JSON.parse(fs.readFileSync(lockPath, "utf8"))
            : { packages: {} };
          response.writeHead(200, {
            "Content-Type": "application/vnd.cyclonedx+json; version=1.5; charset=utf-8",
            "Cache-Control": "no-store",
            "Content-Disposition": 'attachment; filename="sentinel-sbom.json"',
            "X-Content-Type-Options": "nosniff"
          });
          return response.end(JSON.stringify(createSbom(manifest, lockfile), null, 2));
        }
        const triageMatch = pathname.match(/^\/api\/findings\/([A-Za-z0-9-]+)\/triage$/);
        if (request.method === "POST" && triageMatch) {
          const finding = state.findings.find((item) => item.id === triageMatch[1]);
          if (!finding) return sendJson(response, 404, { error: "Finding not found" });
          finding.triage = createTriage(finding);
          finding.status = "in_progress";
          addActivity(state, "Finding triaged", `${finding.id} · local heuristic`, "info");
          persist();
          return sendJson(response, 200, { finding });
        }
        if (request.method === "POST" && pathname === "/api/scans") {
          await readJson(request);
          if (scanInFlight) return sendJson(response, 409, { error: "A local security scan is already running" });
          scanInFlight = true;
          try {
            const result = await scanRunner();
            const previousFindings = new Map(state.findings.map((finding) => [finding.id, finding]));
            const currentFindings = result.findings.map((finding) => {
              const previous = previousFindings.get(finding.id);
              return {
                ...finding,
                status: previous?.triage ? "in_progress" : "open",
                triage: previous?.triage || null
              };
            });
            const currentIds = new Set(currentFindings.map((finding) => finding.id));
            const resolvedFindings = state.findings
              .filter((finding) => !currentIds.has(finding.id) && finding.status !== "resolved")
              .map((finding) => ({ ...finding, status: "resolved", resolvedAt: result.completedAt }));
            state.findings = [...currentFindings, ...resolvedFindings];
            state.scanCount += 1;
            state.lastScanAt = result.completedAt;
            addActivity(
              state,
              "Local security scan completed",
              `${result.summary.findings} finding(s) · npm audit + source rules`,
              result.summary.findings ? "warning" : "success"
            );
            persist();
            return sendJson(response, 200, { ...result, findings: currentFindings });
          } catch (error) {
            return sendJson(response, error.status || 503, { error: `Local scan failed: ${error.message}` });
          } finally {
            scanInFlight = false;
          }
        }
        if (request.method === "POST" && pathname === "/api/website-check") {
          const remoteAddress = request.socket.remoteAddress || "";
          if (!remoteAddress.startsWith("127.") && remoteAddress !== "::1" && !remoteAddress.startsWith("::ffff:127.")) {
            return sendJson(response, 403, { error: "Website checks are available only from the local machine" });
          }
          const body = await readJson(request);
          if (websiteCheckInFlight) return sendJson(response, 409, { error: "A website check is already running" });
          websiteCheckInFlight = true;
          try {
            const result = await websiteCheckRunner(body);
            return sendJson(response, 200, result);
          } catch (error) {
            return sendJson(response, error.status || 503, { error: `Website check failed: ${error.message}` });
          } finally {
            websiteCheckInFlight = false;
          }
        }
        if (request.method === "POST" && pathname === "/api/pipeline") {
          await readJson(request);
          state.pipelineStatus = "passed";
          state.lastPipelineAt = new Date().toISOString();
          addActivity(state, "Demo pipeline completed", "4 sample policy gates · no deployment performed", "success");
          persist();
          return sendJson(response, 200, {
            status: "passed",
            mode: "demo",
            completedAt: state.lastPipelineAt,
            deployed: false,
            gates: [
              { name: "Secret detection", status: "passed", detail: "Sample gate only" },
              { name: "Dependency policy", status: "passed", detail: "No critical sample findings" },
              { name: "SBOM generated", status: "passed", detail: "CycloneDX 1.5" },
              { name: "Artifact signing", status: "not_configured", detail: "Configure a trusted signing identity" }
            ]
          });
        }
        return sendJson(response, 404, { error: "API route not found" });
      }

      if (request.method !== "GET" && request.method !== "HEAD") {
        return sendJson(response, 405, { error: "Method not allowed" });
      }
      const requestedPath = pathname === "/" ? "/index.html" : decodeURIComponent(pathname);
      const filePath = path.resolve(STATIC_ROOT, `.${requestedPath}`);
      if (!filePath.startsWith(`${STATIC_ROOT}${path.sep}`)) {
        return sendJson(response, 403, { error: "Forbidden" });
      }
      let contents;
      try {
        contents = fs.readFileSync(filePath);
      } catch (error) {
        if (error.code === "ENOENT" || error.code === "EISDIR") {
          return sendJson(response, 404, { error: "Not found" });
        }
        throw error;
      }
      const types = {
        ".html": "text/html; charset=utf-8",
        ".css": "text/css; charset=utf-8",
        ".js": "text/javascript; charset=utf-8",
        ".svg": "image/svg+xml"
      };
      response.writeHead(200, {
        "Content-Type": types[path.extname(filePath)] || "application/octet-stream",
        "Cache-Control": "no-store, no-cache, must-revalidate, proxy-revalidate",
        "Pragma": "no-cache",
        "Expires": "0",
        "X-Content-Type-Options": "nosniff",
        "Permissions-Policy": "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()",
        "Cross-Origin-Embedder-Policy": "require-corp",
        "Cross-Origin-Opener-Policy": "same-origin",
        "Cross-Origin-Resource-Policy": "same-origin",
        "Content-Security-Policy": "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; object-src 'none'; form-action 'self'"
      });
      if (request.method === "HEAD") return response.end();
      return response.end(contents);
    } catch (error) {
      if (!response.headersSent && !response.destroyed) {
        sendJson(response, error.status || 500, {
          error: error.status ? error.message : "Internal server error"
        });
      } else if (!response.destroyed) {
        response.destroy(error);
      }
    }
  });
  return server;
}

if (require.main === module) {
  const host = process.env.HOST || "127.0.0.1";
  const port = Number(process.env.PORT || 3217);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error("PORT must be an integer between 1 and 65535");
  }
  const server = createAppServer();
  server.listen(port, host, () => {
    console.log(`Sentinel Supply Chain running at http://${host}:${port}`);
  });
}

module.exports = { createAppServer };
