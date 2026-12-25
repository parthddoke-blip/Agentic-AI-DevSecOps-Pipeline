const { execFile } = require("node:child_process");
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");

const MAX_FILE_BYTES = 1024 * 1024;
const MAX_SOURCE_FILES = 5000;
const SOURCE_EXTENSIONS = new Set([
  ".cjs", ".css", ".html", ".js", ".jsx", ".json", ".mjs", ".py", ".sh",
  ".tf", ".ts", ".tsx", ".yaml", ".yml"
]);
const SKIP_DIRECTORIES = new Set([
  ".cache", ".git", ".next", "artifacts", "build", "coverage", "dist", "node_modules", "target", "vendor"
]);

const SOURCE_RULES = [
  {
    id: "hardcoded-credential",
    severity: "high",
    description: "A possible hard-coded credential was found. Remove it and rotate the credential if it is real.",
    pattern: /\b(?:api[_-]?key|client[_-]?secret|password|access[_-]?token)\s*[:=]\s*['"]?([A-Za-z0-9_./+=-]{20,})['"]?/gi
  },
  {
    id: "aws-access-key",
    severity: "high",
    description: "An AWS access-key pattern was found. Verify it is not a real credential and rotate it if exposed.",
    pattern: /\bAKIA[0-9A-Z]{16}\b/g
  },
  {
    id: "private-key",
    severity: "critical",
    description: "A private-key PEM header was found. Remove the key and rotate or revoke the associated identity.",
    pattern: new RegExp(["-----BEGIN ", "(?:RSA |EC |OPENSSH )?", "PRIVATE KEY-----"].join(""), "g")
  },
  {
    id: "dynamic-code-execution",
    severity: "high",
    description: "Dynamic evaluation can execute untrusted input. Replace it with explicit parsing or dispatch.",
    extensions: new Set([".cjs", ".js", ".jsx", ".mjs", ".ts", ".tsx"]),
    pattern: /\beval\s*\(/g
  },
  {
    id: "dynamic-function-constructor",
    severity: "high",
    description: "The Function constructor dynamically compiles code. Avoid constructing executable code from input.",
    extensions: new Set([".cjs", ".js", ".jsx", ".mjs", ".ts", ".tsx"]),
    pattern: /\bnew\s+Function\s*\(/g
  },
  {
    id: "shell-command-execution",
    severity: "medium",
    description: "A shell command execution call was found. Validate arguments and prefer spawn/execFile with an argument array.",
    extensions: new Set([".cjs", ".js", ".jsx", ".mjs", ".ts", ".tsx"]),
    pattern: /\b(?:exec|execSync)\s*\(/g
  }
];

function scanSource(root) {
  const findings = [];
  const files = [];
  let truncated = false;
  let skippedLargeFiles = 0;

  function walk(directory) {
    for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
      if (files.length >= MAX_SOURCE_FILES) {
        truncated = true;
        return;
      }
      const fullPath = path.join(directory, entry.name);
      if (entry.isSymbolicLink()) continue;
      if (entry.isDirectory()) {
        if (!SKIP_DIRECTORIES.has(entry.name)) walk(fullPath);
        continue;
      }
      if (!entry.isFile() || entry.name === "package-lock.json" || entry.name === "state.json") continue;
      const extension = path.extname(entry.name).toLowerCase();
      if (
        SOURCE_EXTENSIONS.has(extension) ||
        entry.name === "Dockerfile" ||
        entry.name === ".env" ||
        entry.name.startsWith(".env.") ||
        entry.name === ".npmrc"
      ) files.push(fullPath);
    }
  }

  walk(root);

  for (const fullPath of files) {
    const stat = fs.statSync(fullPath);
    if (stat.size > MAX_FILE_BYTES) {
      skippedLargeFiles += 1;
      continue;
    }
    const content = fs.readFileSync(fullPath, "utf8");
    const lines = content.split(/\r?\n/);
    const relativePath = path.relative(root, fullPath).split(path.sep).join("/");

    for (const rule of SOURCE_RULES) {
      if (rule.extensions && !rule.extensions.has(path.extname(fullPath).toLowerCase())) continue;
      for (let index = 0; index < lines.length; index += 1) {
        rule.pattern.lastIndex = 0;
        if (!rule.pattern.test(lines[index])) continue;
        if (
          rule.id === "hardcoded-credential" &&
          /example|placeholder|change[-_ ]?me|replace[-_ ]?me|redacted|mock|fake|sample|testing/i.test(lines[index])
        ) continue;
        const fingerprint = crypto
          .createHash("sha256")
          .update(`${rule.id}:${relativePath}:${index + 1}`)
          .digest("hex")
          .slice(0, 10)
          .toUpperCase();
        findings.push({
          id: `SRC-${fingerprint}`,
          title: rule.id.replaceAll("-", " "),
          description: rule.description,
          severity: rule.severity,
          source: "Source rules",
          package: null,
          file: `${relativePath}:${index + 1}`,
          status: "open",
          confidence: 0.7,
          createdAt: new Date().toISOString(),
          triage: null
        });
      }
    }
  }

  return { findings, filesScanned: files.length - skippedLargeFiles, skippedLargeFiles, truncated };
}

function runNpmAudit(root) {
  return new Promise((resolve, reject) => {
    execFile(
      "npm",
      ["audit", "--json", "--omit=dev"],
      { cwd: root, timeout: 60_000, maxBuffer: 5 * 1024 * 1024, windowsHide: true },
      (error, stdout) => {
        let report;
        try {
          report = JSON.parse(stdout);
        } catch {
          const timedOut = error?.code === "ETIMEDOUT";
          const scanError = new Error(
            timedOut
              ? "npm audit timed out. Check registry connectivity and retry."
              : "npm audit could not complete. Check that npm and the registry are available, then retry."
          );
          scanError.status = timedOut ? 504 : 503;
          return reject(scanError);
        }
        if (error && error.code !== 1) {
          const scanError = new Error("npm audit failed. Check npm configuration and registry connectivity, then retry.");
          scanError.status = error.code === "ETIMEDOUT" ? 504 : 503;
          return reject(scanError);
        }
        if (report.error) {
          const scanError = new Error("npm audit returned an error report. Check the lockfile and npm configuration, then retry.");
          scanError.status = 503;
          return reject(scanError);
        }
        resolve(report);
      }
    );
  });
}

function mapAuditFindings(report) {
  return Object.entries(report.vulnerabilities || {}).map(([packageName, vulnerability]) => {
    const severity = vulnerability.severity === "moderate" ? "medium" : vulnerability.severity;
    const advisories = (vulnerability.via || [])
      .filter((item) => item && typeof item === "object")
      .map((item) => item.title || item.name)
      .filter(Boolean);
    const advisorySummary = advisories.length
      ? ` Reported advisories: ${[...new Set(advisories)].join("; ")}.`
      : "";
    const fixSummary = vulnerability.fixAvailable
      ? " npm reports a compatible fix is available."
      : " Review the affected range and plan a compatible update.";
    const fingerprint = crypto
      .createHash("sha256")
      .update(`${packageName}:${vulnerability.range || ""}:${vulnerability.severity}`)
      .digest("hex")
      .slice(0, 10)
      .toUpperCase();
    return {
      id: `DEP-${fingerprint}`,
      title: `${packageName} has a known vulnerability`,
      description: `npm audit reports ${vulnerability.severity} severity for ${packageName} (affected range ${vulnerability.range || "not specified"}).${advisorySummary}${fixSummary}`,
      severity: ["critical", "high", "medium", "low"].includes(severity) ? severity : "low",
      source: "Dependencies",
      package: packageName,
      file: "package-lock.json",
      status: "open",
      confidence: 0.99,
      createdAt: new Date().toISOString(),
      triage: null
    };
  });
}

async function scanRepository(options = {}) {
  const root = path.resolve(options.root || path.join(__dirname, ".."));
  const audit = options.audit || runNpmAudit;
  const startedAt = Date.now();
  const [auditReport, sourceResult] = await Promise.all([
    audit(root),
    Promise.resolve(scanSource(root))
  ]);
  const dependencyFindings = mapAuditFindings(auditReport);
  const findings = [...dependencyFindings, ...sourceResult.findings];
  const vulnerablePackages = Object.keys(auditReport.vulnerabilities || {}).length;
  const incompleteSourceScan = sourceResult.truncated || sourceResult.skippedLargeFiles > 0;
  return {
    status: incompleteSourceScan ? "partial" : "completed",
    mode: "local",
    completedAt: new Date().toISOString(),
    checks: [
      {
        name: "npm audit",
        status: vulnerablePackages ? "review" : "passed",
        detail: `${vulnerablePackages} vulnerable package${vulnerablePackages === 1 ? "" : "s"} reported`
      },
      {
        name: "Source rules",
        status: incompleteSourceScan ? "incomplete" : sourceResult.findings.length ? "review" : "passed",
        detail: `${sourceResult.filesScanned} source/config files checked; ${sourceResult.findings.length} findings; ${sourceResult.skippedLargeFiles} oversized files skipped${sourceResult.truncated ? "; file limit reached" : ""}`
      }
    ],
    summary: {
      findings: findings.length,
      dependencyFindings: dependencyFindings.length,
      sourceFindings: sourceResult.findings.length,
      filesScanned: sourceResult.filesScanned,
      skippedLargeFiles: sourceResult.skippedLargeFiles,
      truncated: sourceResult.truncated,
      durationMs: Date.now() - startedAt
    },
    findings
  };
}

module.exports = { mapAuditFindings, runNpmAudit, scanRepository, scanSource };
