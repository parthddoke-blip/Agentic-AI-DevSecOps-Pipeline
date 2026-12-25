const fs = require("node:fs");
const path = require("node:path");
const { scanRepository } = require("./security-scan");

scanRepository()
  .then((result) => {
    const reportPath = path.join(__dirname, "..", "artifacts", "security-report.json");
    fs.mkdirSync(path.dirname(reportPath), { recursive: true });
    fs.writeFileSync(reportPath, `${JSON.stringify(result, null, 2)}\n`);
    console.log(JSON.stringify(result, null, 2));
    console.log(`Security report written to ${path.relative(path.join(__dirname, ".."), reportPath)}`);
    if (
      result.status !== "completed" ||
      result.findings.some((finding) => ["critical", "high"].includes(finding.severity))
    ) {
      process.exitCode = 1;
    }
  })
  .catch((error) => {
    const completedAt = new Date().toISOString();
    const report = {
      status: "failed",
      mode: "local",
      completedAt,
      checks: [
        {
          name: "npm audit",
          status: "failed",
          detail: error.message
        }
      ],
      summary: {
        findings: 0,
        dependencyFindings: 0,
        sourceFindings: 0,
        filesScanned: 0,
        skippedLargeFiles: 0,
        truncated: false,
        durationMs: 0
      },
      findings: [],
      error: {
        code: error.status || 500,
        message: error.message
      }
    };
    const reportPath = path.join(__dirname, "..", "artifacts", "security-report.json");
    fs.mkdirSync(path.dirname(reportPath), { recursive: true });
    fs.writeFileSync(reportPath, `${JSON.stringify(report, null, 2)}\n`);
    console.error(`Security scan failed: ${error.message}`);
    console.error(`Security report written to ${path.relative(path.join(__dirname, ".."), reportPath)}`);
    process.exitCode = 2;
  });
