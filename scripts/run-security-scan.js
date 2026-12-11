const { scanRepository } = require("./security-scan");

scanRepository()
  .then((result) => {
    console.log(JSON.stringify(result, null, 2));
    if (
      result.status !== "completed" ||
      result.findings.some((finding) => ["critical", "high"].includes(finding.severity))
    ) {
      process.exitCode = 1;
    }
  })
  .catch((error) => {
    console.error(`Security scan failed: ${error.message}`);
    process.exitCode = 2;
  });
