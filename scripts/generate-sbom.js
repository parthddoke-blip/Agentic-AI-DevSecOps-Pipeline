const fs = require("node:fs");
const path = require("node:path");
const { pathToFileURL } = require("node:url");

const root = path.resolve(__dirname, "..");

function createSbom(manifest, lockfile, generatedAt = new Date()) {
  const rootRef = `${manifest.name}@${manifest.version}`;
  const components = new Map([
    [
      rootRef,
      {
        type: "application",
        name: manifest.name,
        version: manifest.version,
        "bom-ref": rootRef,
        purl: `pkg:npm/${encodeURIComponent(manifest.name)}@${encodeURIComponent(manifest.version)}`
      }
    ]
  ]);
  const dependencyEdges = [];

  for (const [name, entry] of Object.entries(lockfile.packages || {})) {
    if (!name || !entry.version) continue;
    const packageName = entry.name || name.split("node_modules/").at(-1);
    if (!packageName || packageName === manifest.name) continue;
    const ref = `${packageName}@${entry.version}`;
    components.set(ref, {
      type: "library",
      name: packageName,
      version: entry.version,
      "bom-ref": ref,
      purl: `pkg:npm/${packageName.split("/").map(encodeURIComponent).join("%2F")}@${encodeURIComponent(entry.version)}`
    });
  }

  const packagePaths = Object.entries(lockfile.packages || {}).filter(([, entry]) => entry.version);
  const refsByPath = new Map(packagePaths.map(([packagePath, entry]) => [
    packagePath,
    `${entry.name || packagePath.split("node_modules/").at(-1)}@${entry.version}`
  ]));
  const resolveInstalledDependency = (packagePath, dependencyName) => {
    const segments = packagePath ? packagePath.split("/") : [];
    for (let depth = segments.length; depth >= 0; depth -= 1) {
      const candidate = [...segments.slice(0, depth), "node_modules", dependencyName].join("/");
      if (refsByPath.has(candidate)) return refsByPath.get(candidate);
    }
    return null;
  };

  for (const [name, entry] of packagePaths) {
    const ref = refsByPath.get(name);
    if (!components.has(ref)) continue;
    const dependsOn = Object.keys(entry.dependencies || {}).flatMap((dependency) => {
      const resolved = resolveInstalledDependency(name, dependency);
      return resolved ? [resolved] : [];
    });
    if (dependsOn.length) dependencyEdges.push({ ref, dependsOn });
  }

  dependencyEdges.push({
    ref: rootRef,
    dependsOn: Object.keys(manifest.dependencies || {}).flatMap((name) => {
      const resolved = resolveInstalledDependency("", name);
      return resolved ? [resolved] : [];
    })
  });

  return {
    bomFormat: "CycloneDX",
    specVersion: "1.5",
    serialNumber: `urn:uuid:${crypto.randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: generatedAt.toISOString(),
      tools: { components: [{ type: "application", name: "Sentinel Supply Chain SBOM generator", version: "1.0.0" }] },
      component: components.get(rootRef)
    },
    components: [...components.values()].filter((component) => component["bom-ref"] !== rootRef),
    dependencies: dependencyEdges
  };
}

function generateSbom(projectRoot = root) {
  const manifest = JSON.parse(fs.readFileSync(path.join(projectRoot, "package.json"), "utf8"));
  const lockPath = path.join(projectRoot, "package-lock.json");
  if (!fs.existsSync(lockPath)) {
    throw new Error("Cannot generate SBOM: package-lock.json is required for a complete dependency inventory.");
  }
  const lockfile = JSON.parse(fs.readFileSync(lockPath, "utf8"));
  const sbom = createSbom(manifest, lockfile);
  const outputPath = path.join(projectRoot, "artifacts", "sbom.cdx.json");
  fs.mkdirSync(path.dirname(outputPath), { recursive: true });
  fs.writeFileSync(outputPath, `${JSON.stringify(sbom, null, 2)}\n`);
  return outputPath;
}

if (require.main === module) {
  console.log(`SBOM written to ${path.relative(root, generateSbom())}`);
}

module.exports = { createSbom, generateSbom };
