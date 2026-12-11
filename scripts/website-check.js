const dns = require("node:dns").promises;
const https = require("node:https");
const net = require("node:net");

const REQUEST_TIMEOUT_MS = 5000;
const MAX_RESPONSE_BYTES = 1024 * 1024;
const MAX_LINKS = 5;

function formatHttpsRequestError(error) {
  if (error.status) return error;
  const code = typeof error.code === "string" && /^[A-Z0-9_]+$/.test(error.code) ? error.code : "";
  const reasons = {
    CERT_HAS_EXPIRED: "The site's TLS certificate has expired.",
    CERT_SIGNATURE_FAILURE: "The site's TLS certificate signature could not be verified.",
    DEPTH_ZERO_SELF_SIGNED_CERT: "The site uses a self-signed TLS certificate.",
    ECONNREFUSED: "The connection was refused on HTTPS port 443.",
    ECONNRESET: "The connection was reset; a proxy or firewall may be interrupting it.",
    EHOSTUNREACH: "The target host is unreachable from this machine.",
    ENETUNREACH: "The network route to the target is unreachable.",
    ENOTFOUND: "The target hostname could not be resolved.",
    EAI_AGAIN: "Hostname resolution temporarily failed.",
    ERR_SSL_WRONG_VERSION_NUMBER: "The host did not complete an HTTPS connection on port 443.",
    ERR_TLS_CERT_ALTNAME_INVALID: "The TLS certificate does not match the hostname.",
    SELF_SIGNED_CERT_IN_CHAIN: "The site's TLS certificate chain contains a self-signed certificate.",
    UNABLE_TO_GET_ISSUER_CERT_LOCALLY: "The TLS certificate issuer is not trusted by this machine.",
    UNABLE_TO_VERIFY_LEAF_SIGNATURE: "The site's TLS certificate chain could not be verified.",
    ETIMEDOUT: "The HTTPS connection timed out."
  };
  const reason = reasons[code] || "Check HTTPS port 443, network/proxy access, and the site's TLS certificate.";
  return Object.assign(new Error(`HTTPS request failed${code ? ` (${code})` : ""}: ${reason}`), { status: 502 });
}

function isPublicIp(address) {
  const family = net.isIP(address);
  if (family === 4) {
    const octets = address.split(".").map(Number);
    const [first, second] = octets;
    return !(
      first === 0 || first === 10 || first === 127 || first >= 224 ||
      (first === 100 && second >= 64 && second <= 127) ||
      (first === 169 && second === 254) ||
      (first === 172 && second >= 16 && second <= 31) ||
      (first === 192 && (second === 0 || second === 168)) ||
      (first === 198 && (second === 18 || second === 19 || second === 51)) ||
      (first === 203 && second === 0 && octets[2] === 113)
    );
  }
  if (family !== 6) return false;

  const normalized = address.toLowerCase().split("%")[0];
  if (normalized.startsWith("::ffff:")) return isPublicIp(normalized.slice(7));
  const halves = normalized.split("::");
  if (halves.length > 2) return false;
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves[1] ? halves[1].split(":") : [];
  const words = [...left, ...Array(8 - left.length - right.length).fill("0"), ...right];
  if (words.length !== 8) return false;
  const value = words.reduce((result, word) => (result << 16n) | BigInt(`0x${word || "0"}`), 0n);
  const prefix3 = value >> 125n;
  const isDocumentation = (value >> 96n) === 0x20010db8n;
  const isSpecial2001 = (value >> 105n) === (0x20010000000000000000000000000000n >> 105n);
  const isSixToFour = (value >> 112n) === 0x2002n;
  const isDocumentation3fff = (value >> 108n) === (0x3fff0000000000000000000000000000n >> 108n);
  return prefix3 === 1n && !isDocumentation && !isSpecial2001 && !isSixToFour && !isDocumentation3fff;
}

async function resolvePublicAddress(hostname) {
  const host = hostname.startsWith("[") && hostname.endsWith("]")
    ? hostname.slice(1, -1)
    : hostname;
  if (net.isIP(host)) {
    if (!isPublicIp(host)) throw Object.assign(new Error("Only public internet hosts are allowed"), { status: 400 });
    return { address: host, family: net.isIP(host) };
  }
  if (!host || host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local")) {
    throw Object.assign(new Error("Only public internet hosts are allowed"), { status: 400 });
  }
  let addresses;
  try {
    addresses = await dns.lookup(host, { all: true, verbatim: true });
  } catch {
    throw Object.assign(new Error("Could not resolve the target host"), { status: 502 });
  }
  if (!addresses.length || addresses.some(({ address }) => !isPublicIp(address))) {
    throw Object.assign(new Error("Target host must resolve only to public internet addresses"), { status: 400 });
  }
  return addresses.find(({ family }) => family === 4) || addresses[0];
}

function makePinnedLookup(address) {
  return (_hostname, options, callback) => {
    if (typeof options === "function") {
      callback = options;
      options = {};
    }
    if (options?.all) {
      callback(null, [{ address: address.address, family: address.family }]);
      return;
    }
    callback(null, address.address, address.family);
  };
}

function requestHttpsDocument(url, address) {
  return new Promise((resolve, reject) => {
    const hostname = url.hostname.replace(/^\[|\]$/g, "");
    const options = {
      protocol: "https:",
      hostname,
      port: 443,
      path: `${url.pathname}${url.search}`,
      method: "GET",
      headers: { Accept: "text/html,text/plain,*/*", "User-Agent": "Sentinel-Safe-Website-Check/1.0" },
      timeout: REQUEST_TIMEOUT_MS,
      lookup: makePinnedLookup(address)
    };
    if (!net.isIP(hostname)) options.servername = hostname;

    const request = https.request(options, (response) => {
      const chunks = [];
      let size = 0;
      response.on("data", (chunk) => {
        size += chunk.length;
        if (size > MAX_RESPONSE_BYTES) {
          request.destroy(Object.assign(new Error("Target response exceeded the 1 MB safety limit"), { status: 502 }));
          return;
        }
        chunks.push(chunk);
      });
      response.on("end", () => {
        const headers = Object.fromEntries(
          Object.entries(response.headers).map(([name, value]) => [name.toLowerCase(), value])
        );
        resolve({
          statusCode: response.statusCode || 0,
          headers,
          body: Buffer.concat(chunks).toString("utf8")
        });
      });
      response.on("error", reject);
    });
    request.on("timeout", () => request.destroy(Object.assign(new Error("Target request timed out"), { status: 504 })));
    request.on("error", (error) => reject(formatHttpsRequestError(error)));
    request.end();
  });
}

function findSameOriginLinks(html, baseUrl) {
  const links = new Set();
  for (const match of html.matchAll(/\bhref\s*=\s*["']([^"'<>]{1,2048})["']/gi)) {
    try {
      const link = new URL(match[1], baseUrl);
      if (link.origin === baseUrl.origin && ["https:", "http:"].includes(link.protocol)) {
        links.add(link.pathname);
        if (links.size === MAX_LINKS) break;
      }
    } catch {
      continue;
    }
  }
  return [...links];
}

function analyzeCookies(setCookieHeaders = []) {
  const cookies = setCookieHeaders.map((header) => {
    const attributes = header.split(";").slice(1).map((part) => part.trim().toLowerCase());
    return {
      secure: attributes.includes("secure"),
      httpOnly: attributes.includes("httponly"),
      sameSite: attributes.some((attribute) => attribute.startsWith("samesite="))
    };
  });
  return {
    count: cookies.length,
    missingSecure: cookies.filter((cookie) => !cookie.secure).length,
    missingHttpOnly: cookies.filter((cookie) => !cookie.httpOnly).length,
    missingSameSite: cookies.filter((cookie) => !cookie.sameSite).length
  };
}

async function checkWebsite(input, options = {}) {
  if (!input || input.authorized !== true) {
    throw Object.assign(new Error("Confirm that you own or are authorized to test this website"), { status: 400 });
  }
  let target;
  try {
    target = new URL(input.url);
  } catch {
    throw Object.assign(new Error("Enter a valid HTTPS website URL"), { status: 400 });
  }
  if (
    target.protocol !== "https:" ||
    target.username || target.password ||
    target.port && target.port !== "443"
  ) {
    throw Object.assign(new Error("Use an HTTPS website URL without credentials or a custom port"), { status: 400 });
  }

  const originUrl = new URL(target.origin);
  const resolve = options.resolvePublicAddress || resolvePublicAddress;
  const fetchDocument = options.fetchDocument || requestHttpsDocument;
  const address = await resolve(originUrl.hostname);
  const homepage = await fetchDocument(originUrl, address);
  if (homepage.statusCode >= 300 && homepage.statusCode < 400) {
    throw Object.assign(new Error("The target redirects; redirects are not followed by this safe check"), { status: 400 });
  }
  const headers = homepage.headers;
  const cookies = analyzeCookies(headers["set-cookie"]);
  const securityHeaders = [
    ["Strict-Transport-Security", "strict-transport-security"],
    ["Content-Security-Policy", "content-security-policy"],
    ["X-Content-Type-Options", "x-content-type-options"],
    ["Referrer-Policy", "referrer-policy"],
    ["Permissions-Policy", "permissions-policy"]
  ].map(([name, key]) => ({ name, present: Boolean(headers[key]) }));
  const robots = await fetchDocument(new URL("/robots.txt", originUrl), address);
  const robotsAvailable = robots.statusCode >= 200 && robots.statusCode < 300;

  return {
    status: "completed",
    mode: "safe-passive",
    checkedAt: new Date().toISOString(),
    target: target.origin,
    checks: [
      { name: "HTTPS/TLS", status: "passed", detail: "HTTPS response received with certificate verification enabled" },
      {
        name: "Security headers",
        status: securityHeaders.every((header) => header.present) ? "passed" : "review",
        headers: securityHeaders
      },
      {
        name: "Cookie flags",
        status: cookies.count === 0 ? "info" : cookies.missingSecure || cookies.missingHttpOnly || cookies.missingSameSite ? "review" : "passed",
        cookies
      },
      {
        name: "robots.txt",
        status: robotsAvailable ? "info" : "not_found",
        detail: robotsAvailable ? "Public robots.txt endpoint responded" : `Public robots.txt endpoint returned HTTP ${robots.statusCode}`
      },
      { name: "Same-origin links", status: "info", paths: findSameOriginLinks(homepage.body, originUrl) }
    ],
    limits: "Only HTTPS GET requests to the origin homepage and /robots.txt were made. Any path or query in the input URL was ignored. No redirects, link crawling, exploit tests, or state-changing requests."
  };
}

module.exports = { checkWebsite, formatHttpsRequestError, isPublicIp, makePinnedLookup, resolvePublicAddress };
