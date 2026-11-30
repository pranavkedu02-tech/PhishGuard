
const { URL } = require("node:url");
const net = require("node:net");

// Known URL shorteners.
// Their use is a warning, not proof of phishing.
const SHORTENERS = [
  "bit.ly",
  "tinyurl.com",
  "t.co",
  "is.gd",
  "cutt.ly",
  "shorturl.at",
  "rb.gy",
  "ow.ly",
];

// Suspicious terms checked in the hostname and URL path.
const SUSPICIOUS_KEYWORDS = [
  "login",
  "signin",
  "verify",
  "verification",
  "password",
  "account",
  "banking",
  "secure",
  "update",
  "confirm",
  "wallet",
  "payment",
  "credential",
];

// These TLDs deserve additional scrutiny.
// A TLD alone does not establish malicious intent.
const SUSPICIOUS_TLDS = [
  "zip",
  "mov",
  "click",
  "top",
  "work",
  "country",
  "gq",
  "tk",
  "ml",
  "cf",
];

// Common brands and their known official domains.
// This is a limited heuristic list, not a complete brand database.
const BRAND_DOMAINS = {
  google: "google.com",
  microsoft: "microsoft.com",
  apple: "apple.com",
  paypal: "paypal.com",
  amazon: "amazon.com",
  facebook: "facebook.com",
  instagram: "instagram.com",
  netflix: "netflix.com",
  whatsapp: "whatsapp.com",
  linkedin: "linkedin.com",
  github: "github.com",
  dropbox: "dropbox.com",
};

function analyzeURL(input) {
  if (typeof input !== "string" || !input.trim()) {
    throw new Error("Please provide a URL.");
  }

  const originalURL = input.trim();

  if (originalURL.length > 2048) {
    throw new Error(
      "URL is too long. Maximum length is 2048 characters."
    );
  }

  // Add HTTPS if no protocol is provided.
  const preparedURL = /^[a-zA-Z][a-zA-Z\d+.-]*:\/\//.test(originalURL)
    ? originalURL
    : `https://${originalURL}`;

  let parsedURL;

  try {
    parsedURL = new URL(preparedURL);
  } catch {
    throw new Error(
      "Invalid URL. Please enter a valid web address."
    );
  }

  // Only HTTP and HTTPS are supported.
  if (!["http:", "https:"].includes(parsedURL.protocol)) {
    throw new Error(
      "Only HTTP and HTTPS URLs are supported."
    );
  }

  if (!parsedURL.hostname) {
    throw new Error("The URL must contain a valid hostname.");
  }

  // Reject embedded credentials.
  if (parsedURL.username || parsedURL.password) {
    throw new Error(
      "URLs containing embedded login credentials are not supported."
    );
  }

  const hostname = parsedURL.hostname.toLowerCase();
  const pathname = parsedURL.pathname.toLowerCase();
  const fullURL = parsedURL.href.toLowerCase();

  const isIPAddress = net.isIP(hostname) !== 0;

  // Validate hostname structure for ordinary DNS names.
  if (!isIPAddress) {
    const labels = hostname.split(".");

    const invalidHostname = labels.some(
      (label) =>
        !label ||
        label.length > 63 ||
        !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label)
    );

    if (
      invalidHostname ||
      hostname.length > 253
    ) {
      throw new Error(
        "Invalid hostname. Please check the web address."
      );
    }
  }

  let riskScore = 0;
  const findings = [];

  function addFinding(
    code,
    title,
    description,
    severity,
    points
  ) {
    riskScore += points;

    findings.push({
      code,
      title,
      description,
      severity,
      points,
    });
  }

  // 1. Direct IP address detection.
  if (isIPAddress) {
    addFinding(
      "IP_ADDRESS",
      "IP address used instead of a domain",
      "The URL uses a direct IP address instead of a conventional domain name. Verify the destination before proceeding.",
      "high",
      25
    );
  }

  // 2. HTTPS check.
  if (parsedURL.protocol !== "https:") {
    addFinding(
      "NO_HTTPS",
      "HTTPS is not being used",
      "The connection uses HTTP instead of HTTPS. Data may not be encrypted in transit.",
      "medium",
      15
    );
  }

  // 3. Suspicious keyword detection.
  // Check hostname and path, not query parameters.
  const inspectedURL = `${hostname}${pathname}`;

  const matchedKeywords = SUSPICIOUS_KEYWORDS.filter(
    (keyword) => inspectedURL.includes(keyword)
  );

  if (matchedKeywords.length > 0) {
    addFinding(
      "SUSPICIOUS_KEYWORDS",
      "Suspicious keywords detected",
      `The hostname or path contains potentially sensitive terms: ${matchedKeywords.join(", ")}.`,
      "medium",
      Math.min(matchedKeywords.length * 8, 24)
    );
  }

  // 4. Unusually long URL.
  if (originalURL.length > 100) {
    addFinding(
      "LONG_URL",
      "Unusually long URL",
      "Long URLs can make the actual destination harder to recognize.",
      "low",
      10
    );
  }

  // 5. Excessive subdomains.
  const hostnameParts = hostname.split(".");

  if (
    !isIPAddress &&
    hostnameParts.length > 4
  ) {
    addFinding(
      "EXCESSIVE_SUBDOMAINS",
      "Too many subdomains",
      "The hostname contains an unusually large number of subdomain levels.",
      "medium",
      15
    );
  }

  // 6. Multiple hyphens in hostname.
  const hyphenCount = (hostname.match(/-/g) || []).length;

  if (hyphenCount >= 3) {
    addFinding(
      "MULTIPLE_HYPHENS",
      "Multiple hyphens in domain",
      "The hostname contains multiple hyphens, which can make domains harder to recognize.",
      "low",
      10
    );
  }

  // 7. Known URL shortener detection.
  const isShortener = SHORTENERS.some(
    (domain) =>
      hostname === domain ||
      hostname.endsWith(`.${domain}`)
  );

  if (isShortener) {
    addFinding(
      "URL_SHORTENER",
      "URL shortening service detected",
      "The shortened link hides its final destination. Check the expanded destination before opening it.",
      "medium",
      30
    );
  }

  // 8. Suspicious TLD detection.
  if (!isIPAddress) {
    const tld = hostnameParts[hostnameParts.length - 1];

    if (SUSPICIOUS_TLDS.includes(tld)) {
      addFinding(
        "SUSPICIOUS_TLD",
        "Uncommon top-level domain",
        `The domain uses the .${tld} top-level domain, which deserves additional scrutiny.`,
        "low",
        10
      );
    }
  }

  // 9. Unusual port detection.
  if (
    parsedURL.port &&
    !["80", "443"].includes(parsedURL.port)
  ) {
    addFinding(
      "UNUSUAL_PORT",
      "Unusual port detected",
      `The URL uses port ${parsedURL.port} instead of the standard web ports.`,
      "medium",
      10
    );
  }

  // 10. Encoded characters.
  if (/%[0-9a-f]{2}/i.test(originalURL)) {
    addFinding(
      "ENCODED_CHARACTERS",
      "Encoded characters detected",
      "The URL contains percent-encoded characters. These are common in normal URLs too, but can obscure content.",
      "low",
      5
    );
  }

  // 11. Internationalized / punycode hostname.
  if (
    !isIPAddress &&
    hostname.split(".").some((label) => label.startsWith("xn--"))
  ) {
    addFinding(
      "PUNYCODE_DOMAIN",
      "Internationalized domain detected",
      "The hostname contains an encoded internationalized domain label. Inspect the displayed domain carefully for possible character impersonation.",
      "medium",
      20
    );
  }

  // 12. Potential brand impersonation.
  if (!isIPAddress) {
    const matchedBrand = Object.entries(BRAND_DOMAINS).find(
      ([brand, officialDomain]) => {
        const containsBrand = hostnameParts.some(
          (label) => label.includes(brand)
        );

        const isOfficialDomain =
          hostname === officialDomain ||
          hostname.endsWith(`.${officialDomain}`);

        return containsBrand && !isOfficialDomain;
      }
    );

    if (matchedBrand) {
      const [brand, officialDomain] = matchedBrand;

      addFinding(
        "POTENTIAL_BRAND_IMPERSONATION",
        "Possible brand impersonation",
        `The hostname contains the name "${brand}" but does not belong to its recognized domain (${officialDomain}). Verify the website independently.`,
        "high",
        35
      );
    }
  }

  // 13. External redirect parameter detection.
  const redirectParameters = [
    "url",
    "redirect",
    "redirect_url",
    "next",
    "return",
    "return_url",
    "continue",
    "target",
  ];

  let externalRedirectDetected = false;

  for (const [key, value] of parsedURL.searchParams.entries()) {
    if (!redirectParameters.includes(key.toLowerCase())) {
      continue;
    }

    try {
      const destination = new URL(value, parsedURL.origin);

      if (
        ["http:", "https:"].includes(destination.protocol) &&
        destination.hostname !== hostname
      ) {
        externalRedirectDetected = true;
        break;
      }
    } catch {
      // Ignore invalid redirect parameter values.
    }
  }

  if (externalRedirectDetected) {
    addFinding(
      "EXTERNAL_REDIRECT",
      "External redirect parameter detected",
      "A URL parameter points to a different web domain. Verify the final destination before proceeding.",
      "medium",
      30
    );
  }

  // Cap score at 100.
  riskScore = Math.min(riskScore, 100);

  // Classify risk.
  let riskLevel;
  let verdict;

  if (riskScore >= 60) {
    riskLevel = "HIGH";
    verdict = "High Risk";
  } else if (riskScore >= 30) {
    riskLevel = "MEDIUM";
    verdict = "Suspicious";
  } else {
    riskLevel = "LOW";
    verdict = "No major warning signs detected";
  }

  // Informational result when no indicators are found.
  if (findings.length === 0) {
    findings.push({
      code: "NO_MAJOR_INDICATORS",
      title: "No major warning signs detected",
      description:
        "The basic URL checks did not identify major suspicious patterns. This does not prove that the website is safe.",
      severity: "info",
      points: 0,
    });
  }

  return {
    originalURL,
    normalizedURL: parsedURL.href,
    hostname,
    riskScore,
    riskLevel,
    verdict,
    findings,
    analyzedAt: new Date().toISOString(),
  };
}

module.exports = analyzeURL;
