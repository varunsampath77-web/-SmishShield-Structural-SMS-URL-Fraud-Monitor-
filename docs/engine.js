/* SmishShield Client-Side Exact SVM Inference & Forensic Engine */
(function (global) {
  "use strict";

  const BRAND_RULES = [
    { name: "TNEB / Electricity", keywords: ["TNEB", "TANGEDCO", "ELECTRICITY", "EB BILL", "POWER", "CURRENT BILL", "MINSAARAM"] },
    { name: "SBI / Banking", keywords: ["SBI", "STATE BANK", "HDFC", "ICICI", "AXIS", "PNB", "KOTAK", "BANK ACCOUNT", "NET BANKING", "UPI", "CREDIT CARD", "DEBIT CARD"] },
    { name: "IndiaPost / Courier", keywords: ["INDIAPOST", "INDIA POST", "DELIVERY", "COURIER", "PACKAGE", "PARCEL", "DTDC", "BLUEDART", "DELHIVERY", "WAREHOUSE"] },
    { name: "Telecom / KYC", keywords: ["JIO", "AIRTEL", "VI ", "BSNL", "SIM CARD", "SIM ", "KYC", "RECHARGE", "5G UPGRADE"] },
    { name: "Lottery / Reward", keywords: ["LOTTERY", "PRIZE", "WON ", "JACKPOT", "CASHBACK", "REWARD", "CLAIM", "FREE GIFT"] },
    { name: "Govt / Tax / PAN", keywords: ["INCOME TAX", "PAN CARD", "AADHAAR", "AADHAR", "CHALLAN", "TRAFFIC FINE", "E-CHALLAN", "REFUND"] }
  ];

  const SHORTENERS = new Set([
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rb.gy", "cutt.ly", "shorturl.at", "tiny.cc", "rebrand.ly"
  ]);

  const SUSPICIOUS_TLDS = [".xyz", ".tk", ".ml", ".ga", ".cf", ".gq", ".top", ".click", ".zip", ".vip", ".loan", ".work", ".buzz", ".sbs"];

  const SAMPLE_MESSAGES = {
    tneb: "URGENT! Dear customer, your TNEB electricity power will be disconnected tonight at 9:30 PM because your previous month bill was not updated. Pay immediately at http://tneb.pay.bill.update.com/pay",
    sbi: "Dear customer, your SBI bank account KYC has expired today. Your net banking access will be blocked within 24 hours. Verify immediately at http://sbi.kyc.verify.secure-portal.xyz/login",
    indiapost: "IndiaPost Notice: Your package delivery is on hold due to incorrect address details. Update address and pay Rs 24 redelivery fees at http://indiapost.track.pkg.click/restore",
    telecom: "Alert: Your Jio SIM card KYC verification is pending and will face deactivation in 12 hours. Update online now via http://sim.kyc.portal.tk/verify",
    lottery: "Congratulations! You have won Rs 50,000 cash lottery prize in our monthly reward pool. Click http://win.cash.prize.claim.top/bonus to claim instantly!",
    otp: "Your OTP for online transaction of Rs 1,420 is 482910. Valid for 10 minutes. Do not share this OTP with anyone for security reasons.",
    personal: "Hi friend, dinner tonight at 8 pm at the restaurant near Main Street? Let me know when you arrive!"
  };

  function extractUrls(text) {
    const matches = text.match(/(https?:\/\/[^\s<>"{}|\\^`[\]]+|www\.[^\s<>"{}|\\^`[\]]+)/gi) || [];
    return matches.map((raw) => raw.replace(/[.,;!?)]+$/, ""));
  }

  function analyzeUrlFeaturesForModel(urls) {
    if (!urls.length) return [0, 0, 0];
    const first = urls[0];
    const hasUrl = 1;
    const isHttp = first.toLowerCase().startsWith("http://") ? 1 : 0;
    const dotCount = (first.match(/\./g) || []).length;
    return [hasUrl, isHttp, dotCount];
  }

  function inspectUrlDeep(url) {
    const lower = url.toLowerCase();
    const isHttp = lower.startsWith("http://");
    const isHttps = lower.startsWith("https://");
    let host = "";
    try {
      const normalized = /^https?:\/\//i.test(url) ? url : "http://" + url;
      host = new URL(normalized).hostname.toLowerCase();
    } catch {
      host = url.replace(/^https?:\/\//i, "").split("/")[0].toLowerCase();
    }

    const dotCount = (url.match(/\./g) || []).length;
    const hostParts = host.split(".").filter(Boolean);
    const subdomainDepth = Math.max(0, hostParts.length - 2);
    const isIpHost = /^(\d{1,3}\.){3}\d{1,3}$/.test(host);
    const isShortener = SHORTENERS.has(host);
    const hasSuspiciousTld = SUSPICIOUS_TLDS.some((tld) => host.endsWith(tld));
    const hasAtTrick = url.includes("@");
    const hasPunycode = host.includes("xn--");
    const flags = [];

    if (isHttp) flags.push("Insecure HTTP");
    if (subdomainDepth >= 2) flags.push(`Deep Subdomains (${subdomainDepth})`);
    if (isIpHost) flags.push("Raw IP Host");
    if (isShortener) flags.push("URL Shortener");
    if (hasSuspiciousTld) flags.push("High-Risk TLD");
    if (hasAtTrick) flags.push("@ Redirect Trick");
    if (hasPunycode) flags.push("Punycode/Homoglyph");

    return {
      url,
      host,
      protocol: isHttp ? "HTTP" : isHttps ? "HTTPS" : "IMPLICIT",
      isHttp,
      dotCount,
      subdomainDepth,
      isIpHost,
      isShortener,
      hasSuspiciousTld,
      hasAtTrick,
      hasPunycode,
      flags,
      riskLevel: flags.length >= 2 ? "HIGH" : flags.length === 1 ? "MEDIUM" : "LOW"
    };
  }

  function detectBrands(text) {
    const upper = text.toUpperCase();
    const hits = [];
    for (const rule of BRAND_RULES) {
      if (rule.keywords.some((kw) => upper.includes(kw))) {
        hits.push(rule.name);
      }
    }
    return hits;
  }

  async function sha256Hex(text) {
    if (global.crypto && global.crypto.subtle) {
      try {
        const data = new TextEncoder().encode(text);
        const hash = await global.crypto.subtle.digest("SHA-256", data);
        return Array.from(new Uint8Array(hash)).map((b) => b.toString(16).padStart(2, "0")).join("");
      } catch {
        // Fallback below
      }
    }
    let h = 2166136261;
    for (let i = 0; i < text.length; i++) {
      h ^= text.charCodeAt(i);
      h = Math.imul(h, 16777619);
    }
    return ("00000000" + (h >>> 0).toString(16)).slice(-8) + "-fnv1a";
  }

  function tokenizeScikit(text, stopSet) {
    const matches = text.toLowerCase().match(/[\p{L}\p{N}_]{2,}/gu) || [];
    return matches.filter((tok) => !stopSet.has(tok));
  }

  function buildSiemLog(result) {
    const ts = new Date().toISOString();
    const isFraud = result.verdict === "SMISHING";
    const brands = result.brands.length ? result.brands.join(", ") : "None / Generic";
    const primaryUrl = result.urls.length ? result.urls[0].url : "None";
    return [
      `[${ts}] [SOC THREAT ENGINE LOG - ${isFraud ? "MALICIOUS INGESTION" : "BENIGN VERIFICATION"}]`,
      `EVENT: ${isFraud ? "Smishing Attempt Intercepted" : "Legitimate SMS Cleared"}`,
      `SEVERITY: ${result.severity}`,
      `RISK_SCORE: ${result.fraudProbability.toFixed(1)}% (SVM margin: ${result.decisionMargin >= 0 ? "+" : ""}${result.decisionMargin.toFixed(3)})`,
      `TARGET_BRAND_PROFILE: ${brands}`,
      `URL_COUNT: ${result.urls.length} | PRIMARY_URL: ${primaryUrl}`,
      `INSECURE_HTTP: ${result.urlModelVector[1] ? "YES" : "NO"} | DOT_LAYERS: ${result.urlModelVector[2]}`,
      `SHA256_FINGERPRINT: ${result.sha256}`,
      `ENGINE: ${result.engine}`,
      `ACTION: ${isFraud ? "Block sender signature, quarantine payload URL, alert regional SOC." : "Allow message delivery; no automated containment required."}`
    ].join("\n");
  }

  class SmishShieldEngine {
    constructor(weights) {
      this.weights = weights;
      this.stopSet = new Set(weights.stop_words || []);
      this.featureMap = new Map();
      for (const f of weights.features || []) {
        this.featureMap.set(f.term, f);
      }
      this.urlCoefs = weights.url_coefs || [0, 0, 0];
      this.urlNames = weights.url_feature_names || ["has_url", "is_http", "subdomain_count"];
    }

    async analyze(text) {
      const t0 = performance.now();
      const trimmed = text.trim();
      const urls = extractUrls(trimmed);
      const urlDetails = urls.map(inspectUrlDeep);
      const urlVec = analyzeUrlFeaturesForModel(urls);
      const tokens = tokenizeScikit(trimmed, this.stopSet);

      const counts = new Map();
      for (const tok of tokens) {
        if (this.featureMap.has(tok)) {
          counts.set(tok, (counts.get(tok) || 0) + 1);
        }
      }

      const rawVec = new Map();
      let normSq = 0;
      for (const [tok, count] of counts.entries()) {
        const feat = this.featureMap.get(tok);
        const val = count * feat.idf;
        rawVec.set(tok, val);
        normSq += val * val;
      }
      const norm = normSq > 0 ? Math.sqrt(normSq) : 1.0;

      let decision = this.weights.intercept;
      const contributions = [];

      for (const [tok, val] of rawVec.entries()) {
        const feat = this.featureMap.get(tok);
        const tfidf = val / norm;
        const contrib = tfidf * feat.coef;
        decision += contrib;
        contributions.push({
          feature: tok,
          type: "text",
          weight: feat.coef,
          value: tfidf,
          contribution: contrib
        });
      }

      for (let i = 0; i < 3; i++) {
        const contrib = urlVec[i] * this.urlCoefs[i];
        decision += contrib;
        if (urlVec[i] > 0) {
          contributions.push({
            feature: `[URL] ${this.urlNames[i]}`,
            type: "url",
            weight: this.urlCoefs[i],
            value: urlVec[i],
            contribution: contrib
          });
        }
      }

      // Platt scaling: P(y=1) = 1 / (1 + exp(A * dec + B))
      const probFraud = 1 / (1 + Math.exp(this.weights.probA * decision + this.weights.probB));
      const fraudPct = Math.max(0, Math.min(100, probFraud * 100));
      const safePct = 100 - fraudPct;

      const brands = detectBrands(trimmed);
      let severity = "LOW / SAFE";
      let verdict = "LEGITIMATE";
      if (fraudPct >= 75) {
        severity = "CRITICAL";
        verdict = "SMISHING";
      } else if (fraudPct >= 50) {
        severity = "HIGH";
        verdict = "SMISHING";
      } else if (fraudPct >= 35) {
        severity = "ELEVATED";
        verdict = "LEGITIMATE";
      }

      contributions.sort((a, b) => Math.abs(b.contribution) - Math.abs(a.contribution));
      const sha256 = await sha256Hex(trimmed);
      const latencyMs = Math.max(0.1, performance.now() - t0);

      const result = {
        message: trimmed,
        verdict,
        severity,
        fraudProbability: fraudPct,
        safeProbability: safePct,
        decisionMargin: decision,
        brands,
        urls: urlDetails,
        urlModelVector: urlVec,
        contributions,
        tokenCount: tokens.length,
        matchedTokenCount: counts.size,
        sha256,
        latencyMs,
        timestamp: new Date().toISOString(),
        engine: "Edge Linear SVM (Exact Weights)"
      };
      result.siemLog = buildSiemLog(result);
      return result;
    }
  }

  global.SmishShield = {
    SmishShieldEngine,
    SAMPLE_MESSAGES,
    extractUrls,
    inspectUrlDeep,
    detectBrands,
    buildSiemLog
  };
})(window);
