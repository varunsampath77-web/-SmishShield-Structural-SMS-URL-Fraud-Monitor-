/* SmishShield Interactive UI Controller */
(function () {
  "use strict";

  const STORAGE_KEY = "smishshield_history_v1";
  const THEME_KEY = "smishshield_theme_v1";
  const GAUGE_LEN = 251.3;

  let engine = null;
  let weights = null;
  let apiMode = false;
  let lastResult = null;
  let batchResults = [];
  let liveTimer = null;

  const $ = (id) => document.getElementById(id);

  function showToast(msg) {
    const el = $("toast");
    el.textContent = msg;
    el.classList.add("show");
    clearTimeout(el._t);
    el._t = setTimeout(() => el.classList.remove("show"), 2300);
  }

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function downloadFile(filename, content, mime) {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  function loadHistory() {
    try {
      return JSON.parse(localStorage.getItem(STORAGE_KEY) || "[]");
    } catch {
      return [];
    }
  }

  function saveHistory(items) {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(items.slice(0, 50)));
    } catch {
      // Ignore storage quota errors
    }
    updateHistoryUI();
  }

  function addToHistory(res) {
    const list = loadHistory();
    if (list.length && list[0].message === res.message) return;
    list.unshift({
      message: res.message,
      verdict: res.verdict,
      severity: res.severity,
      fraudProbability: Number(res.fraudProbability.toFixed(1)),
      brands: res.brands,
      hasUrl: res.urls.length > 0,
      timestamp: res.timestamp
    });
    saveHistory(list);
    $("statScanned").textContent = String(list.length);
  }

  /* Theme */
  function applyTheme(theme) {
    document.documentElement.setAttribute("data-theme", theme);
    $("themeIconSun").classList.toggle("hidden", theme === "light");
    $("themeIconMoon").classList.toggle("hidden", theme !== "light");
    try { localStorage.setItem(THEME_KEY, theme); } catch {}
  }

  /* Tabs */
  function switchTab(name) {
    document.querySelectorAll(".tab").forEach((b) => {
      const active = b.dataset.tab === name;
      b.classList.toggle("active", active);
      b.setAttribute("aria-selected", String(active));
    });
    document.querySelectorAll(".tab-panel").forEach((p) => {
      p.classList.toggle("active", p.id === `tab-${name}`);
    });
    if (name === "history") updateHistoryUI();
  }

  /* Live input metadata */
  function updateMeta() {
    const text = $("smsInput").value;
    const words = text.trim() ? text.trim().split(/\s+/).length : 0;
    const urls = window.SmishShield.extractUrls(text).length;
    $("charMeta").textContent = `${text.length} chars · ${words} words · ${urls} URL${urls === 1 ? "" : "s"}`;
  }

  /* Token Highlighting */
  function renderHighlighted(res) {
    const box = $("tokenPreviewBox");
    const target = $("highlightedText");
    if (!res || !res.message) {
      box.classList.add("hidden");
      return;
    }
    const contribMap = new Map();
    for (const c of res.contributions) {
      if (c.type === "text") contribMap.set(c.feature.toLowerCase(), c.contribution);
    }

    const urlPattern = /(https?:\/\/[^\s<>"{}|\\^`[\]]+|www\.[^\s<>"{}|\\^`[\]]+)/gi;
    const parts = res.message.split(urlPattern);
    const html = parts.map((part) => {
      if (!part) return "";
      if (/^(https?:\/\/|www\.)/i.test(part)) {
        return `<span class="tok-url" title="Embedded URL payload">${escapeHtml(part)}</span>`;
      }
      return escapeHtml(part).replace(/([A-Za-z0-9_]{2,})/g, (word) => {
        const key = word.toLowerCase();
        if (!contribMap.has(key)) return word;
        const c = contribMap.get(key);
        if (c > 0.005) {
          return `<span class="tok-fraud" title="Fraud contribution: +${c.toFixed(3)}">${word}</span>`;
        }
        if (c < -0.005) {
          return `<span class="tok-safe" title="Safe contribution: ${c.toFixed(3)}">${word}</span>`;
        }
        return word;
      });
    }).join("");

    target.innerHTML = html;
    box.classList.remove("hidden");
  }

  /* Render analysis result */
  function renderResult(res) {
    lastResult = res;
    $("emptyVerdict").classList.add("hidden");
    $("verdictContent").classList.remove("hidden");
    $("telemetryGrid").classList.remove("hidden");
    $("copyReportBtn").disabled = false;
    $("downloadJsonBtn").disabled = false;

    const sevEl = $("severityBadge");
    sevEl.textContent = res.severity;
    sevEl.className = "severity-badge " + (
      res.severity === "CRITICAL" ? "sev-critical" :
      res.severity === "HIGH" || res.severity === "ELEVATED" ? "sev-high" : "sev-safe"
    );

    const isFraud = res.verdict === "SMISHING";
    $("verdictTitle").textContent = isFraud
      ? "Smishing Vector Detected"
      : res.severity === "ELEVATED"
        ? "Low–Moderate Risk (Monitor)"
        : "Legitimate Message Profile";

    $("latencyBadge").textContent = `${res.latencyMs.toFixed(1)} ms`;
    $("fraudPct").textContent = `${res.fraudProbability.toFixed(1)}%`;
    $("safePct").textContent = `${res.safeProbability.toFixed(1)}%`;
    $("marginVal").textContent = `${res.decisionMargin >= 0 ? "+" : ""}${res.decisionMargin.toFixed(3)}`;

    // Gauge arc
    const arc = $("gaugeArc");
    const offset = GAUGE_LEN * (1 - res.fraudProbability / 100);
    arc.style.strokeDashoffset = String(offset);
    arc.style.stroke = res.fraudProbability >= 75 ? "#ef4444" : res.fraudProbability >= 50 ? "#f59e0b" : "#10b981";

    $("safeBar").style.width = `${res.safeProbability}%`;
    $("fraudBar").style.width = `${Math.max(0, Math.min(100, res.fraudProbability))}%`;

    $("verdictSummary").textContent = isFraud
      ? "Textual urgency patterns and/or structural URL indicators align with known regional smishing templates. Avoid clicking embedded links."
      : "No strong smishing payload signatures triggered the Linear SVM threshold. Always verify unexpected requests through official apps.";

    $("sha256Val").textContent = res.sha256;

    // Brands
    const brandList = $("brandBadges");
    if (res.brands.length) {
      brandList.innerHTML = res.brands.map((b) => `<span class="brand-pill flagged">⚠️ ${escapeHtml(b)}</span>`).join("");
    } else {
      brandList.innerHTML = `<span class="brand-pill">No specific brand impersonation detected</span>`;
    }

    // URL Metrics
    const [hasUrl, isHttp, dotLayers] = res.urlModelVector;
    $("urlMetricsGrid").innerHTML = `
      <div class="url-stat ${hasUrl ? "bad" : ""}"><span class="u-val">${hasUrl ? res.urls.length : 0}</span><span class="u-lbl">Links Found</span></div>
      <div class="url-stat ${isHttp ? "bad" : ""}"><span class="u-val">${isHttp ? "HTTP" : hasUrl ? "HTTPS" : "N/A"}</span><span class="u-lbl">Protocol</span></div>
      <div class="url-stat ${dotLayers >= 3 ? "bad" : ""}"><span class="u-val">${dotLayers}</span><span class="u-lbl">Dot Depth</span></div>
    `;

    const details = $("urlDetailsList");
    if (!res.urls.length) {
      details.innerHTML = `<p class="card-sub">No embedded hyperlinks detected in this message.</p>`;
    } else {
      details.innerHTML = res.urls.map((u) => `
        <div class="url-detail-card">
          <code>${escapeHtml(u.url)}</code>
          <div class="flag-tags">
            ${u.flags.length
              ? u.flags.map((f) => `<span class="flag-tag">${escapeHtml(f)}</span>`).join("")
              : `<span class="flag-tag ok">No structural red flags</span>`}
          </div>
        </div>
      `).join("");
    }

    // Contributions
    const contribEl = $("featureContribList");
    if (!res.contributions.length) {
      contribEl.innerHTML = `<p class="card-sub">No known TF-IDF vocabulary or URL features matched this input. Baseline SVM intercept applied.</p>`;
    } else {
      const top = res.contributions.slice(0, 14);
      const maxAbs = Math.max(...top.map((c) => Math.abs(c.contribution)), 0.05);
      contribEl.innerHTML = top.map((c) => {
        const pct = (Math.abs(c.contribution) / maxAbs) * 100;
        const pos = c.contribution >= 0;
        return `
          <div class="contrib-row">
            <span class="contrib-term" title="${escapeHtml(c.feature)}">${escapeHtml(c.feature)}</span>
            <div class="contrib-bar-wrap"><div class="contrib-bar ${pos ? "pos" : "neg"}" style="width:${pct.toFixed(1)}%"></div></div>
            <span class="contrib-val ${pos ? "danger-text" : "safe-text"}">${pos ? "+" : ""}${c.contribution.toFixed(3)}</span>
          </div>
        `;
      }).join("");
    }

    // SIEM log
    $("siemLog").textContent = res.siemLog;
    renderHighlighted(res);
  }

  /* Run analysis (API if available, else exact local engine) */
  async function runAnalysis(saveHist = true) {
    const text = $("smsInput").value.trim();
    if (!text) {
      showToast("Paste an SMS message or pick a sample vector first.");
      return;
    }
    if (!engine) {
      showToast("ML engine is still initializing…");
      return;
    }

    let result;
    if (apiMode) {
      try {
        const resp = await fetch("/api/analyze", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ message: text })
        });
        if (!resp.ok) throw new Error("API error");
        result = await resp.json();
      } catch {
        result = await engine.analyze(text);
      }
    } else {
      result = await engine.analyze(text);
    }

    renderResult(result);
    if (saveHist) addToHistory(result);
  }

  /* Batch scanner */
  async function runBatchScan() {
    const raw = $("batchInput").value.trim();
    if (!raw || !engine) {
      showToast("Add at least one SMS line to scan.");
      return;
    }
    const lines = raw.split(/\r?\n/).map((l) => l.trim()).filter(Boolean).slice(0, 100);
    batchResults = [];
    for (const line of lines) {
      batchResults.push(await engine.analyze(line));
    }

    const fraudCount = batchResults.filter((r) => r.verdict === "SMISHING").length;
    const avgRisk = batchResults.reduce((s, r) => s + r.fraudProbability, 0) / batchResults.length;

    $("bTotal").textContent = String(batchResults.length);
    $("bFraud").textContent = String(fraudCount);
    $("bSafe").textContent = String(batchResults.length - fraudCount);
    $("bAvg").textContent = `${avgRisk.toFixed(1)}%`;

    $("batchTableBody").innerHTML = batchResults.map((r, i) => `
      <tr>
        <td>${i + 1}</td>
        <td title="${escapeHtml(r.message)}">${escapeHtml(r.message.slice(0, 72))}${r.message.length > 72 ? "…" : ""}</td>
        <td><strong>${r.fraudProbability.toFixed(1)}%</strong></td>
        <td><span class="verdict-pill ${r.verdict === "SMISHING" ? "fraud" : "safe"}">${r.verdict}</span></td>
        <td>${escapeHtml(r.brands.join(", ") || "—")}</td>
        <td>${r.urls.length ? `${r.urls.length} link${r.urls.length > 1 ? "s" : ""}` : "None"}</td>
      </tr>
    `).join("");

    $("batchResultsWrap").classList.remove("hidden");
    $("exportBatchCsvBtn").disabled = false;
    $("exportBatchJsonBtn").disabled = false;
    showToast(`Scanned ${batchResults.length} messages.`);
  }

  function exportBatchCsv() {
    if (!batchResults.length) return;
    const header = "index,verdict,severity,fraud_probability,decision_margin,brands,url_count,sha256,message\n";
    const rows = batchResults.map((r, i) => {
      const esc = (s) => `"${String(s).replace(/"/g, '""')}"`;
      return [
        i + 1, r.verdict, r.severity, r.fraudProbability.toFixed(2),
        r.decisionMargin.toFixed(4), esc(r.brands.join("; ")), r.urls.length,
        r.sha256, esc(r.message)
      ].join(",");
    }).join("\n");
    downloadFile("smishshield-batch-report.csv", header + rows, "text/csv;charset=utf-8");
  }

  /* History UI */
  function updateHistoryUI() {
    const list = loadHistory();
    const badge = $("historyCountBadge");
    badge.textContent = String(list.length);
    badge.classList.toggle("hidden", list.length === 0);
    $("statScanned").textContent = String(list.length);

    const fraudCount = list.filter((x) => x.verdict === "SMISHING").length;
    $("hTotal").textContent = String(list.length);
    $("hFraud").textContent = String(fraudCount);
    $("hSafe").textContent = String(list.length - fraudCount);

    const brandCounts = new Map();
    for (const item of list) {
      for (const b of item.brands || []) {
        brandCounts.set(b, (brandCounts.get(b) || 0) + 1);
      }
    }
    const sortedBrands = Array.from(brandCounts.entries()).sort((a, b) => b[1] - a[1]);
    $("hTopBrand").textContent = sortedBrands.length ? sortedBrands[0][0].split(" / ")[0] : "—";

    const chart = $("brandChart");
    if (!sortedBrands.length) {
      chart.innerHTML = `<p class="card-sub">Run a few scans to visualize targeted brand patterns.</p>`;
    } else {
      const maxVal = sortedBrands[0][1];
      chart.innerHTML = sortedBrands.map(([name, count]) => `
        <div class="chart-row">
          <span>${escapeHtml(name)}</span>
          <div class="bar-track"><div class="chart-fill" style="width:${((count / maxVal) * 100).toFixed(1)}%"></div></div>
          <strong>${count}</strong>
        </div>
      `).join("");
    }

    const histEl = $("historyList");
    if (!list.length) {
      histEl.innerHTML = `<p class="card-sub">No saved scans yet.</p>`;
    } else {
      histEl.innerHTML = list.map((item, idx) => `
        <div class="history-item" data-idx="${idx}">
          <div style="min-width:0">
            <div class="history-msg">${escapeHtml(item.message)}</div>
            <div class="history-meta">${item.fraudProbability.toFixed(1)}% · ${escapeHtml((item.brands || []).join(", ") || "Generic")}</div>
          </div>
          <span class="verdict-pill ${item.verdict === "SMISHING" ? "fraud" : "safe"}">${item.verdict}</span>
        </div>
      `).join("");

      histEl.querySelectorAll(".history-item").forEach((el) => {
        el.addEventListener("click", () => {
          const item = list[Number(el.dataset.idx)];
          if (!item) return;
          $("smsInput").value = item.message;
          updateMeta();
          switchTab("inspector");
          runAnalysis(false);
        });
      });
    }
  }

  /* Model Explorer */
  function renderModelExplorer(query = "") {
    if (!weights) return;
    $("statFeatures").textContent = String(weights.n_features);
    $("modelSpecs").innerHTML = `
      <div class="spec-box"><span>Estimator</span><strong>Linear SVC</strong></div>
      <div class="spec-box"><span>Total Features</span><strong>${weights.n_features}</strong></div>
      <div class="spec-box"><span>TF-IDF Vocab</span><strong>${weights.n_text_features}</strong></div>
      <div class="spec-box"><span>URL Features</span><strong>${weights.n_url_features}</strong></div>
      <div class="spec-box"><span>Support Vectors</span><strong>${weights.n_support_vectors}</strong></div>
      <div class="spec-box"><span>Intercept (b)</span><strong>${weights.intercept.toFixed(4)}</strong></div>
    `;

    const q = query.trim().toLowerCase();
    const filtered = weights.features.filter((f) => !q || f.term.includes(q));
    const fraudTerms = [...filtered].sort((a, b) => b.coef - a.coef).slice(0, 12);
    const safeTerms = [...filtered].sort((a, b) => a.coef - b.coef).slice(0, 12);

    const maxFraud = Math.max(...fraudTerms.map((f) => Math.abs(f.coef)), 0.1);
    const maxSafe = Math.max(...safeTerms.map((f) => Math.abs(f.coef)), 0.1);

    $("topFraudTerms").innerHTML = fraudTerms.map((f) => `
      <div class="contrib-row">
        <span class="contrib-term">${escapeHtml(f.term)}</span>
        <div class="contrib-bar-wrap"><div class="contrib-bar pos" style="width:${(Math.max(0, f.coef) / maxFraud * 100).toFixed(1)}%"></div></div>
        <span class="contrib-val danger-text">${f.coef >= 0 ? "+" : ""}${f.coef.toFixed(3)}</span>
      </div>
    `).join("") || `<p class="card-sub">No matching terms.</p>`;

    $("topSafeTerms").innerHTML = safeTerms.map((f) => `
      <div class="contrib-row">
        <span class="contrib-term">${escapeHtml(f.term)}</span>
        <div class="contrib-bar-wrap"><div class="contrib-bar neg" style="width:${(Math.max(0, -f.coef) / maxSafe * 100).toFixed(1)}%"></div></div>
        <span class="contrib-val safe-text">${f.coef >= 0 ? "+" : ""}${f.coef.toFixed(3)}</span>
      </div>
    `).join("") || `<p class="card-sub">No matching terms.</p>`;
  }

  /* Initialization */
  async function init() {
    applyTheme(localStorage.getItem(THEME_KEY) || "dark");
    updateHistoryUI();

    try {
      const resp = await fetch("model_weights.json");
      weights = await resp.json();
      engine = new window.SmishShield.SmishShieldEngine(weights);
      renderModelExplorer();
      $("engineText").textContent = "Edge SVM Ready";
    } catch (e) {
      $("engineText").textContent = "Weights Error";
      showToast("Failed to load model_weights.json");
    }

    // Check if FastAPI backend is live on the same origin
    try {
      const h = await fetch("/api/health", { method: "GET" });
      if (h.ok) {
        const data = await h.json();
        if (data && data.status === "ok") {
          apiMode = true;
          $("engineText").textContent = "FastAPI + SVM Live";
        }
      }
    } catch {
      // Running statically on GitHub Pages — completely normal!
    }

    // Wire events
    $("themeToggle").addEventListener("click", () => {
      const cur = document.documentElement.getAttribute("data-theme");
      applyTheme(cur === "dark" ? "light" : "dark");
    });

    document.querySelectorAll(".tab").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });

    document.querySelectorAll("[data-sample]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const msg = window.SmishShield.SAMPLE_MESSAGES[btn.dataset.sample];
        if (!msg) return;
        $("smsInput").value = msg;
        updateMeta();
        runAnalysis(true);
      });
    });

    $("smsInput").addEventListener("input", () => {
      updateMeta();
      if ($("liveModeToggle").checked) {
        clearTimeout(liveTimer);
        liveTimer = setTimeout(() => {
          if ($("smsInput").value.trim().length > 3) runAnalysis(false);
        }, 260);
      }
    });

    $("analyzeBtn").addEventListener("click", () => runAnalysis(true));
    $("clearBtn").addEventListener("click", () => {
      $("smsInput").value = "";
      updateMeta();
      $("tokenPreviewBox").classList.add("hidden");
      $("emptyVerdict").classList.remove("hidden");
      $("verdictContent").classList.add("hidden");
      $("telemetryGrid").classList.add("hidden");
      $("copyReportBtn").disabled = true;
      $("downloadJsonBtn").disabled = true;
    });

    $("copyReportBtn").addEventListener("click", async () => {
      if (!lastResult) return;
      await navigator.clipboard.writeText(lastResult.siemLog);
      showToast("SIEM report copied to clipboard.");
    });

    $("copyLogBtn").addEventListener("click", async () => {
      if (!lastResult) return;
      await navigator.clipboard.writeText(lastResult.siemLog);
      showToast("Syslog copied.");
    });

    $("downloadJsonBtn").addEventListener("click", () => {
      if (!lastResult) return;
      downloadFile(`smishshield-${lastResult.sha256.slice(0, 8)}.json`, JSON.stringify(lastResult, null, 2), "application/json");
    });

    $("downloadLogBtn").addEventListener("click", () => {
      if (!lastResult) return;
      downloadFile(`smishshield-${lastResult.sha256.slice(0, 8)}.log`, lastResult.siemLog, "text/plain");
    });

    // Batch
    $("loadBatchDemoBtn").addEventListener("click", () => {
      $("batchInput").value = Object.values(window.SmishShield.SAMPLE_MESSAGES).slice(0, 6).join("\n");
    });
    $("runBatchBtn").addEventListener("click", runBatchScan);
    $("exportBatchCsvBtn").addEventListener("click", exportBatchCsv);
    $("exportBatchJsonBtn").addEventListener("click", () => {
      if (!batchResults.length) return;
      downloadFile("smishshield-batch-report.json", JSON.stringify(batchResults, null, 2), "application/json");
    });
    $("batchFileInput").addEventListener("change", (ev) => {
      const file = ev.target.files[0];
      if (!file) return;
      const reader = new FileReader();
      reader.onload = () => {
        $("batchInput").value = String(reader.result || "").trim();
        showToast(`Loaded ${file.name}`);
      };
      reader.readAsText(file);
    });

    // History
    $("clearHistoryBtn").addEventListener("click", () => {
      saveHistory([]);
      showToast("Scan history cleared.");
    });
    $("exportHistoryBtn").addEventListener("click", () => {
      downloadFile("smishshield-history.json", JSON.stringify(loadHistory(), null, 2), "application/json");
    });

    // Vocab search
    $("vocabSearch").addEventListener("input", (e) => renderModelExplorer(e.target.value));

    updateMeta();
  }

  document.addEventListener("DOMContentLoaded", init);
})();
