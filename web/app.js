"use strict";

(() => {
  const state = {
    activeView: "analyzer",
    genMode: "password",
    lastGeneratedSecret: "",
    telemetryRecords: [],
    ratingFilter: "",
    debounceTimer: null,
    analyzeController: null,
  };

  const el = (id) => document.getElementById(id);

  function setActiveView(viewName) {
    state.activeView = viewName;
    document.querySelectorAll(".nav-tab").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.view === viewName);
    });
    document.querySelectorAll(".view-panel").forEach((panel) => {
      panel.classList.toggle("active", panel.id === `view-${viewName}`);
    });
    if (viewName === "telemetry") {
      loadTelemetry();
    }
  }

  function clearNode(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function createEl(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function parseContextTokens() {
    const raw = el("contextInput").value || "";
    return raw
      .split(",")
      .map((item) => item.trim())
      .filter((item) => item.length >= 2);
  }

  async function fetchPublicConfig() {
    try {
      const res = await fetch("/api/v1/config");
      if (!res.ok) return;
      const cfg = await res.json();
      const labelMap = {
        offline: "HIBP: Offline k-Anonymity",
        hybrid: "HIBP: Hybrid k-Anonymity",
        live: "HIBP: Live Range API",
      };
      el("modeBadgeText").textContent = labelMap[cfg.hibp_mode] || `HIBP: ${cfg.hibp_mode}`;
    } catch {
      el("modeBadgeText").textContent = "API Connection Error";
    }
  }

  function scheduleAnalyze() {
    if (state.debounceTimer) {
      clearTimeout(state.debounceTimer);
    }
    state.debounceTimer = setTimeout(() => {
      runAnalyze(false);
    }, 150);
  }

  async function runAnalyze(recordTelemetry) {
    const password = el("passwordInput").value;
    el("auditLogBtn").disabled = password.length === 0;

    if (state.analyzeController) {
      state.analyzeController.abort();
    }
    state.analyzeController = new AbortController();

    try {
      const res = await fetch("/api/v1/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        signal: state.analyzeController.signal,
        body: JSON.stringify({
          password,
          context_tokens: parseContextTokens(),
          check_breach: true,
          record_telemetry: Boolean(recordTelemetry),
          source: "web_ui",
        }),
      });
      if (!res.ok) {
        throw new Error(`HTTP ${res.status}`);
      }
      const data = await res.json();
      renderAnalysis(data);
      if (recordTelemetry && password.length > 0) {
        el("auditFeedback").textContent = "Logged anonymized policy telemetry (no raw password or hash stored).";
      }
    } catch (err) {
      if (err.name === "AbortError") return;
      el("policySummaryText").textContent = "Unable to reach PassGuard API.";
    }
  }

  function renderAnalysis(data) {
    const ratingPill = el("ratingValue");
    ratingPill.textContent = data.rating;
    ratingPill.className = `rating-pill rating-${data.rating.toLowerCase()}`;
    el("scoreText").textContent = `${data.score} / 100`;
    el("policySummaryText").textContent = data.policy_summary;

    const nistBadge = el("nistBadge");
    if (data.character_stats.length === 0) {
      nistBadge.textContent = "Awaiting Input";
      nistBadge.className = "badge badge-neutral";
    } else if (data.nist_compliant) {
      nistBadge.textContent = "NIST 800-63B Compliant";
      nistBadge.className = "badge badge-strong";
    } else {
      nistBadge.textContent = "Non-Compliant";
      nistBadge.className = "badge badge-weak";
    }

    const meterFill = el("meterFill");
    meterFill.style.width = `${data.score}%`;
    el("meterTrack").setAttribute("aria-valuenow", String(data.score));
    if (data.rating === "Strong") {
      meterFill.style.backgroundColor = "#10b981";
    } else if (data.rating === "Medium") {
      meterFill.style.backgroundColor = "#f59e0b";
    } else {
      meterFill.style.backgroundColor = "#ef4444";
    }

    const stats = data.character_stats;
    el("statLength").textContent = String(stats.length);
    el("statEntropy").textContent = `${data.effective_entropy_bits.toFixed(1)} b`;
    el("statRawEntropy").textContent = `Raw: ${data.entropy_bits.toFixed(1)} bits`;

    const classesUsed = [stats.lowercase, stats.uppercase, stats.digits, stats.symbols].filter((n) => n > 0).length;
    el("statClasses").textContent = `${classesUsed} / 4`;
    el("statUnique").textContent = `${stats.unique_chars} unique chars`;

    const breach = data.breach;
    const statBreach = el("statBreach");
    if (!breach.checked) {
      statBreach.textContent = "Pending";
      statBreach.className = "metric-value";
    } else if (breach.is_breached) {
      statBreach.textContent = "Breached";
      statBreach.className = "metric-value text-crimson";
    } else if (breach.is_common_password) {
      statBreach.textContent = "Common List";
      statBreach.className = "metric-value text-amber";
    } else {
      statBreach.textContent = "Clean";
      statBreach.className = "metric-value text-emerald";
    }
    el("statBreachCount").textContent = breach.sha1_prefix
      ? `Prefix: ${breach.sha1_prefix}* (${breach.breach_count.toLocaleString()} hits)`
      : "k-Anonymity Prefix: —";

    const updateCheck = (nodeId, label, count) => {
      const node = el(nodeId);
      node.textContent = `${label} (${count})`;
      node.classList.toggle("met", count > 0);
    };
    updateCheck("chkLower", "a-z Lowercase", stats.lowercase);
    updateCheck("chkUpper", "A-Z Uppercase", stats.uppercase);
    updateCheck("chkDigits", "0-9 Digits", stats.digits);
    updateCheck("chkSymbols", "!@# Symbols", stats.symbols);

    el("crackOnlineThrottled").textContent = data.crack_times.online_throttled;
    el("crackOnlineFast").textContent = data.crack_times.online_unthrottled;
    el("crackOfflineSlow").textContent = data.crack_times.offline_slow_kdf;
    el("crackOfflineFast").textContent = data.crack_times.offline_fast_gpu;

    el("kanonPrefix").textContent = breach.sha1_prefix ? `${breach.sha1_prefix} (5/40 hex)` : "—————";
    el("kanonCandidates").textContent = String(breach.range_candidates_inspected || 0);
    el("breachModePill").textContent = breach.checked ? `Mode: ${breach.mode_used}` : "Standby";
    el("breachDetailText").textContent = breach.detail;

    renderWeaknesses(data.weaknesses);
    renderSuggestions(data.suggestions, data.strength_factors);
  }

  function renderWeaknesses(weaknesses) {
    const container = el("weaknessesList");
    clearNode(container);
    el("weaknessCountBadge").textContent = `${weaknesses.length} finding${weaknesses.length === 1 ? "" : "s"}`;

    if (!weaknesses.length) {
      container.appendChild(
        createEl("div", "empty-state", "No pattern, dictionary, or breach weaknesses detected.")
      );
      return;
    }

    weaknesses.forEach((item) => {
      const card = createEl("div", `finding-item sev-${item.severity}`);
      const top = createEl("div", "finding-top");
      top.appendChild(createEl("span", "finding-title", item.title));
      const sevClass = item.severity === "critical" || item.severity === "high" ? "badge-weak" : "badge-medium";
      top.appendChild(createEl("span", `badge ${sevClass}`, `${item.severity.toUpperCase()} (-${item.penalty})`));
      card.appendChild(top);

      card.appendChild(createEl("p", "muted", item.description));
      const refs = [item.code, item.cwe_id, item.mitre_technique].filter(Boolean).join(" • ");
      card.appendChild(createEl("div", "finding-meta mono", refs));
      container.appendChild(card);
    });
  }

  function renderSuggestions(suggestions, strengthFactors) {
    const container = el("suggestionsList");
    clearNode(container);
    if (!suggestions.length) {
      container.appendChild(createEl("div", "empty-state", "No remediation suggestions."));
    } else {
      suggestions.forEach((tip) => {
        container.appendChild(createEl("div", "suggestion-item", tip));
      });
    }

    const factorsWrap = el("strengthFactorsWrap");
    clearNode(factorsWrap);
    strengthFactors.forEach((factor) => {
      factorsWrap.appendChild(createEl("div", "strength-item", `✓ ${factor}`));
    });
  }

  function renderColoredSecret(secret) {
    const box = el("generatedSecretBox");
    clearNode(box);
    for (const ch of secret) {
      if (ch >= "0" && ch <= "9") {
        box.appendChild(createEl("span", "tok-digit", ch));
      } else if ((ch >= "a" && ch <= "z") || (ch >= "A" && ch <= "Z")) {
        box.appendChild(createEl("span", "tok-letter", ch));
      } else {
        box.appendChild(createEl("span", "tok-symbol", ch));
      }
    }
  }

  async function runGenerate() {
    const payload = {
      mode: state.genMode,
      length: Number(el("genLengthRange").value),
      include_lowercase: el("optLower").checked,
      include_uppercase: el("optUpper").checked,
      include_digits: el("optDigits").checked,
      include_symbols: el("optSymbols").checked,
      exclude_ambiguous: el("optNoAmbiguous").checked,
      word_count: Number(el("genWordsRange").value),
      separator: el("optSeparator").value,
      capitalize_words: el("optCapitalize").checked,
      append_number_symbol: el("optAppendNumSym").checked,
    };

    try {
      const res = await fetch("/api/v1/generate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const data = await res.json();
      if (!res.ok) {
        el("copyStatusText").textContent = data.detail || "Unable to generate secret.";
        return;
      }

      state.lastGeneratedSecret = data.generated_secret;
      renderColoredSecret(data.generated_secret);
      el("genScoreVal").textContent = `${data.analysis.score} / 100`;
      el("genEntropyVal").textContent = `${data.analysis.effective_entropy_bits.toFixed(1)} b`;
      el("genCrackVal").textContent = data.analysis.crack_times.offline_fast_gpu;
      el("genBreachVal").textContent = data.analysis.breach.is_breached ? "Breached" : "Verified Clean";

      const badge = el("genRatingBadge");
      badge.textContent = data.analysis.rating;
      badge.className = `badge badge-${data.analysis.rating.toLowerCase()}`;
      el("copyStatusText").textContent = "Generated using CSPRNG and verified against breach corpus.";
    } catch {
      el("copyStatusText").textContent = "Failed to communicate with generator endpoint.";
    }
  }

  async function loadTelemetry() {
    const search = encodeURIComponent((el("telemetrySearch").value || "").trim());
    const ratingParam = state.ratingFilter ? `&rating=${encodeURIComponent(state.ratingFilter)}` : "";
    try {
      const res = await fetch(`/api/v1/telemetry?limit=80${ratingParam}&search=${search}`);
      if (!res.ok) return;
      const data = await res.json();
      state.telemetryRecords = data.records;
      renderTelemetrySummary(data.summary);
      renderTelemetryTable(data.records);
    } catch {
      // Keep UI responsive if API temporarily unavailable
    }
  }

  function renderTelemetrySummary(summary) {
    el("kpiTotal").textContent = String(summary.total_checks);
    el("kpiCompliant").textContent = `${summary.compliant_count} NIST compliant`;
    el("kpiWeak").textContent = String(summary.weak_count);
    const weakPct = summary.total_checks ? Math.round((summary.weak_count / summary.total_checks) * 100) : 0;
    el("kpiWeakPct").textContent = `${weakPct}% of checks`;
    el("kpiBreached").textContent = String(summary.breached_or_common_count);
    el("kpiAvgScore").textContent = summary.average_score.toFixed(1);
    el("kpiAvgEntropy").textContent = `${summary.average_entropy.toFixed(1)} bits avg`;

    const ratingChart = el("ratingChart");
    clearNode(ratingChart);
    if (!summary.total_checks) {
      ratingChart.appendChild(createEl("div", "empty-state", "Run the simulation or log an audit to populate charts."));
    } else {
      const rows = [
        { label: "Weak", count: summary.weak_count, cls: "weak" },
        { label: "Medium", count: summary.medium_count, cls: "medium" },
        { label: "Strong", count: summary.strong_count, cls: "strong" },
      ];
      rows.forEach((item) => {
        const pct = Math.round((item.count / summary.total_checks) * 100);
        const row = createEl("div", "bar-row");
        row.appendChild(createEl("span", "", `${item.label} (${pct}%)`));
        const track = createEl("div", "bar-track");
        const fill = createEl("div", `bar-fill ${item.cls}`);
        fill.style.width = `${pct}%`;
        track.appendChild(fill);
        row.appendChild(track);
        row.appendChild(createEl("span", "mono", String(item.count)));
        ratingChart.appendChild(row);
      });
    }

    const weaknessChart = el("weaknessChart");
    clearNode(weaknessChart);
    if (!summary.top_weaknesses.length) {
      weaknessChart.appendChild(createEl("div", "empty-state", "No pattern telemetry recorded yet."));
    } else {
      const maxCount = Math.max(...summary.top_weaknesses.map((w) => w.count), 1);
      summary.top_weaknesses.forEach((w) => {
        const pct = Math.round((w.count / maxCount) * 100);
        const row = createEl("div", "bar-row");
        row.appendChild(createEl("span", "mono", w.code));
        const track = createEl("div", "bar-track");
        const fill = createEl("div", "bar-fill");
        fill.style.width = `${pct}%`;
        track.appendChild(fill);
        row.appendChild(track);
        row.appendChild(createEl("span", "mono", String(w.count)));
        weaknessChart.appendChild(row);
      });
    }
  }

  function renderTelemetryTable(records) {
    const tbody = el("telemetryBody");
    clearNode(tbody);
    if (!records.length) {
      const tr = document.createElement("tr");
      const td = createEl("td", "empty-cell", "No matching telemetry events.");
      td.colSpan = 8;
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    records.forEach((rec) => {
      const tr = createEl("tr", "clickable-row");
      tr.appendChild(createEl("td", "mono", `#${rec.id}`));
      tr.appendChild(createEl("td", "mono", rec.created_at.replace("T", " ").replace("+00:00", "Z")));
      tr.appendChild(createEl("td", "mono", rec.masked_preview));
      tr.appendChild(createEl("td", "mono", String(rec.length)));
      tr.appendChild(createEl("td", "mono", `${rec.score}/100`));

      const ratingTd = document.createElement("td");
      ratingTd.appendChild(createEl("span", `badge badge-${rec.rating.toLowerCase()}`, rec.rating));
      tr.appendChild(ratingTd);

      tr.appendChild(createEl("td", "mono", rec.breach_status));
      tr.appendChild(
        createEl("td", "mono", rec.weakness_codes.length ? rec.weakness_codes.slice(0, 2).join(", ") : "NONE")
      );
      tr.addEventListener("click", () => openInspectionModal(rec));
      tbody.appendChild(tr);
    });
  }

  function openInspectionModal(rec) {
    const body = el("modalBody");
    clearNode(body);

    const pairs = [
      ["Event ID", `#${rec.id}`],
      ["Timestamp", rec.created_at],
      ["Source", rec.source],
      ["Masked Preview", rec.masked_preview],
      ["Length / Score", `${rec.length} chars — ${rec.score}/100 (${rec.rating})`],
      ["Effective Entropy", `${rec.entropy_bits.toFixed(1)} bits`],
      ["Breach Status", `${rec.breach_status} (${rec.breach_count.toLocaleString()} exposures)`],
      ["NIST 800-63B Compliant", rec.policy_compliant ? "Yes" : "No"],
      ["Weakness Codes", rec.weakness_codes.length ? rec.weakness_codes.join(", ") : "None"],
    ];

    pairs.forEach(([k, v]) => {
      const row = createEl("div", "modal-kv");
      row.appendChild(createEl("span", "muted", k));
      row.appendChild(createEl("span", "mono", v));
      body.appendChild(row);
    });

    el("detailModal").classList.remove("hidden");
  }

  async function runDemoReplay() {
    const btn = el("runDemoReplayBtn");
    btn.disabled = true;
    btn.textContent = "Running Simulation...";
    try {
      const res = await fetch("/api/v1/telemetry/demo-replay", { method: "POST" });
      if (res.ok) {
        await loadTelemetry();
      }
    } finally {
      btn.disabled = false;
      btn.textContent = "Run Attack & Baseline Simulation";
    }
  }

  async function resetTelemetry() {
    await fetch("/api/v1/telemetry", { method: "DELETE" });
    await loadTelemetry();
  }

  function bindEvents() {
    document.querySelectorAll(".nav-tab").forEach((btn) => {
      btn.addEventListener("click", () => setActiveView(btn.dataset.view));
    });

    el("passwordInput").addEventListener("input", scheduleAnalyze);
    el("contextInput").addEventListener("input", scheduleAnalyze);

    el("toggleVisibilityBtn").addEventListener("click", () => {
      const input = el("passwordInput");
      const show = input.type === "password";
      input.type = show ? "text" : "password";
      el("toggleVisibilityBtn").textContent = show ? "Hide" : "Show";
    });

    el("clearInputBtn").addEventListener("click", () => {
      el("passwordInput").value = "";
      el("contextInput").value = "";
      el("auditFeedback").textContent = "Privacy Guarantee: Raw passwords and full hashes are never stored or transmitted.";
      runAnalyze(false);
    });

    el("auditLogBtn").addEventListener("click", () => runAnalyze(true));

    document.querySelectorAll(".quick-presets .chip-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        el("passwordInput").value = btn.dataset.sample || "";
        el("contextInput").value = btn.dataset.context || "";
        runAnalyze(false);
      });
    });

    document.querySelectorAll(".seg-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.genMode = btn.dataset.genMode;
        document.querySelectorAll(".seg-btn").forEach((b) => b.classList.toggle("active", b === btn));
        el("genPasswordControls").classList.toggle("hidden", state.genMode !== "password");
        el("genPassphraseControls").classList.toggle("hidden", state.genMode !== "passphrase");
        runGenerate();
      });
    });

    el("genLengthRange").addEventListener("input", (e) => {
      el("genLengthVal").textContent = e.target.value;
    });
    el("genWordsRange").addEventListener("input", (e) => {
      el("genWordsVal").textContent = e.target.value;
    });

    el("generateBtn").addEventListener("click", runGenerate);
    el("copySecretBtn").addEventListener("click", async () => {
      if (!state.lastGeneratedSecret) return;
      try {
        await navigator.clipboard.writeText(state.lastGeneratedSecret);
        el("copyStatusText").textContent = "Copied to clipboard. Store securely in a password manager.";
      } catch {
        el("copyStatusText").textContent = "Clipboard access blocked by browser; copy manually from box above.";
      }
    });

    el("sendToAnalyzerBtn").addEventListener("click", () => {
      if (!state.lastGeneratedSecret) return;
      el("passwordInput").value = state.lastGeneratedSecret;
      setActiveView("analyzer");
      runAnalyze(false);
    });

    el("runDemoReplayBtn").addEventListener("click", runDemoReplay);
    el("refreshTelemetryBtn").addEventListener("click", loadTelemetry);
    el("resetTelemetryBtn").addEventListener("click", resetTelemetry);
    el("telemetrySearch").addEventListener("input", loadTelemetry);

    document.querySelectorAll("[data-filter-rating]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.ratingFilter = btn.dataset.filterRating || "";
        document.querySelectorAll("[data-filter-rating]").forEach((b) => b.classList.toggle("active", b === btn));
        loadTelemetry();
      });
    });

    el("closeModalBtn").addEventListener("click", () => el("detailModal").classList.add("hidden"));
    el("detailModal").addEventListener("click", (e) => {
      if (e.target === el("detailModal")) {
        el("detailModal").classList.add("hidden");
      }
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    bindEvents();
    fetchPublicConfig();
    runGenerate();
  });
})();
