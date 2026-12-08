/* AegisMCP02 Forensics Tab & Modal (Priority 4) */
(function () {
  const esc = (str) =>
    String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");

  function highlightFieldSpans(text, matches) {
    if (!text) return "";
    if (!matches || !matches.length) return esc(text);
    const sorted = [...matches].sort((a, b) => a.start - b.start);
    let out = "";
    let cursor = 0;
    for (const m of sorted) {
      const s = Math.max(cursor, m.start);
      const e = Math.max(s, m.end);
      if (s > cursor) out += esc(text.slice(cursor, s));
      if (e > s) {
        out += `<mark class="rule-span" title="${esc(m.rule_id)}: ${esc(m.name)}">${esc(text.slice(s, e))}</mark>`;
      }
      cursor = Math.max(cursor, e);
    }
    if (cursor < text.length) out += esc(text.slice(cursor));
    return out;
  }

  let currentEntryData = null;

  async function openEntryModal(entryId) {
    const modal = document.getElementById("forensicsModal");
    const title = document.getElementById("fModalTitle");
    const sub = document.getElementById("fModalSubtitle");
    const body = document.getElementById("fModalBody");

    modal.classList.remove("hidden");
    title.textContent = `Forensic Proof — Entry #${entryId}`;
    sub.textContent = "Loading cryptographic proof & detection artifacts...";
    body.innerHTML = `<div class="muted">Loading...</div>`;

    try {
      const res = await fetch(`/api/ledger/entry/${entryId}`);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      currentEntryData = data;
      const e = data.entry;
      const proof = data.chain_proof;
      const chainBadge = proof.chain_valid
        ? `<span class="pill pill-success">✓ CHAIN VALID</span>`
        : `<span class="pill pill-danger">✕ CHAIN BROKEN</span>`;

      sub.innerHTML = `${esc(e.ts)} | Type: ${esc(e.event_type)} | Mode: ${esc((e.context && e.context.mode) || "NORMAL")} | ${chainBadge}`;

      // Group rule matches by field for span highlighting
      const matchesByField = {};
      for (const m of data.rule_matches || []) {
        (matchesByField[m.field] = matchesByField[m.field] || []).push(m);
      }

      const fieldsHtml = Object.entries(data.searchable_fields || {})
        .filter(([, val]) => val && val.length > 0)
        .map(([fname, val]) => {
          const highlighted = highlightFieldSpans(val, matchesByField[fname] || []);
          return `<div class="mt-1"><div class="muted small mono">${esc(fname)}</div><pre class="code-box mono">${highlighted}</pre></div>`;
        })
        .join("");

      const rulesHtml = (data.rule_matches || []).length
        ? (data.rule_matches || [])
            .map(
              (m) => `
              <div class="mt-1 small">
                <span class="pill pill-danger">${esc(m.rule_id)}</span>
                <strong>${esc(m.name)}</strong> (${esc(m.category)}, ${esc(m.severity)}, weight=${m.weight})
                <div class="muted">Matched in <code>${esc(m.field)}[${m.start}:${m.end}]</code>: <code>${esc(m.matched_text)}</code></div>
                <div class="muted">${esc(m.description)} — <em>${esc(m.remediation)}</em></div>
              </div>`
            )
            .join("")
        : `<div class="muted small">No YAML rules matched.</div>`;

      const mlFeats = data.ml_features || [];
      const maxAbs = Math.max(0.01, ...mlFeats.map((f) => Math.abs(f.contribution)));
      const mlHtml = mlFeats.length
        ? mlFeats
            .map((f) => {
              const pct = Math.min(100, Math.round((Math.abs(f.contribution) / maxAbs) * 100));
              const cls = f.contribution >= 0 ? "pos" : "neg";
              return `
                <div class="feat-bar-row mono">
                  <span style="min-width:130px">${esc(f.feature)}</span>
                  <div class="feat-bar-track"><div class="feat-bar-fill ${cls}" style="width:${pct}%"></div></div>
                  <span style="min-width:80px;text-align:right">${f.contribution >= 0 ? "+" : ""}${f.contribution}</span>
                </div>`;
            })
            .join("")
        : `<div class="muted small">No active ML features extracted.</div>`;

      const fusion = data.fusion || {};
      const manifestHtml = data.manifest_diff
        ? `<pre class="code-box mono">${esc(JSON.stringify(data.manifest_diff, null, 2))}</pre>`
        : `<div class="muted small">No MCP manifest attached or no schema diff.</div>`;

      body.innerHTML = `
        <div class="forensic-section">
          <h4>1. Full Payload (Pretty-Printed)</h4>
          <pre class="code-box mono">${esc(JSON.stringify(data.payload, null, 2))}</pre>
        </div>

        <div class="forensic-section">
          <h4>2. Matched Rules &amp; Span Highlighting</h4>
          ${rulesHtml}
          ${fieldsHtml}
        </div>

        <div class="forensic-section">
          <h4>3. Hybrid ML Explainability &amp; Fusion</h4>
          <div class="mono small mb-1">
            Rule Score: <strong>${e.rule_score}</strong> |
            ML Score: <strong>${e.ml_score}</strong> |
            Combined: <strong>${e.combined_score}</strong>
            (mode=${esc(fusion.mode || "weighted")})
          </div>
          <div class="mt-1">${mlHtml}</div>
        </div>

        <div class="forensic-section">
          <h4>4. Manifest Diff / Rug-Pull Inspection</h4>
          ${manifestHtml}
        </div>

        <div class="forensic-section">
          <h4>5. SHA-256 Chain Proof ${chainBadge}</h4>
          <div class="chain-proof-row mono">
            <div class="chain-node">
              <div class="muted">prev_hash</div>
              <div class="break-all">${esc(proof.prev_hash)}</div>
              <div class="${proof.prev_link_valid ? "success-text" : "danger-text"}">${proof.prev_link_valid ? "✓ Prev link valid" : "✕ Prev link mismatch"}</div>
            </div>
            <div class="chain-arrow">→</div>
            <div class="chain-node">
              <div class="muted">entry_hash (#${e.id})</div>
              <div class="break-all">${esc(proof.entry_hash)}</div>
              <div class="${proof.self_hash_valid ? "success-text" : "danger-text"}">${proof.self_hash_valid ? "✓ Self SHA-256 valid" : "✕ Tampered payload/hash"}</div>
            </div>
            <div class="chain-arrow">→</div>
            <div class="chain-node">
              <div class="muted">next_hash (${proof.next_entry_id ? "#" + proof.next_entry_id : "HEAD"})</div>
              <div class="break-all">${esc(proof.next_hash || "LATEST HEAD ENTRY")}</div>
              <div class="${proof.next_link_valid ? "success-text" : "danger-text"}">${proof.next_link_valid ? "✓ Next link valid" : "✕ Next link broken"}</div>
            </div>
          </div>
        </div>
      `;
    } catch (err) {
      body.innerHTML = `<div class="danger-text">Failed to load entry forensics: ${esc(err.message)}</div>`;
    }
  }

  async function verifyFromGenesis() {
    const banner = document.getElementById("verifyBanner");
    try {
      const res = await fetch("/api/ledger/verify");
      const v = await res.json();
      banner.classList.remove("hidden", "ok", "bad");
      if (v.valid) {
        banner.classList.add("ok");
        banner.textContent = `✓ VERIFIED FROM GENESIS: ${v.count} entries intact. Head SHA-256: ${v.head_hash}`;
      } else {
        banner.classList.add("bad");
        banner.textContent = `✕ TAMPER DETECTED at entry #${v.broken_at_id}! Broken IDs: ${(v.broken_ids || []).join(", ")}`;
      }
      if (window.AegisApp && window.AegisApp.updateChainFooter) {
        window.AegisApp.updateChainFooter(v.valid, v.head_hash);
      }
      return v;
    } catch (err) {
      banner.classList.remove("hidden", "ok");
      banner.classList.add("bad");
      banner.textContent = `Error verifying chain: ${err.message}`;
    }
  }

  async function refreshForensicsTable() {
    const dec = document.getElementById("forensicsDecision").value;
    const sev = document.getElementById("forensicsSeverity").value;
    const dateVal = document.getElementById("forensicsDate").value;
    const params = new URLSearchParams({ limit: "100" });
    if (dec) params.set("decision", dec);
    if (sev) params.set("severity", sev);
    if (dateVal) params.set("date", dateVal);

    const [evRes, verRes] = await Promise.all([
      fetch(`/api/events?${params.toString()}`),
      fetch("/api/ledger/verify"),
    ]);
    const evData = await evRes.json();
    const verData = await verRes.json();
    const brokenSet = new Set(verData.broken_ids || []);

    const tbody = document.getElementById("forensicsTableBody");
    tbody.innerHTML = (evData.events || [])
      .map((e) => {
        const broken = brokenSet.has(e.id);
        const pillCls =
          e.decision === "BLOCK" || e.decision === "DENIED" || e.decision === "LOCKED"
            ? "pill-danger"
            : e.decision === "HITL"
            ? "pill-warning"
            : "pill-success";
        return `
          <tr data-entry-id="${e.id}">
            <td class="mono">#${e.id}</td>
            <td class="mono small">${esc(e.ts.slice(0, 19).replace("T", " "))}</td>
            <td class="mono small">${esc(e.event_type)}</td>
            <td class="mono">${esc(e.tool)}</td>
            <td><span class="pill ${pillCls}">${esc(e.decision)}</span></td>
            <td><span class="pill pill-muted">${esc(e.severity)}</span></td>
            <td class="mono small">${broken ? '<span class="danger-text">✕</span>' : '<span class="success-text">✓</span>'} ${esc(e.entry_hash.slice(0, 14))}…</td>
            <td><button class="btn btn-ghost btn-sm inspect-entry-btn" data-entry-id="${e.id}">Proof</button></td>
          </tr>`;
      })
      .join("");

    tbody.querySelectorAll("tr[data-entry-id]").forEach((tr) => {
      tr.addEventListener("click", () => openEntryModal(Number(tr.dataset.entryId)));
    });
  }

  function initForensics() {
    document.getElementById("btnVerifyGenesis").addEventListener("click", verifyFromGenesis);
    ["forensicsDecision", "forensicsSeverity", "forensicsDate"].forEach((id) => {
      document.getElementById(id).addEventListener("change", refreshForensicsTable);
    });

    const close = () => document.getElementById("forensicsModal").classList.add("hidden");
    document.getElementById("fModalCloseBtn").addEventListener("click", close);
    document.getElementById("forensicsModalBackdrop").addEventListener("click", close);

    document.getElementById("fModalVerifyBtn").addEventListener("click", async () => {
      const v = await verifyFromGenesis();
      if (window.AegisApp) {
        window.AegisApp.toast(
          v && v.valid ? "Chain verified intact from GENESIS" : "Chain verification FAILED!",
          v && v.valid ? "success" : "danger"
        );
      }
    });

    document.getElementById("fModalExportBtn").addEventListener("click", () => {
      if (!currentEntryData) return;
      const blob = new Blob([JSON.stringify(currentEntryData, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `aegismcp02_entry_${currentEntryData.entry.id}.json`;
      a.click();
      URL.revokeObjectURL(url);
    });
  }

  window.AegisForensics = {
    init: initForensics,
    refresh: refreshForensicsTable,
    openEntryModal,
    verifyFromGenesis,
  };
})();
