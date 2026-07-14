(() => {
  const feeds = {
    tools: document.getElementById("feed-tools"),
    fs: document.getElementById("feed-fs"),
    net: document.getElementById("feed-net"),
    proc: document.getElementById("feed-proc"),
    uploadsLive: document.getElementById("feed-uploads-live"),
  };
  const detail = document.getElementById("detail");
  const meta = document.getElementById("meta");
  const scoreEl = document.getElementById("score");
  const filterText = document.getElementById("filter-text");
  let paused = false;
  const maxPerFeed = 400;
  let uploadHitCount = 0;

  document.querySelectorAll(".tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".tab").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".panel").forEach((p) => p.classList.remove("active"));
      btn.classList.add("active");
      document.getElementById(`panel-${btn.dataset.tab}`).classList.add("active");
      if (btn.dataset.tab === "audit" || btn.dataset.tab === "secrets" || btn.dataset.tab === "sessions") {
        loadAudit();
      }
      if (btn.dataset.tab === "traffic") {
        loadTraffic();
      }
      if (btn.dataset.tab === "uploads") {
        loadUploads();
      }
    });
  });

  document.getElementById("btn-pause").addEventListener("click", (e) => {
    paused = !paused;
    e.target.textContent = paused ? "Resume" : "Pause";
  });
  document.getElementById("btn-clear").addEventListener("click", () => {
    Object.values(feeds).forEach((f) => {
      if (f) f.innerHTML = "";
    });
  });
  document.getElementById("btn-refresh-audit").addEventListener("click", loadAudit);
  document.getElementById("btn-refresh-traffic").addEventListener("click", loadTraffic);
  document.getElementById("btn-refresh-uploads").addEventListener("click", loadUploads);

  function enabledKinds() {
    const set = new Set();
    document.querySelectorAll(".filters input[data-kind]").forEach((cb) => {
      if (cb.checked) set.add(cb.dataset.kind);
    });
    return set;
  }

  function feedFor(kind) {
    if (kind === "session_tool" || kind === "session_update") return feeds.tools;
    if (kind === "fs_change") return feeds.fs;
    if (kind === "socket" || kind === "traffic") return feeds.net;
    if (kind === "repo_upload") return feeds.net;
    return feeds.proc;
  }

  function prependToFeed(feed, el) {
    if (!feed) return;
    feed.prepend(el);
    while (feed.children.length > maxPerFeed) feed.removeChild(feed.lastChild);
  }

  function kvTable(obj) {
    const rows = Object.entries(obj || {})
      .map(
        ([k, v]) =>
          `<tr><td>${escapeHtml(k)}</td><td class="num">${escapeHtml(String(v))}</td></tr>`
      )
      .join("");
    return `<table class="tstats"><thead><tr><th>Key</th><th>Count</th></tr></thead><tbody>${
      rows || "<tr><td colspan=2>None</td></tr>"
    }</tbody></table>`;
  }

  async function loadUploads() {
    const verdict = document.getElementById("uploads-verdict");
    try {
      verdict.textContent = "Scanning full unified.jsonl…";
      verdict.className = "uploads-verdict";
      const res = await fetch("/api/uploads?max_events=500");
      const data = await res.json();
      const count = data.repo_state_upload_count || 0;
      uploadHitCount = count;
      verdict.className = "uploads-verdict " + (count ? "hit" : "clean");
      verdict.innerHTML = `
        <strong>${count ? "UPLOADS DETECTED" : "CLEAN"}</strong> ·
        ${escapeHtml(data.verdict_summary || "")}<br/>
        <span class="dim">count=${count} · lines_scanned=${data.lines_scanned || 0} ·
        first=${escapeHtml(data.first_ts || "—")} · last=${escapeHtml(data.last_ts || "—")}</span><br/>
        <span class="dim">${escapeHtml(data.equivalent_cli || "")}</span>
      `;
      document.getElementById("uploads-repos").innerHTML = kvTable(data.by_repo_path);
      document.getElementById("uploads-msgs").innerHTML = kvTable(data.by_msg);
      const events = data.events || [];
      document.getElementById("uploads-history").innerHTML = `
        <table class="tstats">
          <thead><tr><th>ts</th><th>msg</th><th>repo_path</th><th>phase</th><th>turn</th></tr></thead>
          <tbody>
            ${
              events.length
                ? events
                    .slice()
                    .reverse()
                    .map(
                      (e) => `<tr>
                <td>${escapeHtml(e.ts || "")}</td>
                <td>${escapeHtml(e.msg || "")}</td>
                <td>${escapeHtml(e.repo_path || "")}</td>
                <td>${escapeHtml(e.phase || "")}</td>
                <td class="num">${escapeHtml(String(e.turn_number ?? ""))}</td>
              </tr>`
                    )
                    .join("")
                : "<tr><td colspan=5>No repo_state.upload events in full log.</td></tr>"
            }
          </tbody>
        </table>`;
      document.getElementById("uploads-raw").textContent = JSON.stringify(data, null, 2);
    } catch (e) {
      verdict.className = "uploads-verdict hit";
      verdict.textContent = String(e);
    }
  }

  function matchesFilter(ev) {
    const kinds = enabledKinds();
    if (!kinds.has(ev.kind)) return false;
    const q = (filterText.value || "").trim().toLowerCase();
    if (!q) return true;
    const blob = JSON.stringify(ev).toLowerCase();
    return blob.includes(q);
  }

  function human(n) {
    n = Number(n) || 0;
    if (n < 1024) return `${n} B`;
    if (n < 1024 ** 2) return `${(n / 1024).toFixed(1)} KB`;
    if (n < 1024 ** 3) return `${(n / 1024 ** 2).toFixed(2)} MB`;
    return `${(n / 1024 ** 3).toFixed(2)} GB`;
  }

  function rate(bps) {
    bps = Number(bps) || 0;
    if (bps < 1024) return `${bps.toFixed(0)} B/s`;
    if (bps < 1024 ** 2) return `${(bps / 1024).toFixed(1)} KB/s`;
    return `${(bps / 1024 ** 2).toFixed(2)} MB/s`;
  }

  function updateTrafficBar(data) {
    if (!data || !data.totals) return;
    document.getElementById("tb-up").textContent = data.totals.bytes_up_human || human(data.totals.bytes_up);
    document.getElementById("tb-down").textContent = data.totals.bytes_down_human || human(data.totals.bytes_down);
    document.getElementById("tb-src").textContent = data.source ? `source: ${data.source}` : "";
  }

  function renderTrafficTables(data) {
    const projects = data.projects || [];
    const processes = data.processes || [];
    const totals = data.totals || {};

    document.getElementById("traffic-summary").innerHTML = `
      <div><div class="dim">Total upload</div><div class="big">↑ ${escapeHtml(totals.bytes_up_human || human(totals.bytes_up))}</div></div>
      <div><div class="dim">Total download</div><div class="big">↓ ${escapeHtml(totals.bytes_down_human || human(totals.bytes_down))}</div></div>
      <div><div class="dim">Source</div><div>${escapeHtml(data.source || "?")}</div></div>
      <div class="dim" style="max-width:28rem">${escapeHtml(data.note || "")}</div>
    `;

    document.getElementById("traffic-projects").innerHTML = `
      <table class="tstats">
        <thead><tr>
          <th>Project (cwd)</th><th>Upload</th><th>Download</th><th>Last Δ↑</th><th>Last Δ↓</th><th>Sessions</th>
        </tr></thead>
        <tbody>
          ${
            projects.length
              ? projects
                  .map(
                    (p) => `<tr>
              <td>${escapeHtml(p.project || "")}</td>
              <td class="num up">${human(p.bytes_up)}</td>
              <td class="num">${human(p.bytes_down)}</td>
              <td class="num up">${human(p.last_delta_up)}</td>
              <td class="num">${human(p.last_delta_down)}</td>
              <td>${escapeHtml((p.session_ids || []).join(", "))}</td>
            </tr>`
                  )
                  .join("")
              : `<tr><td colspan="6">No project traffic yet — keep serve running while Grok works.</td></tr>`
          }
        </tbody>
      </table>`;

    document.getElementById("traffic-processes").innerHTML = `
      <table class="tstats">
        <thead><tr>
          <th>PID</th><th>Name</th><th>Project</th><th>Obs ↑</th><th>Obs ↓</th><th>Rate ↑</th><th>Rate ↓</th><th>OS lifetime ↑/↓</th>
        </tr></thead>
        <tbody>
          ${
            processes.length
              ? processes
                  .map(
                    (p) => `<tr>
              <td>${p.pid}</td>
              <td>${escapeHtml(p.name || "")}</td>
              <td>${escapeHtml(p.project || "")}</td>
              <td class="num up">${human(p.observed_up)}</td>
              <td class="num">${human(p.observed_down)}</td>
              <td class="num up">${rate(p.rate_up_bps)}</td>
              <td class="num">${rate(p.rate_down_bps)}</td>
              <td class="num">${human(p.os_bytes_up)} / ${human(p.os_bytes_down)}</td>
            </tr>`
                  )
                  .join("")
              : `<tr><td colspan="8">No Grok processes sampled yet.</td></tr>`
          }
        </tbody>
      </table>`;

    document.getElementById("traffic-raw").textContent = JSON.stringify(data, null, 2);
    document.getElementById("traffic-note").textContent = data.note || "";
    updateTrafficBar(data);
  }

  async function loadTraffic() {
    try {
      const res = await fetch("/api/traffic");
      const data = await res.json();
      renderTrafficTables(data);
    } catch (e) {
      document.getElementById("traffic-summary").textContent = String(e);
    }
  }

  function renderEvent(ev) {
    if (ev.kind === "traffic" && ev.data) {
      updateTrafficBar(ev.data);
      const panel = document.getElementById("panel-traffic");
      if (panel && panel.classList.contains("active")) {
        renderTrafficTables(ev.data);
      }
    }
    if (ev.kind === "repo_upload") {
      uploadHitCount += 1;
      const liveEl = document.createElement("div");
      liveEl.className = "ev repo_upload";
      const ts = (ev.ts || "").toString().replace("T", " ").replace("Z", "").slice(11, 23);
      const repo = (ev.data && ev.data.repo_path) || "";
      liveEl.innerHTML = `<span class="ts">${ts}</span><span class="kind">repo_upload</span> <span class="sum">${escapeHtml(
        ev.summary || ""
      )} ${escapeHtml(repo)}</span>`;
      liveEl.addEventListener("click", () => {
        detail.textContent = JSON.stringify(ev, null, 2);
      });
      prependToFeed(feeds.uploadsLive, liveEl);
      // flash score area with upload badge
      if (scoreEl && !scoreEl.dataset.uploadFlash) {
        scoreEl.title = (scoreEl.title || "") + " · live repo_state.upload seen";
      }
    }
    if (paused || !matchesFilter(ev)) return;
    const feed = feedFor(ev.kind);
    const el = document.createElement("div");
    el.className = `ev ${ev.kind}`;
    const ts = (ev.ts || "").toString().replace("T", " ").replace("Z", "").slice(11, 19);
    el.innerHTML = `<span class="ts">${ts}</span><span class="kind">${ev.kind}</span> <span class="sum">${escapeHtml(ev.summary || "")}</span>`;
    el.addEventListener("click", () => {
      detail.textContent = JSON.stringify(ev, null, 2);
    });
    prependToFeed(feed, el);
  }

  function escapeHtml(s) {
    return String(s).replace(/[&<>"']/g, (c) => ({
      "&": "&amp;",
      "<": "&lt;",
      ">": "&gt;",
      '"': "&quot;",
      "'": "&#39;",
    })[c]);
  }

  function connectWs() {
    const proto = location.protocol === "https:" ? "wss" : "ws";
    const ws = new WebSocket(`${proto}://${location.host}/ws/events`);
    ws.onopen = () => {
      meta.textContent = `Glassbox live · ${location.host} · full visibility · offline`;
    };
    ws.onclose = () => {
      meta.textContent = "Disconnected — reconnecting…";
      setTimeout(connectWs, 1200);
    };
    ws.onerror = () => ws.close();
    ws.onmessage = (msg) => {
      try {
        const ev = JSON.parse(msg.data);
        renderEvent(ev);
      } catch (_) {}
    };
  }

  async function loadAudit() {
    try {
      const res = await fetch("/api/audit");
      const data = await res.json();
      scoreEl.textContent = `${data.score}/100`;
      scoreEl.title = data.score_label || "Exposure score";

      const body = document.getElementById("audit-body");
      const findings = (data.findings || [])
        .map(
          (f) => `
        <div class="finding">
          <h3 class="sev-${f.severity}">[${(f.severity || "").toUpperCase()}] ${escapeHtml(f.title || "")}</h3>
          <div>${escapeHtml(f.summary || "")}</div>
          ${f.path ? `<div style="color:var(--muted);margin-top:.35rem;font-family:var(--mono);font-size:.75rem">${escapeHtml(f.path)}</div>` : ""}
          ${f.recommendation ? `<div style="margin-top:.35rem;color:var(--accent)">${escapeHtml(f.recommendation)}</div>` : ""}
          <details style="margin-top:.5rem"><summary>Evidence (complete)</summary>
            <pre class="dump">${escapeHtml(JSON.stringify(f.evidence, null, 2))}</pre>
          </details>
        </div>`
        )
        .join("");
      body.innerHTML = `
        <p style="color:var(--muted)">Grok home: <code>${escapeHtml(data.grok_home || "")}</code> · ${escapeHtml(data.score_label || "")}</p>
        <h2 style="font-size:1rem">Totals</h2>
        <pre class="dump">${escapeHtml(JSON.stringify(data.totals, null, 2))}</pre>
        <h2 style="font-size:1rem">Findings</h2>
        ${findings || "<p>No findings</p>"}
        <h2 style="font-size:1rem">Config</h2>
        <pre class="dump">${escapeHtml(JSON.stringify(data.config_snapshot, null, 2))}</pre>
        <h2 style="font-size:1rem">Recommendations</h2>
        <ul>${(data.recommendations || []).map((r) => `<li>${escapeHtml(r)}</li>`).join("")}</ul>
      `;

      document.getElementById("secrets-body").textContent = JSON.stringify(data.secrets, null, 2);
      document.getElementById("sessions-body").textContent = JSON.stringify(data.sessions, null, 2);
    } catch (e) {
      document.getElementById("audit-body").textContent = String(e);
    }
  }

  fetch("/api/health")
    .then((r) => r.json())
    .then((h) => {
      meta.textContent = `${h.grok_home} · ${h.redaction === "off" ? "full visibility" : "redacted"} · offline`;
    })
    .catch(() => {});

  loadAudit();
  loadTraffic();
  loadUploads();
  connectWs();
  setInterval(loadTraffic, 5000);
})();
