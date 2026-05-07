/* ---------------------------------------------------------------------------
   dashboard.js
   Front-end logic for the honeypot SOC dashboard.

   Responsibilities:
     - poll /api/stats and /api/logs every few seconds
     - update the KPI cards, charts and tables
     - support filtering (by IP / attack type) and pause/resume
     - keep things in vanilla JS — no framework needed for one page

   I tried to keep this readable rather than clever.
   --------------------------------------------------------------------------- */

(() => {
  "use strict";

  const REFRESH_MS = 5000;
  const LOG_LIMIT = 100;

  // grab DOM nodes once
  const el = {
    total: document.getElementById("stat-total"),
    ips: document.getElementById("stat-ips"),
    sqli: document.getElementById("stat-sqli"),
    brute: document.getElementById("stat-brute"),
    now: document.getElementById("now"),
    liveDot: document.getElementById("live-dot"),
    liveLabel: document.getElementById("live-label"),
    typesMeta: document.getElementById("chart-types-meta"),
    recentBody: document.querySelector("#recent tbody"),
    topBody: document.querySelector("#top-ips tbody"),
    fIp: document.getElementById("f-ip"),
    fType: document.getElementById("f-type"),
    btnRefresh: document.getElementById("btn-refresh"),
    btnPause: document.getElementById("btn-pause"),
  };

  let chartTypes = null;
  let chartTimeline = null;
  let timer = null;
  let paused = false;

  // small util: HTML-escape so attacker payloads can't render in the dashboard
  function esc(s) {
    if (s === null || s === undefined) return "";
    return String(s)
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;")
      .replaceAll("'", "&#39;");
  }

  function shortAgent(ua) {
    if (!ua) return "—";
    if (ua.length > 60) return ua.slice(0, 57) + "…";
    return ua;
  }

  function fmtTime(iso) {
    if (!iso) return "";
    const d = new Date(iso);
    if (isNaN(d.getTime())) return iso;
    const pad = (n) => String(n).padStart(2, "0");
    return (
      pad(d.getHours()) + ":" + pad(d.getMinutes()) + ":" + pad(d.getSeconds())
    );
  }

  function tickClock() {
    const d = new Date();
    const pad = (n) => String(n).padStart(2, "0");
    el.now.textContent =
      pad(d.getHours()) + ":" + pad(d.getMinutes()) + ":" + pad(d.getSeconds());
  }

  // ---------------- charts ----------------

  // Color map kept in JS (mirrors the CSS badges) so charts feel consistent
  // with the table badges. If I add a new attack type I must update both.
  const TYPE_COLORS = {
    SQL_INJECTION: "#ff5e6c",
    BRUTE_FORCE: "#ff97a1",
    DIRECTORY_TRAVERSAL: "#ffb04e",
    SENSITIVE_PATH: "#b48bff",
    SCANNER: "#4ea9ff",
    LOGIN_ATTEMPT: "#7a86a3",
    ADMIN_SCAN: "#00e5b4",
  };

  function ensureChartTypes() {
    if (chartTypes) return chartTypes;
    const ctx = document.getElementById("chart-types");
    chartTypes = new Chart(ctx, {
      type: "bar",
      data: { labels: [], datasets: [{ label: "Attacks", data: [], backgroundColor: [] }] },
      options: {
        responsive: true,
        plugins: { legend: { display: false } },
        scales: {
          x: { ticks: { color: "#7a86a3", font: { size: 10 } },
               grid:  { color: "rgba(255,255,255,0.04)" } },
          y: { ticks: { color: "#7a86a3" },
               grid:  { color: "rgba(255,255,255,0.04)" },
               beginAtZero: true },
        },
      },
    });
    return chartTypes;
  }

  function ensureChartTimeline() {
    if (chartTimeline) return chartTimeline;
    const ctx = document.getElementById("chart-timeline");
    chartTimeline = new Chart(ctx, {
      type: "line",
      data: {
        labels: [],
        datasets: [{
          label: "Attacks",
          data: [],
          borderColor: "#00e5b4",
          backgroundColor: "rgba(0, 229, 180, 0.15)",
          borderWidth: 2,
          tension: 0.35,
          fill: true,
          pointRadius: 0,
        }],
      },
      options: {
        responsive: true,
        plugins: { legend: { display: false } },
        scales: {
          x: { ticks: { color: "#7a86a3", font: { size: 10 } },
               grid:  { color: "rgba(255,255,255,0.04)" } },
          y: { ticks: { color: "#7a86a3" },
               grid:  { color: "rgba(255,255,255,0.04)" },
               beginAtZero: true },
        },
      },
    });
    return chartTimeline;
  }

  // ---------------- rendering ----------------

  function renderStats(data) {
    el.total.textContent = data.total;
    el.ips.textContent = data.unique_ips;
    el.sqli.textContent = data.sqli;
    el.brute.textContent = data.brute_force;

    // bar chart of attacks by type (skip empty buckets to keep it tidy)
    const entries = Object.entries(data.by_type)
      .filter(([, v]) => v > 0)
      .sort((a, b) => b[1] - a[1]);

    const labels = entries.map((e) => e[0]);
    const values = entries.map((e) => e[1]);
    const colors = labels.map((l) => TYPE_COLORS[l] || "#4ea9ff");

    const c = ensureChartTypes();
    c.data.labels = labels;
    c.data.datasets[0].data = values;
    c.data.datasets[0].backgroundColor = colors;
    c.update("none");
    el.typesMeta.textContent =
      labels.length === 0 ? "no events yet" : labels.length + " active categories";

    // timeline chart
    const tl = ensureChartTimeline();
    tl.data.labels = (data.timeline || []).map((p) => p.hour);
    tl.data.datasets[0].data = (data.timeline || []).map((p) => p.count);
    tl.update("none");

    // top attacker IPs
    if (!data.top_ips || data.top_ips.length === 0) {
      el.topBody.innerHTML =
        '<tr><td colspan="3" class="muted center">no data yet</td></tr>';
    } else {
      el.topBody.innerHTML = data.top_ips
        .map(
          (r) => `
          <tr>
            <td class="mono">${esc(r.ip)}</td>
            <td>${esc(r.country || "—")}</td>
            <td><strong>${r.count}</strong></td>
          </tr>`
        )
        .join("");
    }
  }

  function renderLogs(rows) {
    if (!rows || rows.length === 0) {
      el.recentBody.innerHTML =
        '<tr><td colspan="7" class="muted center">no matching events</td></tr>';
      return;
    }
    el.recentBody.innerHTML = rows
      .map(
        (r) => `
        <tr>
          <td class="mono">${fmtTime(r.timestamp)}</td>
          <td><span class="badge badge-${esc(r.attack_type)}">${esc(r.attack_type)}</span></td>
          <td class="mono">${esc(r.ip)}</td>
          <td class="mono truncate" title="${esc(r.path)}">${esc(r.path)}</td>
          <td class="mono">${esc(r.username) || "—"}</td>
          <td class="mono">${esc(r.password) || "—"}</td>
          <td class="truncate" title="${esc(r.user_agent)}">${esc(shortAgent(r.user_agent))}</td>
        </tr>`
      )
      .join("");
  }

  // ---------------- polling ----------------

  async function fetchAll() {
    try {
      const [stats, logs] = await Promise.all([
        fetch("/api/stats", { cache: "no-store" }).then((r) => r.json()),
        fetch(buildLogsUrl(), { cache: "no-store" }).then((r) => r.json()),
      ]);
      renderStats(stats);
      renderLogs(logs);
    } catch (err) {
      // if the API blows up we just log it — the dashboard keeps last data
      console.error("dashboard refresh failed:", err);
    }
  }

  function buildLogsUrl() {
    const params = new URLSearchParams({ limit: String(LOG_LIMIT) });
    if (el.fType.value) params.set("type", el.fType.value);
    if (el.fIp.value.trim()) params.set("ip", el.fIp.value.trim());
    return "/api/logs?" + params.toString();
  }

  function startPolling() {
    paused = false;
    el.btnPause.textContent = "pause";
    el.liveDot.classList.remove("paused");
    el.liveLabel.textContent = "LIVE";
    fetchAll();
    timer = setInterval(fetchAll, REFRESH_MS);
  }

  function stopPolling() {
    paused = true;
    if (timer) clearInterval(timer);
    timer = null;
    el.btnPause.textContent = "resume";
    el.liveDot.classList.add("paused");
    el.liveLabel.textContent = "PAUSED";
  }

  // ---------------- wiring ----------------

  el.btnRefresh.addEventListener("click", fetchAll);
  el.btnPause.addEventListener("click", () => (paused ? startPolling() : stopPolling()));

  // re-fetch on filter change so it feels snappy
  el.fType.addEventListener("change", fetchAll);
  let ipDebounce = null;
  el.fIp.addEventListener("input", () => {
    if (ipDebounce) clearTimeout(ipDebounce);
    ipDebounce = setTimeout(fetchAll, 300);
  });

  // pause when the tab is hidden — saves CPU during the demo
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) {
      stopPolling();
    } else if (paused) {
      // user tabbed back in -> resume
      startPolling();
    }
  });

  setInterval(tickClock, 1000);
  tickClock();
  startPolling();
})();
