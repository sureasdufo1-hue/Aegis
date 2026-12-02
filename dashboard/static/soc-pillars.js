(() => {
  "use strict";

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clear(node) {
    while (node && node.firstChild) node.removeChild(node.firstChild);
  }

  async function loadDeceptionPillar() {
    const watchRoot = document.getElementById("deception-watchlist-root");
    const briefRoot = document.getElementById("deception-briefings-root");
    const blockedCount = document.getElementById("deception-kpi-blocked");
    const totalCount = document.getElementById("deception-kpi-total");
    const briefCount = document.getElementById("deception-kpi-briefings");
    if (!watchRoot || !briefRoot) return;

    try {
      const [wRes, bRes, cRes] = await Promise.all([
        fetch("/api/console/deception-watchlist", { cache: "no-store" }),
        fetch("/api/console/deception-briefings", { cache: "no-store" }),
        fetch("/api/console/cloud-honeypot", { cache: "no-store" }),
      ]);
      const wData = wRes.ok ? await wRes.json() : { active_blocked_count: 0, total_recorded_count: 0, entries: [] };
      const bData = bRes.ok ? await bRes.json() : { count: 0, briefings: [] };
      const cData = cRes.ok ? await cRes.json() : { connected: false, recent_events: [] };

      if (blockedCount) blockedCount.textContent = String(wData.active_blocked_count ?? 0);
      if (totalCount) totalCount.textContent = String(wData.total_recorded_count ?? 0);
      if (briefCount) briefCount.textContent = String(bData.count ?? 0);

      clear(watchRoot);
      const entries = Array.isArray(wData.entries) ? wData.entries : [];
      if (entries.length === 0) {
        watchRoot.appendChild(el("div", "sa-empty", "아직 선제 차단된 공격자 IP가 없습니다. 미끼(100141~100143)가 트리거되면 자동으로 기록됩니다."));
      } else {
        const table = el("table", "sa-ledger-table");
        const thead = document.createElement("thead");
        const hr = document.createElement("tr");
        ["공격자 IP", "트리거 규칙", "상태", "TTL(초)", "최초 관측 (UTC)"].forEach((h) => hr.appendChild(el("th", "", h)));
        thead.appendChild(hr);
        table.appendChild(thead);
        const tbody = document.createElement("tbody");
        entries.forEach((row) => {
          const tr = document.createElement("tr");
          tr.appendChild(el("td", "sa-fp", row.ip || ""));
          tr.appendChild(el("td", "", `Wazuh ${row.trigger_rule_id || ""}`));
          const stTd = document.createElement("td");
          const st = String(row.status || "EXPIRED");
          const cls = st === "BLOCKED" ? "sa-badge-confirmed" : st === "PROTECTED_SKIPPED" ? "sa-badge-needs_validation" : "sa-badge-covered";
          stTd.appendChild(el("span", `sa-badge ${cls}`, st));
          tr.appendChild(stTd);
          tr.appendChild(el("td", "", `${row.ttl_seconds ?? 0}s`));
          tr.appendChild(el("td", "sa-fp", String(row.first_seen_utc || "").slice(0, 19)));
          tbody.appendChild(tr);
        });
        table.appendChild(tbody);
        watchRoot.appendChild(table);
      }

      clear(briefRoot);
      const briefings = Array.isArray(bData.briefings) ? bData.briefings : [];
      if (briefings.length === 0) {
        briefRoot.appendChild(el("div", "sa-empty", "생성된 Slow-Path 비동기 AI 브리핑이 아직 없습니다."));
      } else {
        briefings.forEach((b) => {
          const card = el("article", "sa-finding-card");
          const top = el("div", "sa-finding-top");
          top.appendChild(el("span", "sa-badge sa-badge-candidate", `${b.mitre_technique || "ATT&CK"} · ${b.ai_mode || ""}`));
          top.appendChild(el("span", "sa-fp", `IP ${b.ip || ""} · Fast ${b.fast_path_ms ?? 0}ms / Slow ${b.slow_path_ms ?? 0}ms`));
          card.appendChild(top);
          card.appendChild(el("h4", "sa-finding-title", b.timeline_summary || ""));
          card.appendChild(el("p", "sa-finding-desc", b.recommendation || ""));
          briefRoot.appendChild(card);
        });
      }

      renderCloudHoneypotBlock(
        cData,
        document.getElementById("cloud-honeypot-status-bar"),
        document.getElementById("cloud-honeypot-events-root"),
        20
      );
      renderCloudHoneypotBlock(
        cData,
        document.getElementById("overview-cloud-status-bar"),
        document.getElementById("overview-cloud-events-root"),
        8
      );
    } catch (_err) {
      clear(watchRoot);
      watchRoot.appendChild(el("div", "sa-empty", "진저브레드 선제 차단 목록을 불러오지 못했습니다."));
    }
  }

  function renderCloudHoneypotBlock(cData, cloudBar, cloudRoot, maxRows) {
    if (!cloudBar || !cloudRoot) return;
    clear(cloudBar);
    clear(cloudRoot);
    if (!cData || !cData.connected) {
      cloudBar.appendChild(el("span", "sa-badge sa-badge-needs_validation", "연결 대기"));
      cloudBar.appendChild(el("span", "", "pull_cloud_honeypot.py 수집 데몬이 실행되면 Azure 허니팟 실시간 로그가 표시됩니다."));
      cloudRoot.appendChild(el("div", "sa-empty", "아직 연결된 클라우드 허니팟 수집 상태가 없습니다."));
      return;
    }
    cloudBar.appendChild(el("span", "sa-badge sa-badge-covered", `LIVE · ${cData.provider || "Cloud"}`));
    cloudBar.appendChild(el("span", "sa-fp", `센서 IP: ${cData.sensor_host || "N/A"}`));
    cloudBar.appendChild(el("span", "", `Cowrie ${cData.cowrie_lines_read ?? 0}행 · 웹 미끼 ${cData.web_decoy_lines_read ?? 0}행`));
    const qual = cData.stats && typeof cData.stats.qualified_attackers === "number" ? cData.stats.qualified_attackers : 0;
    cloudBar.appendChild(el("span", "sa-badge sa-badge-confirmed", `선제 차단 후보 ${qual}개 IP`));
    cloudBar.appendChild(el("span", "sa-fp", `최근 수집: ${String(cData.last_poll_utc || "").slice(0, 19)} UTC`));

    const evs = Array.isArray(cData.recent_events) ? cData.recent_events.slice(0, maxRows) : [];
    if (evs.length === 0) {
      cloudRoot.appendChild(el("div", "sa-empty", "센서 연결은 정상이며, 외부 공격자 유입을 실시간 감시 중입니다."));
      return;
    }
    const tbl = el("table", "sa-ledger-table");
    const thead = document.createElement("thead");
    const hr = document.createElement("tr");
    ["시각 (UTC)", "센서", "공격자 IP", "이벤트", "상세 내용"].forEach((h) => hr.appendChild(el("th", "", h)));
    thead.appendChild(hr);
    tbl.appendChild(thead);
    const tbody = document.createElement("tbody");
    evs.forEach((ev) => {
      const tr = document.createElement("tr");
      tr.appendChild(el("td", "sa-fp", String(ev.timestamp || "").slice(0, 19)));
      const srcTd = document.createElement("td");
      const badgeCls = ev.source === "cowrie-ssh" ? "sa-badge-candidate" : "sa-badge-needs_validation";
      srcTd.appendChild(el("span", `sa-badge ${badgeCls}`, ev.source || ""));
      tr.appendChild(srcTd);
      tr.appendChild(el("td", "sa-fp", ev.src_ip || ""));
      tr.appendChild(el("td", "", ev.event || ""));
      tr.appendChild(el("td", "sa-fp", ev.detail || ""));
      tbody.appendChild(tr);
    });
    tbl.appendChild(tbody);
    cloudRoot.appendChild(tbl);
  }

  async function loadOverviewCloudOnly() {
    const bar = document.getElementById("overview-cloud-status-bar");
    const root = document.getElementById("overview-cloud-events-root");
    if (!bar || !root) return;
    try {
      const res = await fetch("/api/console/cloud-honeypot", { cache: "no-store" });
      const data = res.ok ? await res.json() : { connected: false, recent_events: [] };
      renderCloudHoneypotBlock(data, bar, root, 8);
    } catch (_err) {
      renderCloudHoneypotBlock({ connected: false, recent_events: [] }, bar, root, 8);
    }
  }

  async function loadSecForAiPillar() {
    const canaryRoot = document.getElementById("sec-for-ai-canary-root");
    const canaryCount = document.getElementById("sec-for-ai-canary-count");
    if (!canaryRoot) return;
    try {
      const res = await fetch("/api/console/ai-canary", { cache: "no-store" });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      const events = Array.isArray(data.events) ? data.events : [];
      if (canaryCount) canaryCount.textContent = events.length === 0 ? "안전 (0건)" : `${events.length}건 탐지`;
      clear(canaryRoot);
      if (events.length === 0) {
        canaryRoot.appendChild(
          el("div", "sa-delta-banner", "최근 관측 구간에서 AI Prompt Canary 유출 시도가 탐지되지 않았습니다. 원문·Base64·URL·Hex 다중 디코딩 감시가 정상 대기 중입니다.")
        );
      } else {
        events.forEach((ev) => {
          const card = el("article", "sa-finding-card");
          const top = el("div", "sa-finding-top");
          top.appendChild(el("span", "sa-badge sa-badge-confirmed", ev.event_type || "CANARY_EVENT"));
          top.appendChild(el("span", "sa-fp", ev.timestamp || ""));
          card.appendChild(top);
          card.appendChild(el("p", "sa-finding-desc", `탐지 변형: ${ev.match_variant || "N/A"} · 해시: ${String(ev.canary_id_sha256 || "").slice(0, 16)}...`));
          canaryRoot.appendChild(card);
        });
      }
    } catch (_err) {
      if (canaryCount) canaryCount.textContent = "조회 대기";
      clear(canaryRoot);
      canaryRoot.appendChild(
        el("div", "sa-empty", "Wazuh Manager 카나리 메타데이터가 아직 연결되지 않았습니다. AI Gateway 가동 시 100136 경보가 실시간 표시됩니다.")
      );
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    const dBtn = document.getElementById("deception-refresh");
    if (dBtn) dBtn.addEventListener("click", loadDeceptionPillar);
    const oBtn = document.getElementById("overview-cloud-refresh");
    if (oBtn) oBtn.addEventListener("click", loadOverviewCloudOnly);
    const sBtn = document.getElementById("sec-for-ai-refresh");
    if (sBtn) sBtn.addEventListener("click", loadSecForAiPillar);

    window.addEventListener("aegis:view-changed", (ev) => {
      const view = ev.detail && ev.detail.view;
      if (view === "overview") loadOverviewCloudOnly();
      if (view === "deception") loadDeceptionPillar();
      if (view === "sec-for-ai") loadSecForAiPillar();
    });

    loadOverviewCloudOnly();
    if (location.hash === "#deception") loadDeceptionPillar();
    if (location.hash === "#sec-for-ai") loadSecForAiPillar();

    setInterval(() => {
      if (document.hidden) return;
      const hash = location.hash || "#overview";
      if (hash === "#overview" || hash === "") loadOverviewCloudOnly();
      else if (hash === "#deception") loadDeceptionPillar();
    }, 15000);
  });
})();
