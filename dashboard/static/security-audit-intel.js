(() => {
  "use strict";

  const VERDICT_LABEL = {
    confirmed: "CONFIRMED · 확정 취약점",
    needs_validation: "NEEDS_VALIDATION · 검증 대기",
    rejected: "REJECTED · 기각/해소",
  };

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clear(node) {
    while (node && node.firstChild) node.removeChild(node.firstChild);
  }

  async function loadAudit(runId) {
    const body = document.getElementById("security-audit-body");
    const select = document.getElementById("security-audit-run-select");
    const htmlLink = document.getElementById("security-audit-report-html");
    const mdLink = document.getElementById("security-audit-report-md");
    if (!body) return;

    const query = runId ? `?run_id=${encodeURIComponent(runId)}` : "";
    try {
      const resp = await fetch(`/api/console/security-audit${query}`, {
        headers: { Accept: "application/json" },
        cache: "no-store",
      });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const data = await resp.json();
      renderAudit(data, body, select, htmlLink, mdLink);
    } catch (_err) {
      clear(body);
      body.appendChild(el("div", "sa-empty", "자가 보안 감사(security-audit) 결과를 불러오지 못했습니다."));
    }
  }

  function renderAudit(data, body, select, htmlLink, mdLink) {
    clear(body);
    if (!data || !data.available || !data.latest_run) {
      body.appendChild(el("div", "sa-empty", "아직 생성된 security-audit 회차가 없습니다."));
      return;
    }

    const run = data.latest_run;
    const s = run.summary || {};

    if (select && Array.isArray(data.run_history)) {
      clear(select);
      data.run_history.slice().reverse().forEach((item) => {
        const opt = document.createElement("option");
        opt.value = item.run_id;
        opt.textContent = `${item.run_id} (${item.source_ref_short || "ref"} · ${item.summary?.needs_validation_count ?? 0} 대기)`;
        if (item.run_id === run.run_id) opt.selected = true;
        select.appendChild(opt);
      });
    }

    const reportQuery = `?run_id=${encodeURIComponent(run.run_id)}`;
    if (htmlLink) htmlLink.href = `/api/console/security-audit/report${reportQuery}&format=html`;
    if (mdLink) mdLink.href = `/api/console/security-audit/report${reportQuery}&format=markdown`;

    const metaStrip = el("div", "sa-meta-strip");
    metaStrip.appendChild(el("span", "", `기준 회차: ${run.run_id} (${run.run_status})`));
    metaStrip.appendChild(el("span", "", `기준 커밋: ${run.source_ref_short || "N/A"}`));
    metaStrip.appendChild(el("span", "", `프로파일: ${run.profile}`));
    metaStrip.appendChild(el("span", "", `완료 시각: ${run.completed_at || "N/A"}`));
    body.appendChild(metaStrip);

    const kpis = el("div", "sa-kpi-grid");
    const cards = [
      ["커버리지 원장 완료율", `${s.coverage_ratio_pct ?? 0}%`, `${(s.covered_units || 0) + (s.candidate_units || 0)} / ${s.total_units || 0} 유닛 점검`],
      ["확정 취약점 (CONFIRMED)", String(s.confirmed_count ?? 0), "독립 재현 및 심각도 확정"],
      ["검증 대기 (NEEDS_VALIDATION)", String(s.needs_validation_count ?? 0), "소스 근거 확보 · 심각도 미부여"],
      ["기각 · 해소 (REJECTED)", String(s.rejected_count ?? 0), "오탐 기각 또는 패치 해소 검증"],
    ];
    cards.forEach(([label, val, sub]) => {
      const card = el("div", "sa-kpi-card");
      card.appendChild(el("span", "sa-kpi-label", label));
      card.appendChild(el("strong", "sa-kpi-value", val));
      card.appendChild(el("span", "sa-kpi-sub", sub));
      kpis.appendChild(card);
    });
    body.appendChild(kpis);

    if (data.delta) {
      const d = data.delta;
      const banner = el("div", "sa-delta-banner");
      banner.appendChild(
        el(
          "strong",
          "",
          `회차 개선 비교 (${d.previous_run_id} → ${d.current_run_id}): 해소 ${d.resolved_count}건 · 잔존 ${d.persisting_count}건 · 신규 ${d.new_count}건`
        )
      );
      if (Array.isArray(d.resolved_items) && d.resolved_items.length > 0) {
        const ul = el("ul", "sa-delta-list");
        d.resolved_items.forEach((item) => {
          ul.appendChild(el("li", "", `[해소] ${item.fingerprint} — ${item.title}`));
        });
        banner.appendChild(ul);
      }
      body.appendChild(banner);
    }

    // P1: Honest Git Audit Drift Banner
    const drift = data.audit_drift;
    if (drift && drift.stale) {
      const driftBanner = el("div", "sa-delta-banner");
      driftBanner.appendChild(
        el(
          "strong",
          "",
          `[AUDIT DRIFT · STALE] 기준 커밋(${drift.audit_ref_short}) 이후 현재 HEAD(${drift.current_head_short})까지 +${drift.commits_since_audit}개 커밋 · ${drift.changed_code_files_count}개 코드 파일 변경 (run-3 재감사 필요)`
        )
      );
      body.appendChild(driftBanner);
    }

    // P2: Live Security Invariants Container (populated on-demand)
    const liveRoot = el("div", "");
    liveRoot.id = "security-audit-live-root";
    body.appendChild(liveRoot);

    const split = el("div", "sa-split");

    // Left: 3-State findings
    const left = el("div");
    left.appendChild(el("h3", "sa-subhead", "3-State 판정 내역 (근거 추적 · 검증 결과)"));
    const findings = Array.isArray(data.findings) ? data.findings : [];
    if (findings.length === 0) {
      left.appendChild(el("div", "sa-empty", "기록된 판정 항목이 없습니다."));
    } else {
      findings.forEach((rec) => {
        const card = el("article", "sa-finding-card");
        const top = el("div", "sa-finding-top");
        const verdict = String(rec.verdict || "rejected");
        top.appendChild(el("span", `sa-badge sa-badge-${verdict}`, VERDICT_LABEL[verdict] || verdict));
        top.appendChild(el("span", "sa-fp", rec.fingerprint || ""));
        card.appendChild(top);
        card.appendChild(el("h4", "sa-finding-title", rec.title || ""));
        card.appendChild(el("p", "sa-finding-desc", rec.reason || rec.description || ""));

        if (Array.isArray(rec.trace) && rec.trace.length > 0) {
          const details = el("details", "sa-trace-details");
          details.appendChild(el("summary", "", `경로 추적(Trace) ${rec.trace.length}단계 보기`));
          const ul = el("ul", "sa-trace-list");
          rec.trace.forEach((step) => {
            ul.appendChild(
              el(
                "li",
                "",
                `[${step.kind}] ${step.file}:${step.line} (${step.scope}) — ${step.description}`
              )
            );
          });
          details.appendChild(ul);
          card.appendChild(details);
        }
        left.appendChild(card);
      });
    }
    split.appendChild(left);

    // Right: Coverage Ledger
    const right = el("div");
    right.appendChild(el("h3", "sa-subhead", "커버리지 원장 (Coverage Ledger)"));
    const table = el("table", "sa-ledger-table");
    const thead = document.createElement("thead");
    const headRow = document.createElement("tr");
    ["서브시스템", "공격 분류", "상태", "파일"].forEach((h) => headRow.appendChild(el("th", "", h)));
    thead.appendChild(headRow);
    table.appendChild(thead);

    const tbody = document.createElement("tbody");
    (data.coverage_ledger || []).forEach((u) => {
      const tr = document.createElement("tr");
      tr.appendChild(el("td", "", u.subsystem || ""));
      tr.appendChild(el("td", "", (u.attack_class || "").replace("ATTACK-CLASSES.md#", "")));
      const statusTd = document.createElement("td");
      statusTd.appendChild(el("span", `sa-badge sa-badge-${u.status}`, u.status || ""));
      tr.appendChild(statusTd);
      tr.appendChild(el("td", "", String(u.reviewed_paths_count ?? 0)));
      tbody.appendChild(tr);
    });
    table.appendChild(tbody);
    right.appendChild(table);

    // P3: Unaudited New/Changed Security Boundaries (NEEDS_REAUDIT)
    const unaudited = (data.audit_drift && Array.isArray(data.audit_drift.unaudited_subsystems))
      ? data.audit_drift.unaudited_subsystems
      : [];
    if (unaudited.length > 0) {
      right.appendChild(el("h3", "sa-subhead sa-mt", `신규 변경 보안 경계 (run-3 재감사 대상 · ${unaudited.length}개)`));
      const dTable = el("table", "sa-ledger-table");
      const dHead = document.createElement("thead");
      const dHr = document.createElement("tr");
      ["신규/변경 서브시스템", "보안 경계", "상태", "변경 파일"].forEach((h) => dHr.appendChild(el("th", "", h)));
      dHead.appendChild(dHr);
      dTable.appendChild(dHead);
      const dBody = document.createElement("tbody");
      unaudited.forEach((u) => {
        const tr = document.createElement("tr");
        tr.appendChild(el("td", "", u.subsystem || ""));
        tr.appendChild(el("td", "", u.attack_class || ""));
        const stTd = document.createElement("td");
        stTd.appendChild(el("span", "sa-badge sa-badge-needs_validation", "NEEDS_REAUDIT"));
        tr.appendChild(stTd);
        tr.appendChild(el("td", "", String(u.changed_files_count ?? 0)));
        dBody.appendChild(tr);
      });
      dTable.appendChild(dBody);
      right.appendChild(dTable);
    }

    split.appendChild(right);

    body.appendChild(split);
  }

  async function runLiveInvariantCheck() {
    const root = document.getElementById("security-audit-live-root");
    const btn = document.getElementById("security-audit-live-check");
    if (!root) return;
    if (btn) {
      btn.disabled = true;
      btn.textContent = "점검 중...";
    }
    try {
      const resp = await fetch("/api/console/security-audit/live-check", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json", "X-Aegis-Review": "local" },
        body: "{}",
      });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const res = await resp.json();
      clear(root);
      const box = el("div", "sa-delta-banner");
      box.appendChild(
        el(
          "strong",
          "",
          `실시간 보안 통제 자가 점검 결과 (${res.passed_count}/${res.total_count} PASS · ${String(res.checked_at_utc || "").slice(0, 19)} UTC)`
        )
      );
      const ul = el("ul", "sa-delta-list");
      (res.checks || []).forEach((c) => {
        ul.appendChild(
          el("li", "", `[${c.passed ? "PASS" : "FAIL"}] ${c.id} · ${c.name} (${c.category}) — ${c.detail}`)
        );
      });
      box.appendChild(ul);
      root.appendChild(box);
    } catch (_err) {
      clear(root);
      root.appendChild(el("div", "sa-empty", "실시간 보안 통제 자가 점검을 실행하지 못했습니다."));
    } finally {
      if (btn) {
        btn.disabled = false;
        btn.textContent = "실시간 보안 자가 점검";
      }
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    const select = document.getElementById("security-audit-run-select");
    if (select) {
      select.addEventListener("change", () => loadAudit(select.value));
    }
    const refreshBtn = document.getElementById("security-audit-refresh");
    if (refreshBtn) {
      refreshBtn.addEventListener("click", () => loadAudit(select ? select.value : ""));
    }
    const liveBtn = document.getElementById("security-audit-live-check");
    if (liveBtn) {
      liveBtn.addEventListener("click", runLiveInvariantCheck);
    }
    loadAudit("");
  });
})();
