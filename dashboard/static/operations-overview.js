/* Aegis operational view. Tabler layout reference; locally vendored MIT icons.
 * Input is the controller's validated, bounded Manager read. No fetch or writes.
 */
(() => {
    "use strict";
    const KINDS = {ALL: "전체 기록", SSH: "SSH 인증", WEB: "웹 서비스", OTHER: "기타·미분류"};
    const STATES = {NEW: "미착수", IN_PROGRESS: "조사 중", WAITING: "추가 확인", CLOSED: "조사 종료"};
    const number = value => new Intl.NumberFormat("ko-KR").format(value);
    const time = value => value && Number.isFinite(Date.parse(value)) ? new Intl.DateTimeFormat("ko-KR", {
        timeZone: "Asia/Seoul", hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23"
    }).format(new Date(value)) : "미확인";
    const n = (tag, cls, text) => { const el = document.createElement(tag); if (cls) el.className = cls;
        if (text !== undefined) el.textContent = String(text); return el; };
    const svg = (tag, attrs, text) => { const el = document.createElementNS("http://www.w3.org/2000/svg", tag);
        for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, String(v));
        if (text !== undefined) el.textContent = String(text); return el; };
    function button(label, attrs = {}, cls = "op-button") {
        const el = n("button", cls, label); el.setAttribute("type", "button");
        for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, String(v)); return el;
    }
    function icon(name) { const el = n("img", "op-icon"); el.setAttribute("src", `/static/vendor/tabler-icons/${name}.svg`);
        el.setAttribute("alt", ""); el.setAttribute("width", "22"); el.setAttribute("height", "22"); return el; }
    function group(rows, key) { const counts = new Map(); rows.forEach(row => { const name = key(row);
        counts.set(name, (counts.get(name) || 0) + 1); });
        return [...counts].map(([label, count]) => ({label, count})).sort((a, b) => b.count - a.count || a.label.localeCompare(b.label)); }
    function authLabel(row) {
        return row.rule_id === "5710" ? "비존재 사용자" : ["5712", "5720", "5763"].includes(row.rule_id) ?
            "반복 상관 분류" : row.auth_outcome === "SUCCESS" ? "성공 분류" : "실패 분류";
    }
    function retainedHistory(works) {
        const seen = new Set(), auth = [], web = [];
        for (const work of works) {
            const row = work.context.native_facts?.observation;
            if (!row || row.source_review !== "NOT_VERIFIED" || row.counts_as_accepted_alert !== false ||
                !Number.isFinite(Date.parse(row.manager_timestamp)) || !row.manager_alert_id) continue;
            const key = `${row.source_scope}:${row.manager_name}:${row.manager_alert_id}`;
            if (seen.has(key)) continue;
            if (row.source_scope === "MANAGER_SSH_AUTH_METADATA_ONLY" &&
                row.outcome_authority === "WAZUH_SSHD_RULE_CLASSIFICATION_NOT_COMPROMISE_VERDICT" &&
                ["SUCCESS", "FAILURE"].includes(row.auth_outcome)) auth.push({...row, label: authLabel(row), work_id: work.work_id});
            else if (row.source_scope === "MANAGER_WEB_ACCESS_METADATA_ONLY" &&
                Number.isInteger(row.http_status) && row.http_status >= 100 && row.http_status <= 599) web.push({...row, work_id: work.work_id});
            else continue;
            seen.add(key);
        }
        return {auth, web};
    }

    function project(model = {}) {
        const view = model.collection || {}, data = view.data;
        const fresh = Boolean(data && !view.loading && !view.error && !view.expired &&
            ["AVAILABLE", "PARTIAL"].includes(data.status) && Number.isFinite(Date.parse(data.expires_at_utc)) &&
            Date.parse(data.expires_at_utc) > (model.now ?? Date.now()));
        const source = channel => fresh && data.sources?.some(s => s.channel === channel && s.status === "AVAILABLE");
        const authKnown = Boolean(fresh && data.authenticationView?.status === "CONNECTED");
        const webKnown = Boolean(fresh && data.serviceView?.status === "CONNECTED");
        const auth = authKnown ? data.authenticationView.rows : [], web = webKnown ? data.serviceView.rows : [];
        const authIds = new Set(auth.map(row => row.manager_alert_id)), webIds = new Set(web.map(row => row.manager_alert_id));
        const rows = source("ALERT_METADATA") ? data.rows.filter(row => row.channel === "ALERT_METADATA" && row.time_scope === "RECENT")
            .map(row => ({...row, kind: authIds.has(row.manager_alert_id) ? "SSH" : webIds.has(row.manager_alert_id) ? "WEB" : "OTHER"})) : [];
        const work = model.work || {}, worksKnown = Boolean(work.list && !work.loading && !work.listError);
        const works = worksKnown ? work.list.works.filter(row => row.context.origin !== "synthetic") : [];
        const counts = Object.fromEntries(Object.keys(STATES).map(key => [key, works.filter(w => w.status === key).length]));
        const classification = auth.map(row => ({...row, label: authLabel(row)}));
        return {fresh, authKnown, webKnown, auth: classification, web, rows, works, worksKnown, counts,
            logKnown: Boolean(source("ALERT_METADATA")), sources: fresh ? data.sources : [],
            observed: fresh ? data.observed_at_utc : null, expires: fresh ? data.expires_at_utc : null,
            latest: rows.length ? rows.reduce((a, b) => Date.parse(a.timestamp_utc) > Date.parse(b.timestamp_utc) ? a : b).timestamp_utc : null,
            history: retainedHistory(works), automatic: model.automatic === true,
            filter: Object.hasOwn(KINDS, model.filter) ? model.filter : "ALL", loading: view.loading,
            status: view.loading ? "조회 중" : view.error ? "조회 실패" : view.expired ? "자료 만료" : fresh ? data.status === "PARTIAL" ? "일부 원천 미확인" : "최근 읽기 완료" : "조회 대기"};
    }
    function panel(title, eyebrow, action) {
        const el = n("section", "op-panel"), head = n("header", "op-panel-head"), copy = n("div");
        copy.append(n("p", "op-eyebrow", eyebrow), n("h3", "", title)); head.append(copy); if (action) head.append(action); el.append(head); return el;
    }
    function empty(el, text, detail) { el.append(n("div", "op-empty", text), n("p", "op-footnote", detail)); }
    function bars(el, values, color = "blue", filter) {
        const max = Math.max(1, ...values.map(v => v.count));
        if (!values.length) { empty(el, "반환된 해당 기록 0건", "제한 읽기 결과입니다. 전체 활동의 부재를 뜻하지 않습니다."); return; }
        values.slice(0, 5).forEach(item => {
            const row = n("div", "op-bar-item"), head = n("div", "op-bar-label");
            head.append(n("span", "", item.label), n("strong", "", number(item.count))); row.append(head);
            const chart = svg("svg", {viewBox: "0 0 100 5", preserveAspectRatio: "none", class: `op-mini-bar is-${color}`, role: "img", "aria-label": `${item.label} ${item.count}개`});
            chart.append(svg("rect", {width: 100, height: 5, rx: 2.5, class: "op-track"}), svg("rect", {width: item.count / max * 100, height: 5, rx: 2.5}));
            row.append(chart); if (filter) row.append(button("기록 보기", {"data-op-filter": filter}, "op-text-button")); el.append(row);
        });
        if (values.length > 5) el.append(n("p", "op-footnote", `상위 5개 / 전체 ${values.length}개 분류`));
    }
    function trend(view) {
        const el = panel("최근 수신 기록의 흐름", "Manager 시각 · 최근 15분의 반환 집합");
        if (!view.logKnown) { empty(el, view.loading ? "로그를 읽고 있습니다" : "로그 조회로 시간 흐름을 확인하세요", "미조회·실패·만료는 0건 그래프로 표시하지 않습니다."); return el; }
        const selected = view.filter === "ALL" ? view.rows : view.rows.filter(r => r.kind === view.filter);
        const end = Date.parse(view.observed), start = end - 900000, size = 900000 / 12;
        const bins = Array.from({length: 12}, () => ({SSH: 0, WEB: 0, OTHER: 0}));
        selected.forEach(r => { const t = Date.parse(r.timestamp_utc); if (t >= start && t <= end) bins[Math.min(11, Math.floor((t - start) / size))][r.kind]++; });
        const max = Math.max(2, Math.ceil(Math.max(0, ...bins.map(b => b.SSH + b.WEB + b.OTHER)) / 2) * 2);
        const chart = svg("svg", {viewBox: "0 0 720 210", class: "op-timeline", role: "img", "aria-label": `${KINDS[view.filter]} · 반환 기록 ${selected.length}개 · 12구간`});
        chart.append(svg("title", {}, "Manager 제한 읽기에서 반환된 최근 기록의 분포"), svg("desc", {}, "표시 집합의 빈 구간은 0입니다. 전체 수집량·인증 시도·공격 건수나 EPS가 아닙니다."));
        [0, .5, 1].forEach(r => { const y = 162 - r * 126; chart.append(svg("line", {x1: 36, x2: 708, y1: y, y2: y, class: "op-grid-line"}),
            svg("text", {x: 26, y: y + 4, "text-anchor": "end", class: "op-axis"}, Math.round(max * r))); });
        bins.forEach((bin, i) => { let y = 162; for (const kind of ["SSH", "WEB", "OTHER"]) {
            if (!bin[kind]) continue; const height = bin[kind] / max * 126; y -= height;
            const bar = svg("rect", {x: 43 + i * 55, y, width: 31, height, rx: 2, class: `op-series is-${kind.toLowerCase()}`});
            bar.append(svg("title", {}, `${time(new Date(start + i * size).toISOString())} KST · ${KINDS[kind]} ${bin[kind]}개`)); chart.append(bar);
        }});
        [0, 4, 8, 12].forEach(i => chart.append(svg("text", {x: 36 + i * 55, y: 194, class: "op-axis", "text-anchor": i === 12 ? "end" : "start"}, time(new Date(start + i * size).toISOString()).slice(0, 5))));
        el.append(chart); const legend = n("div", "op-legend");
        ["SSH", "WEB", "OTHER"].forEach(key => legend.append(button(KINDS[key], {"data-op-filter": key, "aria-pressed": String(view.filter === key)}, `op-legend-key is-${key.toLowerCase()}`)));
        el.append(legend, n("p", "op-footnote", "마지막 64KiB·최대 20행에서 선택한 기록입니다. 빈 막대는 반환 집합 내 0건이며 전체 SIEM 무경보를 뜻하지 않습니다.")); return el;
    }
    function logTable(view) {
        const el = panel("선택 기록", `${KINDS[view.filter]} · 계정 원문 제외`, button("수집 로그 열기 ↗", {"data-view": "collection"}, "op-text-button"));
        if (!view.logKnown) { empty(el, "아직 표시할 현재 로그가 없습니다", "운영 로그 조회를 눌러 현재 제한 읽기를 실행하세요."); return el; }
        const wrap = n("div", "op-table-wrap"), table = n("table", "op-table"), head = n("thead"), tr = n("tr");
        ["Manager 시각 · KST", "분류", "Agent / 규칙", "출발지"].forEach(x => tr.append(n("th", "", x))); head.append(tr); table.append(head);
        const body = n("tbody"), rows = view.rows.filter(r => view.filter === "ALL" || r.kind === view.filter);
        rows.sort((a, b) => Date.parse(b.timestamp_utc) - Date.parse(a.timestamp_utc)).slice(0, 8).forEach(row => {
            const detail = row.kind === "SSH" ? view.auth.find(a => a.manager_alert_id === row.manager_alert_id) : view.web.find(a => a.manager_alert_id === row.manager_alert_id);
            const line = n("tr"); [time(row.timestamp_utc), row.kind === "SSH" ? detail?.label : row.kind === "WEB" ? `${detail?.http_method} · HTTP ${detail?.http_status}` : "기타 경보",
                `${row.agent_name || row.agent_id || "미제공"} / ${row.rule_id}`, detail?.src_ip || "미제공"].forEach(x => line.append(n("td", "", x || "미확인"))); body.append(line);
        }); table.append(body); wrap.append(table); el.append(wrap);
        if (!rows.length) el.append(n("p", "op-empty", "이 필터의 반환 기록 0건"));
        el.append(n("p", "op-footnote", `${rows.length}개 중 최대 8개 표시 · 같은 SSH 요청이 여러 로그를 남길 수 있습니다. 세션 시작·종료는 현재 미수집입니다.`)); return el;
    }
    function historyPanels(view) {
        const section = n("section", "op-history");section.setAttribute("aria-label", "보존된 인증·웹 관측 이력");
        const heading = n("div", "op-panel-head"), copy = n("div");
        copy.append(n("p", "op-eyebrow", "RETAINED OBSERVATIONS / 현재 집계와 별도"), n("h3", "", "보존된 인증·웹 관측 이력"));heading.append(copy);section.append(heading);
        section.append(n("p", "op-footnote", "조사 업무에 보존한 원천 미검토 관측만 표시합니다. 현재 발생량·전체 접속 이력이 아니며, 같은 Manager 기록은 원천별로 중복 제거합니다."));
        const layout = n("div", "op-detail-layout");
        for (const [title, rows, type] of [["SSH 인증 관측", view.history.auth, "auth"], ["웹 접근 관측", view.history.web, "web"]]) {
            const el = panel(title, view.worksKnown ? `보존 관측 ${rows.length}개 · 현재 수신과 별도` : "업무 자료 조회 중");
            if (!view.worksKnown) empty(el, "보존 자료를 확인하고 있습니다", "원천 조회 실패와 보존 관측0개는 구분합니다.");
            else if (!rows.length) empty(el, "등록된 해당 보존 관측이 없습니다", "현재 수집 상태를 이 값으로 판단하지 않습니다.");
            else {
                bars(el, group(rows, row => type === "auth" ? row.label : `HTTP ${row.http_status}`), type === "auth" ? "blue" : "teal");
                const ordered = [...rows].sort((a,b) => Date.parse(b.manager_timestamp)-Date.parse(a.manager_timestamp));
                const date = value => new Intl.DateTimeFormat("ko-KR", {timeZone:"Asia/Seoul", month:"2-digit",day:"2-digit",hour:"2-digit",minute:"2-digit",hourCycle:"h23"}).format(new Date(value));
                el.append(n("p", "op-footnote", `Manager 기록 범위 · ${date(ordered.at(-1).manager_timestamp)} — ${date(ordered[0].manager_timestamp)} KST`));
                ordered.slice(0,3).forEach(row => {
                    const line = n("div", "op-work-row"), label = n("span", "op-footnote", `${date(row.manager_timestamp)} · ${type === "auth" ? row.label : `HTTP ${row.http_status}`} · ${row.src_ip || "출발지 미제공"}`);
                    line.append(label, button("조사 열기 →", {"data-work-action":"open","data-work-id":row.work_id}, "op-text-button"));el.append(line);
                });
            }
            layout.append(el);
        }
        section.append(layout);return section;
    }
    function render(target, model = {}) {
        if (!target) return null; const view = project(model); const shell = n("div", "op-console");
        const header = n("header", "op-header"), copy = n("div");
        copy.append(n("p", "op-eyebrow", "OPERATIONS / 현재 로그"), n("h2", "", "지금 확인할 관제 상황"), n("p", "op-description", "수집 상태에서 인증·웹 기록, 다음 조사까지."));
        const actions = n("div", "op-header-actions"), refresh = button(view.loading ? "읽는 중…" : "운영 로그 조회", {"data-action": "collection-logs-load"}); refresh.disabled = Boolean(view.loading);
        actions.append(button(view.automatic ? "자동 갱신 켜짐 · 30초" : "자동 갱신 꺼짐", {"data-action":"operations-auto-toggle","aria-pressed":String(view.automatic)}, "op-text-button"),
            n("span", `op-status ${view.fresh ? "is-read" : ""}`, view.status), refresh); header.append(copy, actions); shell.append(header);
        const metrics = n("div", "op-metrics");
        const cards = [["database", "경보 로그", view.logKnown ? view.rows.length : null, "현재 제한 읽기 · 최근 15분"],
            ["terminal-2", "SSH 인증 로그", view.authKnown ? view.auth.length : null, "인증 시도·세션 수와 별도"],
            ["world-www", "웹 접근 로그", view.webKnown ? view.web.length : null, "고정 Victim 서비스 경로"],
            ["clipboard-list", "추가 확인 업무", view.worksKnown ? view.counts.WAITING : null, "합성 제외 · 등록 업무 기준"],
            ["activity", "미착수 업무", view.worksKnown ? view.counts.NEW : null, "합성 제외 · 등록 업무 기준"]];
        cards.forEach(([name, label, value, caption]) => { const card = n("article", "op-metric");card.append(icon(name), n("h3", "", label), n("strong", "op-value", value === null ? "—" : number(value)), n("p", "", caption)); metrics.append(card); }); shell.append(metrics);
        const status = n("div", "op-source-strip");
        status.append(n("strong", "", "수집 관측"));
        const labels = {CONTAINER_STATE: "컴포넌트", ALERT_METADATA: "경보 원천", MANAGER_OPERATIONAL: "운영 로그", AGENT_STATE: "Agent"};
        for (const [key, label] of Object.entries(labels)) { const item = view.sources.find(s => s.channel === key);
            status.append(n("span", `op-source ${item?.status === "AVAILABLE" ? "is-read" : ""}`, `${label} · ${item?.status === "AVAILABLE" ? "읽기 완료" : item?.status === "ABSENT" ? "자료 없음" : "미확인"}`)); }
        status.append(n("span", "op-source-time", view.fresh ? `조회 ${time(view.observed)} · 만료 ${time(view.expires)} KST` : "명시 조회 · 60초 유효")); shell.append(status);
        const filters = n("nav", "op-filters"); filters.setAttribute("aria-label", "현재 로그 분류");
        for (const [key, label] of Object.entries(KINDS)) filters.append(button(label, {"data-op-filter": key, "aria-pressed": String(view.filter === key)}, "op-filter"));
        shell.append(filters); const charts = n("div", "op-chart-layout");charts.append(trend(view));
        const queue = panel("조사 업무 분포", "합성 제외 · 로컬 등록 업무", button("업무 열기 ↗", {"data-view": "work"}, "op-text-button"));
        if (view.worksKnown) bars(queue, Object.entries(STATES).map(([key, label]) => ({label, count: view.counts[key]})), "teal"); else empty(queue, "업무 목록 확인 중", "조회 실패는 미처리 0건으로 표시하지 않습니다."); charts.append(queue); shell.append(charts, historyPanels(view));
        const details = n("div", "op-detail-layout");
        const auth = panel("SSH 인증 분류", "sshd 규칙·메시지 기반 · 최대 20행", button("인증 기록 보기", {"data-op-filter": "SSH"}, "op-text-button"));
        if (view.authKnown) bars(auth, group(view.auth, r => r.label), "blue"); else empty(auth, "인증 기록 미확인", "최근 인증 기록을 읽은 뒤 분류를 표시합니다.");
        auth.append(n("p", "op-footnote", "5710 비존재 사용자와 반복 상관 분류를 구분합니다. 성공 분류도 침해·탈취 판정은 아닙니다."));
        const web = panel("웹 응답 상태", "고정 HTTP 서비스 · 반환 로그", button("웹 기록 보기", {"data-op-filter": "WEB"}, "op-text-button"));
        if (view.webKnown) bars(web, group(view.web, r => `HTTP ${r.http_status}`), "teal"); else empty(web, "웹 접근 기록 미확인", "Suricata 탐지 경보와 서비스 접근 로그는 별개입니다.");
        web.append(n("p", "op-footnote", "HTTP 200은 SQL 실행이나 침해 성공의 증거가 아닙니다.")); details.append(auth, web); shell.append(details, logTable(view));
        const workPanel = panel("이어서 조사할 업무", "미착수·조사 중·추가 확인 · 최근 갱신 순");
        const pending = view.works.filter(w => w.status !== "CLOSED").sort((a,b) => Date.parse(b.updated_at_utc)-Date.parse(a.updated_at_utc));
        pending.slice(0, 4).forEach(row => { const line = n("div", "op-work-row"), info = n("div");info.append(n("span", "op-work-status", STATES[row.status]), n("strong", "", row.context.title || row.context.subject_id));
            line.append(info, button("조사 열기 →", {"data-work-action": "open", "data-work-id": row.work_id}, "op-text-button"));workPanel.append(line); });
        if (!pending.length) empty(workPanel, view.worksKnown ? "이 범위에 미종료 업무가 없습니다" : "업무 자료 미확인", "업무 종료는 원천 승인·침해 부재와 별도입니다.");
        shell.append(workPanel); const boundary = n("details", "op-boundary");boundary.append(n("summary", "", "집계 범위와 출처"), n("p", "", "현재 로그는 Manager 마지막 64KiB·최대 20행에서 최근 15분 기록을 선택합니다. 전체 접속량·공격 건수·탐지율·가용성 지표가 아닙니다. 원천 미검토와 침해 미확인을 유지합니다. 등록 업무에는 보존·미확인 자료가 포함되며 합성 업무는 제외합니다. 보존 관측 그래프와 아래 사례·자산 화면은 현재 로그와 별도입니다."));shell.append(boundary);
        target.replaceChildren(shell);
        if (typeof globalThis.__aegisSyncTacticalHub === "function") {
            globalThis.__aegisSyncTacticalHub(model.logs || null);
        }
        return view;
    }
    globalThis.AegisOperations = Object.freeze({project, render});
})();

/* ============================================================================
   Aegis VisionOS Sky Glass — 사람이 읽기 편한 사전 예방 · AI 보안 요약 허브
   ============================================================================ */
(() => {
    if (typeof document === "undefined") return;
    const STORAGE_KEY = "aegis-theme-mode-v3";
    const SVG_NS = "http://www.w3.org/2000/svg";

    function applyTheme(mode) {
        const chosen = mode === "midnight" ? "midnight" : "daylight";
        document.documentElement.setAttribute("data-theme", chosen);
        const meta = document.querySelector('meta[name="color-scheme"]');
        if (meta) meta.setAttribute("content", chosen === "daylight" ? "light" : "dark");
        const btn = document.getElementById("theme-mode-toggle");
        const lbl = document.getElementById("theme-mode-label");
        if (btn) btn.setAttribute("aria-pressed", String(chosen === "daylight"));
        if (lbl) lbl.textContent = chosen === "daylight" ? "밝은 화면" : "어두운 화면";
        try { localStorage.setItem(STORAGE_KEY, chosen); } catch (_) {}
    }

    function el(tag, cls, text) {
        const node = document.createElement(tag);
        if (cls) node.className = cls;
        if (text !== undefined) node.textContent = text;
        return node;
    }

    function svgEl(tag, attrs = {}, text) {
        const node = document.createElementNS(SVG_NS, tag);
        for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, String(v));
        if (text !== undefined) node.textContent = text;
        return node;
    }

    function navigateToLogs(viewName, { loadAction = null, focusId = null, searchRule = null } = {}) {
        const navBtn = document.querySelector(`.nav-button[data-view="${viewName}"]`);
        if (navBtn) navBtn.click();
        setTimeout(() => {
            if (searchRule) {
                const input = document.getElementById("alert-search");
                if (input) {
                    input.value = String(searchRule);
                    input.dispatchEvent(new Event("input", { bubbles: true }));
                }
            }
            if (loadAction) {
                const actionBtn = document.querySelector(`[data-action="${loadAction}"], #${loadAction}`);
                if (actionBtn && !actionBtn.disabled) actionBtn.click();
            }
            if (focusId) {
                const target = document.getElementById(focusId);
                if (target) target.scrollIntoView({ behavior: "smooth", block: "start" });
            }
        }, 120);
    }

    function linkButton(label, onClick) {
        const btn = el("button", "card-link-btn", label);
        btn.type = "button";
        btn.addEventListener("click", onClick);
        return btn;
    }

    function cardFooter(note, btnLabel, onClick) {
        const row = el("div", "card-footer-row");
        row.append(el("span", "canary-meta", note), linkButton(btnLabel, onClick));
        return row;
    }

    function buildQuickLogCard(alertRows) {
        const card = el("article", "tactical-card");
        const head = el("div", "tactical-head");
        const title = el("div");
        title.append(el("span", "tactical-eyebrow", "실시간 로그 바로 보기"), el("h3", "", "방금 수집된 보안 기록 (클릭해 상세 로그로 이동)"));
        head.append(title, linkButton("전체 수집 로그 보기 →", () => navigateToLogs("collection", { loadAction: "collection-logs-load" })));

        const list = el("div", "quick-log-list");
        const latest = [...alertRows].reverse().slice(0, 6);
        if (!latest.length) {
            list.append(el("div", "canary-meta", "수집된 보안 기록을 불러오는 중입니다. 잠시 후 자동으로 채워집니다."));
        } else {
            latest.forEach(r => {
                const row = el("div", "quick-log-row");
                const ms = Date.parse(r.timestamp_utc || r.timestamp_text || "");
                const tStr = Number.isFinite(ms)
                    ? `${String(new Date(ms + 9 * 3600 * 1000).getUTCHours()).padStart(2, "0")}:${String(new Date(ms + 9 * 3600 * 1000).getUTCMinutes()).padStart(2, "0")}:${String(new Date(ms + 9 * 3600 * 1000).getUTCSeconds()).padStart(2, "0")}`
                    : "--:--:--";
                const rid = String(r.rule_id || "-");
                const lv = Number(r.rule_level ?? 0);
                const ruleCls = lv >= 12 ? "quick-log-rule is-crit" : lv >= 8 ? "quick-log-rule is-high" : "quick-log-rule";
                row.append(
                    el("span", "quick-log-time", tStr),
                    el("span", "quick-log-agent", r.agent_name || "soc-manager"),
                    el("span", "quick-log-msg", friendlyRuleName(rid, r.message)),
                    el("span", ruleCls, `규칙 ${rid}`),
                    linkButton("상세 보기 →", () => navigateToLogs("collection", { loadAction: "collection-logs-load" }))
                );
                list.append(row);
            });
        }
        card.append(head, list);
        return card;
    }

    function friendlyRuleName(ruleId, rawMsg) {
        const map = {
            "100140": "가짜 미끼 페이지 접근",
            "100141": "가짜 인증키 사용 시도",
            "100142": "가짜 인증키 반복 침입 확정",
            "100143": "가짜 SSH 포트(3000) 접속 시도",
            "100135": "AI 응답 안전 검사 통과",
            "100136": "AI 위험 입력·유출 차단",
            "5715": "SSH 정상 로그인",
            "5710": "없는 계정 SSH 로그인 시도",
            "5760": "SSH 비밀번호 오류",
            "5501": "시스템 로그인 세션 시작",
            "5502": "시스템 로그인 세션 종료",
            "5402": "관리자(sudo) 권한 실행",
            "100160": "Highpass 운영 웹 접속",
            "100161": "Highpass 민감 경로 탐침",
            "100162": "Highpass 웹 인젝션·경로탐색",
            "100163": "Highpass 4xx 스캐너 탐지",
            "100164": "Highpass 5xx 서버 오류",
            "100165": "Highpass EDL 커널 차단",
        };
        if (map[ruleId]) return map[ruleId];
        return String(rawMsg || `규칙 ${ruleId}`).slice(0, 26);
    }

    function buildDonutCard(alertRows) {
        const card = el("article", "tactical-card");
        const head = el("div", "tactical-head");
        const title = el("div");
        title.append(el("span", "tactical-eyebrow", "위험도 요약"), el("h3", "", "어떤 수준의 경보가 들어왔나요?"));
        head.append(title, el("span", "tactical-pill is-cyan", `총 ${alertRows.length}건`));

        const buckets = [
            { label: "긴급 (미끼 침입)", color: "#e11d48", count: 0 },
            { label: "높음 (AI 차단·웹 공격)", color: "#d97706", count: 0 },
            { label: "주의 (로그인 실패)", color: "#0284c7", count: 0 },
            { label: "일반 (정상 접속·세션)", color: "#059669", count: 0 },
        ];
        alertRows.forEach(r => {
            const lv = Number(r.rule_level ?? 0);
            if (lv >= 12) buckets[0].count += 1;
            else if (lv >= 8) buckets[1].count += 1;
            else if (lv >= 5) buckets[2].count += 1;
            else buckets[3].count += 1;
        });

        const total = alertRows.length;
        const wrap = el("div", "donut-wrap");
        const svg = svgEl("svg", { viewBox: "0 0 140 140", class: "viz-svg donut-svg", role: "img", "aria-label": "위험도별 경보 분포" });
        const radius = 52;
        const circ = 2 * Math.PI * radius;
        svg.append(svgEl("circle", { cx: 70, cy: 70, r: radius, class: "donut-track" }));

        let offset = 0;
        if (total > 0) {
            buckets.forEach(b => {
                if (!b.count) return;
                const frac = b.count / total;
                const segLen = Math.max(3, frac * circ - 2);
                svg.append(svgEl("circle", {
                    cx: 70, cy: 70, r: radius,
                    class: "donut-seg",
                    stroke: b.color,
                    "stroke-dasharray": `${segLen.toFixed(2)} ${(circ - segLen).toFixed(2)}`,
                    "stroke-dashoffset": (-offset).toFixed(2),
                    transform: "rotate(-90 70 70)",
                }));
                offset += frac * circ;
            });
        }
        svg.append(
            svgEl("text", { x: 70, y: 69, class: "donut-center-num" }, String(total)),
            svgEl("text", { x: 70, y: 85, class: "donut-center-sub" }, "전체 건수")
        );

        const legend = el("div", "donut-legend");
        buckets.forEach(b => {
            const pct = total ? Math.round((b.count / total) * 100) : 0;
            const row = el("div", "donut-leg-row");
            const left = el("div", "donut-leg-left");
            const dot = el("span", "donut-dot");
            dot.style.background = b.color;
            left.append(dot, el("span", "", b.label));
            row.append(left, el("span", "donut-leg-val", `${b.count}건 (${pct}%)`));
            legend.append(row);
        });

        wrap.append(svg, legend);
        card.append(head, wrap, el("div", "proof-footer", "최근 수집된 실제 보안 기록을 위험도별로 나누어 보여줍니다."));
        return card;
    }

    function buildTrendCard(alertRows) {
        const recentRows = alertRows.filter(r => r.time_scope === "RECENT");
        const activeSet = recentRows.length > 0 ? recentRows : alertRows;
        const scopeLabel = recentRows.length > 0
            ? `최근 15분 동안 실제 들어온 기록 ${recentRows.length}건을 시간순으로 보여줍니다.`
            : `최근 15분은 조용합니다. 오늘 수집된 실제 기록 ${alertRows.length}건의 흐름을 대신 보여줍니다.`;

        const card = el("article", "tactical-card is-indigo");
        const head = el("div", "tactical-head");
        const title = el("div");
        title.append(el("span", "tactical-eyebrow", "시간대별 흐름"), el("h3", "", "언제 보안 기록이 몰렸나요?"));
        head.append(title, el("span", `tactical-pill ${recentRows.length > 0 ? "is-amber" : "is-cyan"}`, recentRows.length > 0 ? "최근 15분" : "오늘 기록"));

        const map = new Map();
        activeSet.forEach(r => {
            const ms = Date.parse(r.timestamp_utc || r.timestamp_text || "");
            if (!Number.isFinite(ms)) return;
            const d = new Date(ms + 9 * 3600 * 1000);
            const key = `${String(d.getUTCHours()).padStart(2, "0")}:${String(d.getUTCMinutes()).padStart(2, "0")}`;
            const cur = map.get(key) || { label: key, count: 0, maxLv: 0 };
            cur.count += 1;
            cur.maxLv = Math.max(cur.maxLv, Number(r.rule_level ?? 0));
            map.set(key, cur);
        });
        let series = Array.from(map.values()).slice(-8);
        if (series.length === 0) series = [{ label: "대기 중", count: 0, maxLv: 0 }];

        const W = 420, H = 162, padL = 26, padR = 16, padT = 22, padB = 28;
        const plotW = W - padL - padR, plotH = H - padT - padB;
        const maxVal = Math.max(2, ...series.map(s => s.count));

        const svg = svgEl("svg", { viewBox: `0 0 ${W} ${H}`, class: "viz-svg trend-viz-svg", role: "img", "aria-label": "시간대별 보안 기록 그래프" });
        const defs = svgEl("defs");
        const grad = svgEl("linearGradient", { id: "aegisAreaGrad", x1: "0", y1: "0", x2: "0", y2: "1" });
        grad.append(
            svgEl("stop", { offset: "0%", "stop-color": "#0284c7", "stop-opacity": "0.30" }),
            svgEl("stop", { offset: "100%", "stop-color": "#0284c7", "stop-opacity": "0.02" })
        );
        defs.append(grad);
        svg.append(defs);

        [0, 0.5, 1].forEach(frac => {
            const y = padT + plotH * (1 - frac);
            svg.append(
                svgEl("line", { x1: padL, y1: y, x2: W - padR, y2: y, class: "trend-grid-ln" }),
                svgEl("text", { x: padL - 6, y: y + 3, "text-anchor": "end", class: "trend-axis-txt" }, String(Math.round(maxVal * frac)))
            );
        });

        const stepX = plotW / Math.max(1, series.length);
        const pts = [];
        series.forEach((pt, idx) => {
            const cx = padL + stepX * idx + stepX / 2;
            const barH = (pt.count / maxVal) * plotH;
            const cy = padT + plotH - barH;
            const barW = Math.min(28, stepX * 0.48);
            const fill = pt.maxLv >= 12 ? "#e11d48" : pt.maxLv >= 10 ? "#d97706" : "#0284c7";
            pts.push([cx, cy]);
            if (pt.count > 0) {
                svg.append(svgEl("rect", { x: cx - barW / 2, y: cy, width: barW, height: Math.max(3, barH), fill, class: "trend-bar" }));
            }
            svg.append(svgEl("text", { x: cx, y: H - 8, "text-anchor": "middle", class: "trend-axis-txt" }, pt.label));
            svg.append(svgEl("text", { x: cx, y: Math.max(12, cy - 7), class: "trend-val-txt" }, String(pt.count)));
        });

        if (pts.length >= 2) {
            const linePath = pts.map(([x, y], i) => `${i === 0 ? "M" : "L"}${x.toFixed(1)},${y.toFixed(1)}`).join(" ");
            const areaPath = `${linePath} L${pts[pts.length - 1][0].toFixed(1)},${(padT + plotH).toFixed(1)} L${pts[0][0].toFixed(1)},${(padT + plotH).toFixed(1)} Z`;
            svg.append(
                svgEl("path", { d: areaPath, fill: "url(#aegisAreaGrad)" }),
                svgEl("path", { d: linePath, class: "trend-line" })
            );
        }
        pts.forEach(([x, y]) => svg.append(svgEl("circle", { cx: x, cy: y, r: 3.6, class: "trend-dot" })));

        card.append(head, svg, el("div", "proof-footer", scopeLabel));
        return card;
    }

    function buildTopRulesCard(alertRows, watchlistData) {
        const card = el("article", "tactical-card is-amber");
        const head = el("div", "tactical-head");
        const title = el("div");
        title.append(el("span", "tactical-eyebrow", "주요 이벤트 · 차단 목록"), el("h3", "", "자주 발생한 이벤트와 차단된 IP"));
        const wlCount = Number(watchlistData?.total_recorded_count ?? 0);
        head.append(title, el("span", "tactical-pill", `차단 이력 ${wlCount}건`));

        const counts = new Map();
        alertRows.forEach(r => {
            const rid = String(r.rule_id || "unknown");
            const cur = counts.get(rid) || { id: rid, count: 0, level: Number(r.rule_level ?? 0), msg: r.message || "" };
            cur.count += 1;
            cur.level = Math.max(cur.level, Number(r.rule_level ?? 0));
            counts.set(rid, cur);
        });
        const top = Array.from(counts.values()).sort((a, b) => b.count - a.count || b.level - a.level).slice(0, 4);
        const maxC = Math.max(1, ...top.map(t => t.count));

        const list = el("div", "rank-list");
        if (top.length === 0) {
            list.append(el("div", "canary-meta", "수집된 보안 이벤트가 아직 없습니다."));
        } else {
            top.forEach(item => {
                const wrap = el("button", "rank-item-btn");
                wrap.type = "button";
                wrap.title = "클릭하면 이 규칙의 상세 로그로 이동합니다";
                wrap.addEventListener("click", () => navigateToLogs("collection", { loadAction: "collection-logs-load" }));
                const rHead = el("div", "rank-head");
                rHead.append(
                    el("span", "rank-label", friendlyRuleName(item.id, item.msg)),
                    el("span", "rank-count", `${item.count}건 →`)
                );
                const track = el("div", "rank-track");
                const fillCls = item.level >= 12 ? "rank-fill is-crit" : item.level >= 8 ? "rank-fill is-high" : item.level <= 3 ? "rank-fill is-info" : "rank-fill";
                const fill = el("div", fillCls);
                fill.style.width = `${Math.max(10, Math.round((item.count / maxC) * 100))}%`;
                track.append(fill);
                wrap.append(rHead, track);
                list.append(wrap);
            });
        }

        const latestWl = Array.isArray(watchlistData?.entries) && watchlistData.entries.length ? watchlistData.entries[0] : null;
        const wlBox = el("div", "watchlist-pill-row");
        if (latestWl) {
            const stLabel = latestWl.status === "BLOCKED" ? `차단 중 (${latestWl.ttl_seconds}초)` : `차단 후 자동 해제됨`;
            wlBox.append(
                el("span", "", `최근 차단 IP · ${latestWl.ip}`),
                el("span", `tactical-pill ${latestWl.status === "BLOCKED" ? "is-crimson" : "is-cyan"}`, stLabel)
            );
        } else {
            wlBox.append(el("span", "", "현재 자동 차단된 IP가 없습니다."), el("span", "tactical-pill", "정상"));
        }

        card.append(head, list, wlBox);
        return card;
    }

    function renderTacticalStrip(collectionData, canaryData, watchlistData, highpassData) {
        const host = document.getElementById("aegis-tactical-strip");
        if (!host) return;
        const allRows = Array.isArray(collectionData?.rows) ? collectionData.rows : [];
        const baseAlerts = allRows.filter(r => r.channel === "ALERT_METADATA");
        const nowMs = Date.now();
        const hpRows = (Array.isArray(highpassData?.recent_events) ? highpassData.recent_events : []).map(ev => {
            const evMs = Date.parse(ev.timestamp || "");
            const isRecent = Number.isFinite(evMs) && (nowMs - evMs) <= 15 * 60 * 1000;
            return {
                channel: "ALERT_METADATA",
                timestamp_utc: ev.timestamp || "",
                timestamp_text: ev.timestamp || "",
                time_scope: isRecent ? "RECENT" : "TODAY",
                rule_id: String(ev.rule_id || "100160"),
                rule_level: Number(ev.rule_level ?? 3),
                source_ip: ev.ip || "",
                agent_name: ev.agent || "prod-highpass-01",
                message: ev.message || `[Highpass] ${ev.method || "GET"} ${ev.uri || "/"} (${ev.status || 200})`,
            };
        });
        const alertRows = [...hpRows, ...baseAlerts];
        const decepRows = alertRows.filter(r => ["100140", "100141", "100142", "100143"].includes(String(r.rule_id)));
        const has140 = decepRows.some(r => String(r.rule_id) === "100140");
        const has141 = decepRows.some(r => String(r.rule_id) === "100141");
        const has142 = decepRows.some(r => String(r.rule_id) === "100142");
        const has143 = decepRows.some(r => String(r.rule_id) === "100143");
        const decepActive = decepRows.length > 0;

        const canaryRows = Array.isArray(canaryData?.rows) ? canaryData.rows : [];
        const canaryTriggered = canaryRows.find(r => String(r.rule_id) === "100136");
        const canaryChecked = canaryRows.find(r => String(r.rule_id) === "100135");

        // 0. 사람이 읽기 편한 상단 요약 배너
        const banner = el("div", "hub-banner");
        const bTitle = el("div", "hub-banner-title");
        bTitle.append(
            el("span", "tactical-eyebrow", "사전 예방 보안 요약"),
            el("h2", "", "가짜 미끼로 공격자를 먼저 잡아내고, AI 정보 유출을 막습니다"),
            el("p", "", "실제 서버를 건드리기 전에 미끼로 침입을 포착해 자동 차단하고, AI 답변에서 내부 정보가 새지 않도록 지켜봅니다.")
        );
        const kpis = el("div", "hub-kpis");
        [
            ["is-amber", "운영 중인 미끼", "웹 3곳 · 포트 1곳"],
            [decepActive ? "is-crimson" : "is-emerald", "미끼에 걸린 침입", decepActive ? `${decepRows.length}건 포착` : "이상 없음"],
            [canaryTriggered ? "is-crimson" : "is-cyan", "AI 정보 유출", canaryTriggered ? "유출 차단됨" : "안전 (0건)"],
            ["is-emerald", "자동 차단 이력", `${watchlistData?.total_recorded_count ?? 0}건`],
        ].forEach(([cls, label, val]) => {
            const k = el("div", `hub-kpi ${cls}`);
            k.append(el("span", "", label), el("strong", "", val));
            kpis.append(k);
        });
        banner.append(bTitle, kpis);

        // Row 1: 3개 핵심 방어 카드
        const grid = el("div", "hub-grid");

        const cardA = el("article", `tactical-card ${(has142 || has143) ? "is-alert" : "is-amber"}`);
        const headA = el("div", "tactical-head");
        const titleA = el("div");
        titleA.append(el("span", "tactical-eyebrow", "사전 침입 탐지"), el("h3", "", "가짜 미끼(허니팟) 함정 현황"));
        headA.append(titleA, el("span", `tactical-pill ${(has142 || has143) ? "is-crimson" : has140 ? "is-amber" : ""}`,
            (has142 || has143) ? "침입 확정" : has140 ? "미끼 접근됨" : "정상 감시 중"));
        const funnel = el("div", "funnel-steps");
        [
            { code: "1단계", label: "미끼 대기 중", cls: "" },
            { code: "2단계", label: "미끼 접근 감지", cls: has140 || has141 || has142 || has143 ? "is-active" : "" },
            { code: "3단계", label: "침입 확정·차단", cls: (has142 || has143) ? "is-critical" : has141 ? "is-active" : "" },
        ].forEach(s => { const st = el("div", `funnel-step ${s.cls}`); st.append(el("span", "", s.code), el("strong", "", s.label)); funnel.append(st); });
        const trapList = el("div", "trap-list");
        [
            { uri: "/backup/.env.prod (가짜 설정 파일)", needle: ".env.prod", port: false },
            { uri: "/api/v1/internal-keys (가짜 API 키)", needle: "internal-keys", port: false },
            { uri: "TCP 3000 포트 (가짜 SSH 입구)", needle: "3000", port: true },
        ].forEach(d => {
            const hit = d.port ? has143 : decepRows.some(r => String(r.message || "").includes(d.needle));
            const hooked = d.port ? has143 : (has142 || has141);
            const cls = hooked && (hit || d.needle === ".env.prod") ? "trap-row is-hooked" : hit ? "trap-row is-bitten" : "trap-row";
            const state = hooked && (hit || d.needle === ".env.prod") ? "침입 확정" : hit ? "접근 감지" : "대기 중";
            const row = el("div", cls);
            row.append(el("span", "trap-uri", d.uri), el("span", "trap-state", state));
            trapList.append(row);
        });
        cardA.append(headA, funnel, trapList, cardFooter("오탐 없이 침입자를 먼저 가려냅니다.", "미끼 탐지 로그 보기 →", () => navigateToLogs("collection", { loadAction: "collection-logs-load" })));

        const cardB = el("article", `tactical-card ${canaryTriggered ? "is-alert" : "is-indigo"}`);
        const headB = el("div", "tactical-head");
        const titleB = el("div");
        titleB.append(el("span", "tactical-eyebrow", "AI 응답 보호"), el("h3", "", "AI 비밀 정보 유출 감시 (카나리)"));
        headB.append(titleB, el("span", `tactical-pill ${canaryTriggered ? "is-crimson" : "is-cyan"}`,
            canaryTriggered ? "유출 차단됨" : canaryChecked ? "안전 확인됨" : "실시간 감시 중"));
        const matrix = el("div", "matrix-chips");
        ["원문 ✓", "Base64 ✓", "URL ✓", "특수문자 ✓"].forEach(m => matrix.append(el("div", "matrix-chip", m)));
        const cBox = el("div", `canary-status-box${canaryTriggered ? " is-triggered" : ""}`);
        if (canaryTriggered) {
            cBox.append(
                el("strong", "", "AI 답변에서 감시 토큰 유출이 감지되어 즉시 막았습니다"),
                el("div", "canary-meta", "위험 응답은 사용자에게 보내지 않았고, 원본 내용도 저장하지 않았습니다.")
            );
        } else if (canaryChecked) {
            cBox.append(
                el("strong", "", "최근 AI 답변에서 내부 정보 유출이 없었습니다"),
                el("div", "canary-meta", "숨겨둔 감시 토큰이 응답에 섞여 나오지 않음을 확인했습니다.")
            );
        } else {
            cBox.append(
                el("strong", "", "모든 AI 응답에서 비밀 정보 유출 여부를 감시하고 있습니다"),
                el("div", "canary-meta", "Base64나 URL로 숨겨서 빼내려는 시도도 출력 직전에 자동으로 막아냅니다.")
            );
        }
        cardB.append(headB, matrix, cBox, cardFooter("내부 설정 유출을 출력 직전에 막아냅니다.", "카나리 기록 보기 →", () => navigateToLogs("work", { loadAction: "canary-load", focusId: "canary-title" })));

        const cardC = el("article", "tactical-card");
        const headC = el("div", "tactical-head");
        const titleC = el("div");
        titleC.append(el("span", "tactical-eyebrow", "감시망 · 대응 원칙"), el("h3", "", "실시간 감시망과 안전한 차단 원칙"));
        headC.append(titleC, el("span", "tactical-pill", "2단계 대응"));
        const nodes = el("div", "topo-mini-flow");
        [
            ["공격 테스트 PC", "10.77.20.20", decepActive],
            ["보호 대상 서버", "10.77.30.20", decepActive],
            ["네트워크 감시 센서", "Suricata 8.0", has142 || has143],
            ["방화벽 게이트웨이", "자동 차단·복구", has142 || has143],
        ].forEach(([name, ip, isAlert]) => {
            const nd = el("div", `topo-mini-node${isAlert ? " is-alert" : ""}`);
            nd.append(el("strong", "", name), el("span", "", ip));
            nodes.append(nd);
        });
        const tk = el("div", "twokey-grid");
        [
            ["is-locked", "미끼 침입 → 한시 자동 차단"],
            ["is-locked", "일반 경보 → 담당자 2인 승인"],
            ["is-shield", "내부 관리망 차단 제외"],
            ["is-shield", "중복 승인 자동 거절"],
        ].forEach(([cls, text]) => tk.append(el("span", `twokey-badge ${cls}`, text)));
        cardC.append(headC, nodes, tk, cardFooter("미끼 침입은 자동 차단, 일반 경보는 2인 승인", "경보 · 사건 보기 →", () => navigateToLogs("alerts")));

        grid.append(cardA, cardB, cardC);

        // Row 2: 도넛 + 시간대별 흐름 + 주요 이벤트 & 차단 IP
        const vizGrid = el("div", "viz-grid");
        vizGrid.append(
            buildDonutCard(alertRows),
            buildTrendCard(alertRows),
            buildTopRulesCard(alertRows, watchlistData)
        );

        // Row 3: 실시간 최근 보안 로그 바로 보기
        host.replaceChildren(banner, grid, vizGrid, buildQuickLogCard(alertRows));
    }

    let lastCollectionData = null;
    let lastCanaryData = null;
    let lastWatchlistData = null;
    let lastHighpassData = null;

    async function refreshAuxiliaryFeeds() {
        if (!document.getElementById("aegis-tactical-strip") || typeof fetch !== "function") return;
        try {
            const [canRes, wlRes, hpRes] = await Promise.all([
                fetch("/api/console/ai-canary", { cache: "no-store" }).then(r => r.ok ? r.json() : null).catch(() => null),
                fetch("/api/console/deception-watchlist", { cache: "no-store" }).then(r => r.ok ? r.json() : null).catch(() => null),
                fetch("/api/console/highpass-prod", { cache: "no-store" }).then(r => r.ok ? r.json() : null).catch(() => null),
            ]);
            if (canRes) lastCanaryData = canRes;
            if (wlRes) lastWatchlistData = wlRes;
            if (hpRes) lastHighpassData = hpRes;
            renderTacticalStrip(lastCollectionData, lastCanaryData, lastWatchlistData, lastHighpassData);
        } catch (_) {
            renderTacticalStrip(lastCollectionData, lastCanaryData, lastWatchlistData, lastHighpassData);
        }
    }

    globalThis.__aegisSyncTacticalHub = function syncTacticalHub(collectionPayload) {
        if (collectionPayload && typeof collectionPayload === "object") {
            lastCollectionData = collectionPayload;
        }
        renderTacticalStrip(lastCollectionData, lastCanaryData, lastWatchlistData, lastHighpassData);
        refreshAuxiliaryFeeds();
    };

    function init() {
        let saved = "daylight";
        try { saved = localStorage.getItem(STORAGE_KEY) || "daylight"; } catch (_) {}
        applyTheme(saved);
        const toggle = document.getElementById("theme-mode-toggle");
        if (toggle) {
            toggle.addEventListener("click", () => {
                const current = document.documentElement.getAttribute("data-theme") || "daylight";
                applyTheme(current === "daylight" ? "midnight" : "daylight");
            });
        }
        renderTacticalStrip(lastCollectionData, lastCanaryData, lastWatchlistData, lastHighpassData);
        setTimeout(refreshAuxiliaryFeeds, 800);
        setInterval(() => {
            if (!document.hidden) refreshAuxiliaryFeeds();
        }, 15000);
    }

    if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", init, { once: true });
    } else {
        init();
    }
})();
