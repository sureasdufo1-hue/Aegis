/* Read-only workbench projection. The caller owns validated reads and navigation. */
(() => {
    "use strict";

    const ASSET_ID = /^[a-z][a-z0-9-]{0,79}$/;
    const HASH = /^[a-f0-9]{64}$/;
    const MAX_ASSETS = 256;
    const MAX_SOURCE_ROWS = 512;
    const MAX_CASES = 512;
    const MAX_ITEMS = 64;
    const ORIGINS = Object.freeze({
        HISTORICAL_MEASURED: {label: "보존 실측", scope: "measured", className: "is-measured"},
        NOT_VERIFIED: {label: "미확인", scope: "unverified", className: "is-unverified"},
        SYNTHETIC: {label: "합성 자료", scope: "synthetic", className: "is-synthetic"},
        MIXED: {label: "여러 출처", scope: "all", className: "is-mixed"},
    });
    const SOURCE_STATES = new Set(["AVAILABLE", "UNAVAILABLE", "FILTERED"]);
    const PRODUCERS = new Set(["soc", "assessment", "patch"]);
    const AI_STATES = new Set(["NOT_REVIEWED", "ACCEPTED", "REJECTED", "NO_DRAFT", "UNAVAILABLE"]);
    const AI_LABELS = Object.freeze({
        NOT_REVIEWED: "AI 조사 초안 검토 대기", ACCEPTED: "AI 조사 초안 채택 기록",
        REJECTED: "AI 조사 초안 기각 기록", NO_DRAFT: "확인한 AI 초안 없음",
        UNAVAILABLE: "AI 검토 상태 확인 불가", UNKNOWN: "AI 검토 상태 미확인",
    });
    const object = value => value !== null && typeof value === "object" && !Array.isArray(value);
    const text = (value, maximum = 256) => typeof value === "string" && value.length > 0 && value.length <= maximum;
    const identity = value => typeof value === "string" && ASSET_ID.test(value);
    const count = value => Number.isSafeInteger(value) && value >= 0 && value <= MAX_ASSETS;
    const list = (value, maximum) => Array.isArray(value) && value.length <= maximum;
    const knownOrigin = value => typeof value === "string" && Object.hasOwn(ORIGINS, value);

    function sourceRows(asset) {
        if (!list(asset.source_status, MAX_SOURCE_ROWS)) return null;
        if (!asset.source_status.every(row => object(row) && PRODUCERS.has(row.producer) &&
                (row.source_asset_id === null || text(row.source_asset_id, 160)) &&
                SOURCE_STATES.has(row.status) && knownOrigin(row.origin))) return null;
        const identities = asset.source_status.map(row => `${row.producer}\u0000${row.source_asset_id}`);
        if (new Set(identities).size !== identities.length) return null;
        return asset.source_status;
    }

    function registeredAssets(overview) {
        if (!object(overview) || overview.origin_filter !== "all" || !list(overview.assets, MAX_ASSETS)) return null;
        const ids = new Set();
        const rows = [];
        for (const asset of overview.assets) {
            if (!object(asset) || !identity(asset.id) || ids.has(asset.id) || !text(asset.label) ||
                    !knownOrigin(asset.origin) || sourceRows(asset) === null) return null;
            ids.add(asset.id);
            const sources = asset.source_status.map(row => ({
                producer: row.producer, source_asset_id: row.source_asset_id, status: row.status, origin: row.origin,
            }));
            rows.push({id: asset.id, label: asset.label, origin: asset.origin, sources});
        }
        return rows;
    }

    function briefingStates(model, assetIds) {
        const rows = list(model.briefings, MAX_ASSETS) ? model.briefings : [];
        const states = new Map();
        const conflicts = new Set();
        for (const row of rows) {
            if (!object(row) || !identity(row.asset_id) || !assetIds.has(row.asset_id) || !AI_STATES.has(row.status) ||
                    (row.context_sha256 !== undefined && !(typeof row.context_sha256 === "string" && HASH.test(row.context_sha256)))) continue;
            if (states.has(row.asset_id) && states.get(row.asset_id) !== row.status) conflicts.add(row.asset_id);
            states.set(row.asset_id, row.status);
        }
        for (const id of conflicts) states.delete(id);
        return states;
    }

    function buildWorkItems(value = {}) {
        const model = object(value) ? value : {};
        const registered = registeredAssets(model.overview);
        const assets = registered || [];
        const states = briefingStates(model, new Set(assets.map(asset => asset.id)));
        const tasks = [];
        const sourceCounts = {measured: 0, unverified: 0, synthetic: 0, mixed: 0, unavailable: 0};
        const seenSources = new Set();
        const addAssetTask = (asset, kind, order, title, description, origin, actionLabel) => tasks.push({
            id: `${kind}:${asset.id}`, kind, order, title, description, asset_id: asset.id,
            asset_label: asset.label, origin, action_label: actionLabel,
        });
        for (const asset of assets) {
            const unavailable = asset.sources.filter(row => row.status === "UNAVAILABLE");
            const availableOrigins = new Set();
            for (const row of asset.sources) {
                const key = `${asset.id}\u0000${row.producer}\u0000${row.source_asset_id}`;
                if (!seenSources.has(key)) {
                    seenSources.add(key);
                    if (row.status === "UNAVAILABLE") sourceCounts.unavailable += 1;
                    else if (row.status === "AVAILABLE") {
                        const scope = ORIGINS[row.origin].scope;
                        sourceCounts[scope === "all" ? "mixed" : scope] += 1;
                    }
                }
                if (row.status !== "UNAVAILABLE") availableOrigins.add(row.origin);
            }
            if (unavailable.length) addAssetTask(asset, "SOURCE_UNAVAILABLE", 10, "자료를 읽지 못한 출처 확인",
                `${asset.label}의 연결 자료 ${unavailable.length}개를 확인하지 못했습니다. 자산에서 출처 상태를 살펴보세요.`,
                "all", "출처 상태 보기");
            if (availableOrigins.has("NOT_VERIFIED")) addAssetTask(asset, "UNVERIFIED_SOURCE", 50, "미확인 출처의 범위 살펴보기",
                `${asset.label}에 미확인 자료가 있습니다. 보존 실측과 구분해 원천과 연결 근거를 확인하세요.`,
                "unverified", "미확인 자료 보기");
            if (availableOrigins.has("SYNTHETIC")) addAssetTask(asset, "SYNTHETIC_SOURCE", 60, "합성 자료를 별도 범위에서 확인",
                `${asset.label}의 합성 자료입니다. 실측 조사 결과와 구분해 내용을 살펴보세요.`,
                "synthetic", "합성 자료 보기");
            const aiStatus = states.get(asset.id) || "UNKNOWN";
            asset.ai_status = aiStatus;
            if (aiStatus === "NOT_REVIEWED") addAssetTask(asset, "REVIEW_DRAFT", 30, "보존된 AI 조사 초안 검토",
                `${asset.label}의 미검토 초안이 확인됐습니다. 인용 근거와 질문을 살펴보고 검토 의견을 남기세요.`,
                "measured", "조사 초안 보기");
            if (aiStatus === "UNAVAILABLE") addAssetTask(asset, "AI_STATUS_UNAVAILABLE", 40, "AI 검토 상태 다시 확인할 자산",
                `${asset.label}의 검토 상태를 확인하지 못했습니다. 초안 유무는 미확인입니다.`,
                "measured", "자산 자료 보기");
        }
        const cases = object(model.snapshot) && list(model.snapshot.cases, MAX_CASES) ? model.snapshot.cases : null;
        const seenCases = new Set();
        for (const row of cases || []) {
            if (!object(row) || !identity(row.id) || seenCases.has(row.id) || !text(row.title) ||
                    row.origin !== "HISTORICAL_MEASURED" || row.verdict !== "UNRESOLVED") continue;
            seenCases.add(row.id);
            tasks.push({id: `UNRESOLVED_CASE:${row.id}`, kind: "UNRESOLVED_CASE", order: 20,
                title: "미판정 SOC 사례의 근거 확인", description: row.title,
                case_id: row.id, origin: "measured", action_label: "사례 조사 열기"});
        }
        tasks.sort((left, right) => left.order - right.order || left.id.localeCompare(right.id));
        const checked = count(model.aiChecked) ? model.aiChecked : null;
        const total = count(model.aiTotal) && (checked === null || checked <= model.aiTotal) ? model.aiTotal : null;
        const pending = [...states.values()].filter(status => status === "NOT_REVIEWED").length;
        const unavailableAI = [...states.values()].filter(status => status === "UNAVAILABLE").length;
        const certain = states.size - unavailableAI;
        const ai = {checked, total, pending_confirmed: certain > 0 ? pending : null, unavailable: unavailableAI,
            unknown: total === null ? null : Math.max(0, total - certain), loading: model.aiLoading === true,
            scope_complete: registered !== null && model.loading !== true && !model.error &&
                total !== null && checked === total && certain >= total && model.aiLoading !== true};
        return {items: tasks.slice(0, MAX_ITEMS), total: tasks.length, omitted: Math.max(0, tasks.length - MAX_ITEMS),
            assets, coverage: {overview_known: registered !== null, registered_assets: registered === null ? null : assets.length,
                sources: sourceCounts, case_scope_known: cases !== null}, ai,
            loading: model.loading === true, error: Boolean(model.error),
            current_label: text(model.currentLabel, 256) ? model.currentLabel : "현재 수집 상태는 아직 확인하지 않았습니다."};
    }

    function node(tag, className, content) {
        const element = document.createElement(tag);
        if (className) element.className = className;
        if (content !== undefined) element.textContent = String(content);
        return element;
    }
    function svgNode(tag, attributes = {}, content) {
        const element = document.createElementNS("http://www.w3.org/2000/svg", tag);
        for (const [key, value] of Object.entries(attributes)) element.setAttribute(key, String(value));
        if (content !== undefined) element.textContent = String(content);
        return element;
    }
    function badge(label, className = "") { return node("span", `ed-badge ${className}`.trim(), label); }
    function assetOrigin(asset) {
        const origins = new Set(asset.sources.filter(row => row.status !== "UNAVAILABLE").map(row => row.origin));
        return origins.has("HISTORICAL_MEASURED") ? "measured" : origins.has("NOT_VERIFIED") ? "unverified" : origins.has("SYNTHETIC") ? "synthetic" : "all";
    }
    function assetButton(assetId, origin, label, openAI = false) {
        const button = node("button", "ed-button", label);
        button.setAttribute("type", "button");
        button.setAttribute("data-workbench-asset-id", assetId);
        button.setAttribute("data-workbench-origin", origin);
        if (openAI) button.setAttribute("data-workbench-ai", "true");
        return button;
    }
    function taskButton(item) {
        if (item.asset_id) return assetButton(item.asset_id, item.origin, item.action_label,
            item.kind === "REVIEW_DRAFT" || item.kind === "AI_STATUS_UNAVAILABLE");
        const button = node("button", "ed-button", item.action_label);
        button.setAttribute("type", "button"); button.setAttribute("data-case-id", item.case_id);
        return button;
    }
    function aiDescription(ai) {
        if (ai.loading) return "AI 검토 상태를 확인하고 있습니다. 아직 확인하지 않은 자산은 미확인으로 남습니다.";
        if (ai.pending_confirmed > 0) return `확인한 초안 중 ${ai.pending_confirmed}건이 검토 대기입니다. AI 검토는 운영 조치 승인이 아닙니다.`;
        if (ai.scope_complete) return "확인한 자산의 검토 대기 초안은 없습니다. 원 판정과 출처는 별도로 확인할 수 있습니다.";
        return "AI 검토 상태는 아직 확인되지 않았습니다. 검토 대기가 없다고 확정하지 않습니다.";
    }
    const isTime = value => text(value, 64) && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:?\d{2})$/.test(value) && Number.isFinite(Date.parse(value));
    const sidNumber = value => typeof value === "string" && /^[1-9][0-9]*$/.test(value) ? Number(value) : value;
    const validSid = value => Number.isSafeInteger(sidNumber(value)) && sidNumber(value) > 0 && sidNumber(value) <= 4294967295;
    const recordCount = value => Number.isSafeInteger(value) && value >= 0 && value <= 1000000;
    const utc = value => isTime(value) ? new Date(value).toISOString().slice(0, 19).replace("T", " ") : "시각 미확인";

    function scopedAnalytics(model) {
        const data = object(model.analytics) ? model.analytics : {};
        const scope = data.scope === "historical" ? "historical" : "current";
        const rowValid = row => object(row) && text(row.id, 1024) && isTime(row.timestamp) &&
            text(row.engine, 64) && text(row.signature, 4096) && validSid(row.sid) &&
            (scope === "historical" ? row.origin === "HISTORICAL_MEASURED" && identity(row.case_id) :
                row.origin === "CURRENT_REVIEWED_SOURCE_COMMITMENT" && row.runtime_verified === false &&
                row.admission_basis === "EXACT_CALLER_REVIEWED_METADATA_AND_INDEPENDENT_SOURCE_COMMITMENT" &&
                row.engine === "Suricata" && isTime(row.manager_timestamp));
        const known = data.known === true && ["historical", "current"].includes(data.scope) &&
            (scope === "historical" || data.status === "QUERY_CONNECTED") &&
            list(data.alerts, scope === "historical" ? 1000 : 100) && data.alerts.every(rowValid) &&
            new Set(data.alerts.map(row => row.id)).size === data.alerts.length;
        const casesKnown = known && scope === "historical" && data.casesKnown !== false && list(data.cases, MAX_CASES) &&
            data.cases.every(row => object(row) && identity(row.id) && row.origin === "HISTORICAL_MEASURED" &&
                text(row.title) && isTime(row.observed_at) && recordCount(row.alert_count) && text(row.verdict, 64) &&
                (row.classification_verdict === null || text(row.classification_verdict, 64))) &&
            new Set(data.cases.map(row => row.id)).size === data.cases.length;
        return {scope, known, casesKnown, alerts: known ? data.alerts : [], cases: casesKnown ? data.cases : [],
            queryStart: isTime(data.queryStart) ? data.queryStart : null, queryEnd: isTime(data.queryEnd) ? data.queryEnd : null};
    }
    function currentLink(row) {
        const binding = row.investigation_binding;
        return row.investigation_available === true && identity(row.case_id) && row.source_ingest_mode === "ONLINE" &&
            object(binding) && Object.keys(binding).length === 8 && binding.basis === "EXACT_CURRENT_SOURCE_TO_REVERIFIED_RETAINED_CASE" &&
            binding.case_id === row.case_id && object(row.siem) && binding.index === row.siem.index &&
            binding.document_id === row.siem.document_id && HASH.test(binding.metadata_sha256) &&
            binding.raw_event_ref === row.raw_event_ref && HASH.test(binding.evidence_manifest_sha256) &&
            binding.evidence_manifest_sha256 === row.evidence_manifest_sha256 && isTime(binding.source_timestamp) &&
            Date.parse(binding.source_timestamp) === Date.parse(row.timestamp);
    }
    function table(headers, rows) {
        const wrap = node("div", "ed-table-wrap"), result = node("table", "ed-table");
        const head = node("thead"), headRow = node("tr"), body = node("tbody");
        for (const label of headers) { const cell = node("th", "", label); cell.setAttribute("scope", "col"); headRow.append(cell); }
        head.append(headRow);
        for (const values of rows) {
            const row = node("tr");
            for (const value of values) { const cell = node("td"); cell.append(typeof value === "object" ? value : node("span", "", value)); row.append(cell); }
            body.append(row);
        }
        result.append(head, body); wrap.append(result); return wrap;
    }
    function panel(title, caption, kind = "") {
        const result = node("section", `ed-panel ${kind}`.trim()), head = node("header", "ed-panel-header");
        head.append(node("h3", "", title));
        if (caption) head.append(node("p", "ed-caption", caption));
        result.append(head); return result;
    }
    function chartData(headers, rows) {
        const details = node("details", "ed-chart-data");
        details.append(node("summary", "", "집계표 보기"), table(headers, rows)); return details;
    }
    function chartSvg(width, height, title, description) {
        const result = svgNode("svg", {class: "ed-svg ed-chart-svg", viewBox: `0 0 ${width} ${height}`, role: "img",
            "aria-label": `${title}. ${description}`, fill: "none", stroke: "none"});
        result.append(svgNode("title", {}, title), svgNode("desc", {}, description)); return result;
    }
    function chartText(x, y, value, className = "ed-axis-label", anchor = "middle") {
        return svgNode("text", {x, y, class: className, fill: "#A9B6CA", stroke: "none", "text-anchor": anchor, "font-size": 11}, value);
    }
    function dailyChart(analytics) {
        const result = panel("관측일별 선택 경보", "원천 관측 시각 · UTC", "ed-chart-panel");
        result.setAttribute("data-ed-chart", "daily");
        if (!analytics.known) { result.append(node("p", "ed-chart-empty", "선택 범위의 경보 자료는 미확인입니다.")); return result; }
        const grouped = new Map();
        for (const row of analytics.alerts) { const day = new Date(row.timestamp).toISOString().slice(0, 10); grouped.set(day, (grouped.get(day) || 0) + 1); }
        const rows = [...grouped].sort(([a], [b]) => a.localeCompare(b)), shown = rows.slice(-12);
        if (!rows.length) result.append(node("p", "ed-chart-empty", "확인된 선택 범위의 표시 경보가 0건입니다."));
        else {
            const max = Math.max(...shown.map(([, amount]) => amount)), step = Math.max(1, Math.ceil(max / 5));
            const axisMax = Math.ceil(max / step) * step, ticks = axisMax / step, svg = chartSvg(360, 210, "관측일별 선택 경보",
                shown.map(([day, amount]) => `${day} ${amount}건`).join(", "));
            for (let tick = 0; tick <= ticks; tick += 1) {
                const y = 172 - tick / ticks * 144;
                svg.append(svgNode("line", {x1: 30, y1: y, x2: 348, y2: y, class: "ed-chart-gridline", stroke: "#354158", "stroke-width": 1}),
                    chartText(22, y + 4, tick * step, "ed-axis-label", "end"));
            }
            const slot = 304 / shown.length;
            shown.forEach(([day, amount], index) => {
                const height = amount / axisMax * 144, x = 38 + index * slot + slot * 0.23, width = Math.min(66, slot * 0.54);
                svg.append(svgNode("rect", {x, y: 172 - height, width, height, rx: 3, class: "ed-chart-bar", fill: "#4C8DFF", stroke: "none", "data-day": day, "data-value": amount}),
                    chartText(x + width / 2, 164 - height, amount, "ed-chart-value"), chartText(x + width / 2, 194, day.slice(5)));
            });
            result.append(svg);
        }
        result.append(node("p", "ed-chart-note", `선택 경보 ${analytics.alerts.length}건 · 기록이 있는 ${rows.length}일. 제공되지 않은 날짜를 0건으로 채우지 않습니다.${rows.length > shown.length ? ` 도표는 최근 관측일 ${shown.length}개를 표시합니다.` : ""}`),
            chartData(["관측일 · UTC", "선택 경보"], rows.map(([day, amount]) => [day, `${amount}건`])));
        return result;
    }
    function ruleChart(analytics) {
        const result = panel("규칙별 선택 경보", "SID·원천 서명 기준 · 공격 성공이나 위험도 분류가 아닙니다.", "ed-chart-panel");
        result.setAttribute("data-ed-chart", "rules");
        if (!analytics.known) { result.append(node("p", "ed-chart-empty", "선택 범위의 경보 자료는 미확인입니다.")); return result; }
        const grouped = new Map();
        for (const row of analytics.alerts) {
            const key = JSON.stringify([String(sidNumber(row.sid)), row.signature]);
            const record = grouped.get(key) || {sid: String(sidNumber(row.sid)), signature: row.signature, amount: 0}; record.amount += 1; grouped.set(key, record);
        }
        const rows = [...grouped.values()].sort((a, b) => b.amount - a.amount || a.sid.localeCompare(b.sid) || a.signature.localeCompare(b.signature));
        const plot = node("div", "ed-rule-bars");
        for (const row of rows.slice(0, 5)) {
            const line = node("div", "ed-rule-row"), head = node("div", "ed-rule-head");
            line.setAttribute("data-sid", row.sid); line.setAttribute("data-value", row.amount);
            head.append(node("strong", "", `SID ${row.sid}`), node("span", "", `${row.amount}건`));
            const track = node("div", "ed-rule-track"), fill = svgNode("svg", {class: "ed-rule-fill ed-rule-bar-svg", viewBox: "0 0 100 6", width: "100%", height: 6, preserveAspectRatio: "none", "aria-hidden": "true", stroke: "none"});
            fill.append(svgNode("rect", {x: 0, y: 0, width: row.amount / analytics.alerts.length * 100, height: 6, fill: "#4C8DFF", stroke: "none"})); track.append(fill);
            line.append(head, node("p", "ed-rule-label", row.signature), track); plot.append(line);
        }
        result.append(rows.length ? plot : node("p", "ed-chart-empty", "확인된 선택 범위의 표시 경보가 0건입니다."),
            node("p", "ed-chart-note", `막대는 선택 경보 ${analytics.alerts.length}건 안의 비중입니다.${rows.length > 5 ? " 도표는 상위 5개 규칙을 표시합니다." : ""}`),
            chartData(["SID · 원천 서명", "선택 경보"], rows.map(row => [`SID ${row.sid} · ${row.signature}`, `${row.amount}건`])));
        return result;
    }
    function originChart(view) {
        const result = panel("등록 자산 출처", "자산 등록부 기준 · 현재/보존 경보 범위와 별도", "ed-chart-panel");
        result.setAttribute("data-ed-chart", "origins");
        if (!view.coverage.overview_known) { result.append(node("p", "ed-chart-empty", "등록 자료의 범위는 미확인입니다.")); return result; }
        const colors = {HISTORICAL_MEASURED: "#4C8DFF", NOT_VERIFIED: "#D4AF69", SYNTHETIC: "#A78BFA", MIXED: "#8B9BB4"};
        const rows = Object.keys(ORIGINS).map(origin => ({origin, amount: view.assets.filter(asset => asset.origin === origin).length})).filter(row => row.amount > 0);
        const total = view.assets.length, svg = chartSvg(240, 200, "등록 자산 출처", rows.map(row => `${ORIGINS[row.origin].label} ${row.amount}개`).join(", ") || "등록 자산 0개");
        const length = 2 * Math.PI * 65; let offset = 0;
        svg.append(svgNode("circle", {cx: 120, cy: 95, r: 65, class: "ed-donut-track", fill: "none", stroke: "#354158", "stroke-width": 18}));
        for (const row of rows) {
            const part = row.amount / total * length;
            svg.append(svgNode("circle", {cx: 120, cy: 95, r: 65, class: `ed-donut-segment ${ORIGINS[row.origin].className}`, fill: "none", stroke: colors[row.origin], "stroke-width": 18,
                "stroke-dasharray": `${part} ${length - part}`, "stroke-dashoffset": -offset, transform: "rotate(-90 120 95)", "data-origin": row.origin, "data-value": row.amount})); offset += part;
        }
        svg.append(chartText(120, 96, total, "ed-donut-total"), chartText(120, 119, "등록 자산", "ed-donut-label"));
        const legend = node("ul", "ed-chart-legend");
        for (const row of rows) { const line = node("li", `ed-legend-item ${ORIGINS[row.origin].className}`); line.append(node("span", "", ORIGINS[row.origin].label), node("strong", "", `${row.amount}개`)); legend.append(line); }
        result.append(svg, legend, node("p", "ed-chart-note", "자료 기원 구성입니다. 감염·위험도·수집 건강 상태를 뜻하지 않습니다."),
            chartData(["자산 자료 출처", "등록 자산"], rows.map(row => [ORIGINS[row.origin].label, `${row.amount}개`]))); return result;
    }
    function assetRecords(original, asset) {
        if (!asset.sources.length || asset.sources.some(row => row.status !== "AVAILABLE")) return "결과 건수 미확인";
        const counts = original && object(original.counts) ? original.counts : {};
        const fields = [["soc_cases", "SOC 사례"], ["vulnerability_findings", "취약점 기록"], ["response_cases", "대응 사례"], ["product_assessments", "제품 관측"]];
        const known = fields.filter(([key]) => recordCount(counts[key]));
        const positive = known.filter(([key]) => counts[key] > 0);
        if (positive.length) return positive.map(([key, label]) => `${label} ${counts[key]}`).join(" · ");
        return known.length === fields.length && asset.sources.length > 0 && asset.sources.every(row => row.status === "AVAILABLE") ? "조회한 범위의 결과 0건" : "결과 건수 미확인";
    }
    function renderWorkbench(target, value = {}) {
        const model = object(value) ? value : {}, view = buildWorkItems(model);
        if (!target || typeof target.replaceChildren !== "function") return view;
        const analytics = scopedAnalytics(model), historical = analytics.scope === "historical";
        const dashboard = node("section", "enterprise-dashboard ed-shell"); dashboard.setAttribute("aria-labelledby", "workbench-heading");
        const heading = node("header", "ed-heading"), title = node("h2", "ed-title", "선택 자료 현황"); title.setAttribute("id", "workbench-heading");
        heading.append(title, node("p", "ed-scope-label", historical ? "보존·선별된 과거 실측" : "현재 읽기 조회"));
        const note = node("p", "ed-subtitle", historical ? "보존된 선택 기록의 분포입니다. 관측창 전체 경보 수나 실시간 탐지 현황이 아닙니다." : "현재 읽기 조회의 검증된 표시 범위입니다. 미확인·만료 자료는 과거 값으로 대체하지 않습니다.");
        dashboard.append(heading, note);
        if (analytics.queryStart && analytics.queryEnd) dashboard.append(node("p", "ed-range", `자료 시각 범위 · UTC ${utc(analytics.queryStart)} ~ ${utc(analytics.queryEnd)}`));
        if (view.error) dashboard.append(node("p", "ed-notice is-error", "일부 자료를 불러오지 못했습니다. 자산의 출처 상태와 확인 범위를 살펴보세요."));
        const metrics = node("div", "ed-metrics");
        const certain = view.assets.filter(asset => asset.ai_status !== "UNKNOWN" && asset.ai_status !== "UNAVAILABLE").length;
        const assetOrigins = Object.keys(ORIGINS).map(origin => [ORIGINS[origin].label, view.assets.filter(asset => asset.origin === origin).length]);
        const metricRows = [
            ["cases", historical ? "보존 SOC 사례" : "연결된 SOC 사례", analytics.casesKnown ? analytics.cases.length : "--", analytics.casesKnown ? "명시 검토·보존된 선택 사례" : "선택 범위의 사례 수 미확인"],
            ["alerts", "선택 원천 경보", analytics.known ? analytics.alerts.length : "--", analytics.known ? "전달된 선택 경보만 집계" : "현재 표시 경보 수 미확인"],
            ["assets", "등록 자산", view.coverage.overview_known ? view.assets.length : "--", view.coverage.overview_known ? assetOrigins.filter(([, amount]) => amount).map(([label, amount]) => `${label} ${amount}`).join(" · ") || "등록 자산 없음" : "등록 자료 범위 미확인"],
            ["ai", "AI 상태 확인", view.coverage.overview_known && (certain > 0 || view.ai.scope_complete) ? certain : "--", view.ai.checked !== null && view.ai.total !== null ? `AI 검토 상태 ${view.ai.checked}/${view.ai.total}자산 확인` : "아직 읽지 않은 상태는 미확인"],
        ];
        for (const [key, label, amount, caption] of metricRows) {
            const metric = node("article", "ed-metric"); metric.setAttribute("data-ed-metric", key);
            metric.append(node("h3", "ed-metric-label", label), node("p", "ed-metric-value", amount), node("p", "ed-metric-note", caption)); metrics.append(metric);
        }
        const charts = node("div", "ed-chart-grid"); charts.append(dailyChart(analytics), ruleChart(analytics), originChart(view)); dashboard.append(metrics, charts);
        const layout = node("div", "ed-workspace-grid"), main = node("div", "ed-main-stack"), rail = node("aside", "ed-intelligence");
        const search = text(model.search, 256) ? model.search : "", query = search.trim().toLocaleLowerCase();
        const matches = textValue => !query || textValue.toLocaleLowerCase().includes(query);
        const casesPanel = panel(historical ? "보존 SOC 사례" : "현재 조회 표시 경보", historical ? "사건 판정과 탐지 분류 검토를 구분합니다." : "독립 원천 근거가 확인된 현재 표시 경보입니다.");
        casesPanel.setAttribute("data-ed-panel", "records");
        const searchBox = node("input", "ed-search"); searchBox.setAttribute("type", "search"); searchBox.setAttribute("id", "enterprise-dashboard-search");
        searchBox.setAttribute("data-dashboard-search", "true"); searchBox.setAttribute("aria-label", "사례·규칙·자산 검색"); searchBox.setAttribute("placeholder", "사례·규칙·자산 검색"); searchBox.setAttribute("value", search);
        casesPanel.children[0].append(searchBox);
        if (historical && analytics.casesKnown) {
            const rows = [...analytics.cases].sort((a, b) => Date.parse(b.observed_at) - Date.parse(a.observed_at)).filter(row => matches(`${row.id} ${row.title} ${analytics.alerts.filter(alert => alert.case_id === row.id).map(alert => `${alert.sid} ${alert.signature}`).join(" ")}`));
            casesPanel.append(node("p", "ed-filter-count", `선택 사례 ${analytics.cases.length}건 중 ${rows.length}건 표시`), table(["관측 시각 · UTC", "사례", "사건 판정", "분류 검토", "선택 경보"], rows.map(row => {
                const action = node("button", "ed-button ed-case-link", row.title); action.setAttribute("type", "button"); action.setAttribute("data-case-id", row.id);
                const label = node("div", "ed-record-label"); label.append(action, node("span", "ed-record-id", row.id));
                return [utc(row.observed_at), label, row.verdict, row.classification_verdict || "미확인", row.alert_count];
            })));
            if (!rows.length) casesPanel.append(node("p", "ed-empty", query ? "검색 조건에 맞는 사례가 없습니다." : "확인한 선택 사례가 0건입니다."));
        } else if (!historical && analytics.known) {
            const rows = analytics.alerts.filter(row => matches(`${row.id} ${row.case_id || ""} ${row.signature} ${row.sid}`));
            casesPanel.append(node("p", "ed-filter-count", `선택 경보 ${analytics.alerts.length}건 중 ${rows.length}건 표시`), table(["원천 시각 · UTC", "원천 서명", "엔진 · SID", "조사 연결"], rows.map(row => {
                let label = node("span", "", row.signature); const linked = currentLink(row);
                if (linked) { label = node("button", "ed-button ed-case-link", row.signature); label.setAttribute("type", "button"); label.setAttribute("data-current-alert-id", row.id); }
                return [utc(row.timestamp), label, `${row.engine} · ${row.sid}`, linked ? "같은 경보의 보존 조사" : "보존 조사 기록 미연결"];
            })));
            if (!rows.length) casesPanel.append(node("p", "ed-empty", query ? "검색 조건에 맞는 경보가 없습니다." : "확인된 선택 범위의 표시 경보가 0건입니다."));
        } else casesPanel.append(node("p", "ed-empty", "선택 범위의 조사 자료는 미확인입니다. 확인되지 않은 건수를 0으로 표시하지 않습니다."));
        main.append(casesPanel);
        const metadata = new Map(); if (view.coverage.overview_known) for (const asset of model.overview.assets) metadata.set(asset.id, asset);
        const assetsPanel = panel("등록 자산", "각 자산의 자료 출처와 실제 제공된 기록 · 경보 관측 범위와 별도");
        assetsPanel.setAttribute("data-ed-panel", "assets");
        const assetRows = view.assets.filter(asset => matches(`${asset.id} ${asset.label} ${asset.origin} ${ORIGINS[asset.origin].label}`));
        if (view.coverage.overview_known) {
            assetsPanel.append(node("p", "ed-filter-count", `등록 자산 ${view.assets.length}개 중 ${assetRows.length}개 표시`), table(["자산", "자료 출처", "제공된 기록", "AI 조사 상태"], assetRows.map(asset => {
                const label = node("div", "ed-record-label"); label.append(assetButton(asset.id, assetOrigin(asset), asset.label), node("span", "ed-record-id", asset.id));
                const origin = node("div", "ed-source-summary"); origin.append(badge(ORIGINS[asset.origin].label, ORIGINS[asset.origin].className), node("span", "ed-caption", asset.sources.some(row => row.status === "UNAVAILABLE") ? "읽지 못한 출처 있음" : `등록 출처 ${asset.sources.length}개`));
                return [label, origin, assetRecords(metadata.get(asset.id), asset), ["ACCEPTED", "REJECTED", "NOT_REVIEWED"].includes(asset.ai_status) ? assetButton(asset.id, "measured", AI_LABELS[asset.ai_status], true) : AI_LABELS[asset.ai_status]];
            })));
            if (!assetRows.length) assetsPanel.append(node("p", "ed-empty", query ? "검색 조건에 맞는 자산이 없습니다." : "등록된 자산이 없습니다."));
        } else assetsPanel.append(node("p", "ed-empty", view.loading ? "등록 자료를 확인하고 있습니다." : "등록 자료의 범위는 미확인입니다."));
        main.append(assetsPanel);
        const tasks = panel("다음 조사 항목", "확인된 출처·사례·초안 상태에 근거합니다.");
        tasks.setAttribute("data-ed-panel", "tasks");
        if (view.items.length) {
            const items = node("ul", "ed-task-list");
            for (const item of view.items) {
                const line = node("li", "ed-task"); line.setAttribute("data-workbench-task-id", item.id);
                line.append(node("h4", "ed-task-title", item.title), node("p", "ed-task-description", item.description));
                const action = taskButton(item); if (item === view.items[0]) action.setAttribute("data-workbench-primary", "true"); line.append(action); items.append(line);
            }
            tasks.append(items); if (view.omitted) tasks.append(node("p", "ed-caption", `확인된 ${view.total}개 중 ${view.items.length}개를 표시합니다. 나머지 ${view.omitted}개는 자산과 사례 화면에서 확인하세요.`));
        } else tasks.append(node("p", "ed-empty", view.loading ? "조사 자료를 확인하고 있습니다." : "확인한 자료에서 표시할 조사 항목이 없습니다."));
        const aiPanel = panel("AI 검토와 확인 범위", view.current_label); aiPanel.setAttribute("data-ed-panel", "ai");
        aiPanel.append(node("p", "ed-ai-status", aiDescription(view.ai)), node("p", "ed-authority-note", "AI 초안의 채택·기각은 로컬 조사 의견입니다. 원 판정이나 패치 운영 승인을 바꾸지 않습니다."));
        rail.append(tasks, aiPanel); layout.append(main, rail); dashboard.append(layout); target.replaceChildren(dashboard); return view;
    }

    globalThis.AegisWorkspace = Object.freeze({buildWorkItems, renderWorkbench});
})();
