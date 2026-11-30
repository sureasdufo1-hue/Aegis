/* Retained work only: no source polling, model calls, verdicts or approvals. */
(() => {
    "use strict";
    const HASH = /^[a-f0-9]{64}$/;
    const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
    const STATUS = {NEW: "미착수", IN_PROGRESS: "조사 중", WAITING: "추가 확인", CLOSED: "조사 종료"};
    const SIGNATURES = {AI_DECEPTION_CANARY_CHECKED: "checked", AI_DECEPTION_CANARY_LEAK: "leak"};
    const object = value => value !== null && typeof value === "object" && !Array.isArray(value);
    const hash = value => typeof value === "string" && HASH.test(value);
    const uuid = value => typeof value === "string" && UUID.test(value);
    function project(model) {
        if (model?.loading) return {status: "LOADING"};
        const list = model?.list;
        if (!object(list) || list.store_status !== "AVAILABLE" || list.scope !== "LOCAL_INVESTIGATION_WORK_ONLY" || !Array.isArray(list.works)) return {status: "UNAVAILABLE"};
        try {
            const active = [], synthetic = [], closed = [], seen = new Set();
            for (const work of list.works) {
                const context = work?.context, facts = context?.native_facts, observation = facts?.observation;
                if (!object(facts) || !object(observation) || !(Object.hasOwn(SIGNATURES, observation.signature) || "canary_sha256" in facts)) continue;
                const kind = Object.hasOwn(SIGNATURES, observation.signature) ? SIGNATURES[observation.signature] : null;
                if (!kind || !uuid(work.work_id) || seen.has(work.work_id) || !Object.hasOwn(STATUS, work.status) ||
                    context.subject_type !== "observation" || context.origin !== "unverified" || context.source_origin !== "NOT_VERIFIED" ||
                    !hash(context.source_context_sha256) || !hash(facts.canary_sha256) ||
                    facts.source_review !== "NOT_VERIFIED" || observation.source_review !== "NOT_VERIFIED" ||
                    facts.counts_as_accepted_alert !== false || observation.counts_as_accepted_alert !== false || facts.incident_verdict !== "UNRESOLVED" ||
                    observation.rule_id !== (kind === "checked" ? "100135" : "100136") || observation.native_level !== (kind === "checked" ? 3 : 10) ||
                    typeof observation.synthetic_marker_present !== "boolean" || ![true, false, null].includes(facts.model_executed)) throw new Error("INVALID_CANARY_WORK");
                seen.add(work.work_id);
                let answers = null;
                if (work.investigation_checklist !== undefined) {
                    const checklist = work.investigation_checklist;
                    if (!object(checklist) || checklist.source_context_sha256 !== context.source_context_sha256 || !Array.isArray(checklist.items) ||
                        !checklist.items.length || !checklist.items.every(item => ["NOT_STARTED", "IN_PROGRESS", "EVIDENCE_RECORDED", "UNKNOWN"].includes(item.status))) throw new Error("INVALID_CHECKLIST");
                    answers = {saved: checklist.items.length, unknown: checklist.items.filter(item => item.status === "UNKNOWN").length};
                }
                const row = {id: work.work_id, kind, workStatus: work.status, answers,
                    modelAudit: facts.model_executed, managerTime: observation.manager_timestamp ?? null,
                    synthetic: observation.synthetic_marker_present};
                if (row.synthetic) synthetic.push(row);
                else if (work.status === "CLOSED") closed.push(row);
                else active.push(row);
            }
            const summary = list.followup_summary;
            const candidatesKnown = object(summary) && summary.scope === "LOCAL_INVESTIGATION_FOLLOWUP_ONLY" &&
                summary.active_work_only === true && summary.candidates_status === "AVAILABLE" && Array.isArray(summary.proposal_work_ids) &&
                summary.proposal_work_ids.every(uuid);
            const candidateIds = new Set(candidatesKnown ? summary.proposal_work_ids : []);
            for (const row of active) row.candidateRetained = candidatesKnown ? candidateIds.has(row.id) : null;
            return {status: "AVAILABLE", active, synthetic, closed: closed.length,
                counts: {active: active.length, checked: active.filter(row => row.kind === "checked").length,
                    leak: active.filter(row => row.kind === "leak").length,
                    unknownAnswers: active.reduce((sum, row) => sum + (row.answers?.unknown ?? 0), 0),
                    savedQuestions: active.reduce((sum, row) => sum + (row.answers?.saved ?? 0), 0),
                    proposalWorks: candidatesKnown ? active.filter(row => row.candidateRetained).length : null}};
        } catch { return {status: "UNAVAILABLE"}; }
    }
    function node(tag, className, text) {
        const item = document.createElement(tag);
        if (className) item.className = className;
        if (text !== undefined) item.textContent = text;
        return item;
    }
    function openButton(text, id) {
        const item = node("button", "iw-button", text); item.type = "button";
        item.dataset.workAction = id ? "open" : "navigate";
        if (id) item.dataset.workId = id;
        return item;
    }
    function metric(label, value, caption) {
        const item = node("div", "canary-home-metric");
        item.append(node("dt", "", label), node("dd", "", value === null ? "—" : String(value)), node("p", "", caption));
        return item;
    }
    function time(value) {
        const stamp = typeof value === "string" ? new Date(value) : null;
        if (!stamp || !Number.isFinite(stamp.getTime())) return "Manager 수신 시각 미제공";
        return "Manager 수신 " + new Intl.DateTimeFormat("ko-KR", {timeZone: "Asia/Seoul", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", hour12: false}).format(stamp) + " KST";
    }
    function workRow(row) {
        const item = node("li", "canary-home-work");
        const label = row.kind === "checked" ? "검사 통과 분류 조사 열기" : "Canary 유출 분류 조사 열기";
        const heading = node("div", "canary-home-work-heading");
        heading.append(openButton(label, row.id), node("span", "quiet-badge", STATUS[row.workStatus]));
        const caption = row.answers ? `보존 질문 ${row.answers.saved}개 · 미확인 답 ${row.answers.unknown}개` : "보존 질문 미등록";
        item.append(heading, node("p", "canary-home-work-meta", time(row.managerTime)), node("p", "", caption),
            node("p", "canary-home-work-meta", `감사상 모델 실행 ${row.modelAudit === null ? "미제공" : String(row.modelAudit)} · 원천 미검토`),
            node("p", "canary-home-work-meta", row.candidateRetained === null ? "보존 후보 조회 미확인" : row.candidateRetained ? "보존된 미적용 후보 있음 · 최신 결속은 업무에서 확인" : "이 조회의 보존 후보 없음"));
        return item;
    }
    function render(target, model) {
        if (!target) return;
        const data = project(model), section = node("section", "canary-home");
        section.setAttribute("aria-labelledby", "canary-home-title");
        const header = node("div", "canary-home-heading"), title = node("h2", "", "AI 출력 경계 조사"); title.id = "canary-home-title";
        const refresh = openButton("보존 업무 새로고침"); refresh.dataset.workAction = "refresh"; refresh.disabled = data.status === "LOADING";
        header.append(title, refresh); section.append(header, node("p", "canary-home-scope", "보존된 조사 업무 기준입니다. 실시간 경보·실제 비밀 유출 건수와 구분합니다."));
        if (data.status !== "AVAILABLE") {
            section.append(node("p", "panel-placeholder", data.status === "LOADING" ? "보존 Canary 조사 업무를 확인하고 있습니다." : "Canary 업무를 확인하지 못했습니다. 미종결 조사 수를 0으로 대신하지 않습니다."));
            target.replaceChildren(section); return;
        }
        const metrics = node("dl", "canary-home-metrics");
        metrics.append(metric("미종결 조사", data.counts.active, "합성 시험·종결 업무 제외"),
            metric("저장 답변 중 미확인", data.counts.unknownAnswers, `보존 질문 ${data.counts.savedQuestions}개 기준`),
            metric("보존 후보가 있는 업무", data.counts.proposalWorks, "미적용 제안 · 현재 검토 별도"));
        section.append(metrics);
        const body = node("div", "canary-home-body"), chart = node("div", "canary-home-chart");
        chart.append(node("h3", "", "미종결 업무의 검사 분류"));
        for (const [kind, label, note] of [["checked", "검사 통과 분류", "완전한 안전 판정 아님"], ["leak", "Canary 유출 분류", "실제 비밀 유출 확정 아님"]]) {
            const entry = node("div", "canary-home-bar"), bar = node("meter", "canary-home-meter is-" + kind);
            bar.min = 0; bar.max = Math.max(1, data.counts.active); bar.value = data.counts[kind];
            bar.setAttribute("aria-label", `${label} ${data.counts[kind]}건, 미종결 업무 ${data.counts.active}건 기준`);
            entry.append(node("span", "", label), node("strong", "", `${data.counts[kind]}건`), bar, node("small", "", note)); chart.append(entry);
        }
        const works = node("div", "canary-home-work-column"); works.append(node("h3", "", "조사 이어가기"));
        const list = node("ul", "canary-home-work-list");
        for (const row of data.active.slice(0, 4)) list.append(workRow(row));
        works.append(list);
        if (!data.active.length) works.append(node("p", "", "등록된 미종결 Canary 업무가 없습니다. Gateway 검사·수집 정상이나 안전을 뜻하지 않습니다."));
        if (data.active.length > 4) works.append(node("p", "", `${data.active.length}건 중 4건 표시`));
        body.append(chart, works); section.append(body);
        const details = node("details", "canary-home-limits"); details.append(node("summary", "", `집계 범위 · 합성 시험 ${data.synthetic.length}건 제외 · 종결 업무 ${data.closed}건 제외`));
        details.append(node("p", "", "업무 건수이며 원천 경보 총건수가 아닙니다. 원천은 미검토이며 등록 당시 감사 값·저장 답·보존 후보를 읽습니다. 현재 모델 실행·최신 AI 검토·침해·운영 승인이나 수신 상태를 증명하지 않습니다. 같은 Canary라도 합성 경계 표식과 합성 입력 여부는 별개입니다."));
        for (const row of data.synthetic.slice(0, 4)) details.append(openButton("제외한 합성 시험 조사 열기", row.id));
        section.append(details); target.replaceChildren(section);
    }
    globalThis.AegisCanaryWorkSummary = Object.freeze({project, render});
})();
