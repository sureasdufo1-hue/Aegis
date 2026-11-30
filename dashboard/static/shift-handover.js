"use strict";
(() => {
    const root = document.getElementById("handover-root"), load = document.getElementById("handover-load");
    if (!root || !load) return;
    const toggle = document.getElementById("handover-synthetic"), download = document.getElementById("handover-download");
    let snapshot = null;
    const labels = {NEW: "미착수", IN_PROGRESS: "조사 중", WAITING: "대기", CLOSED: "업무 종결",
        NOT_STARTED: "미착수", UNKNOWN: "미확인", EVIDENCE_RECORDED: "근거 기록 · 검증 별도"};
    function node(tag, text, className) {
        const item = document.createElement(tag); item.textContent = text;
        if (className) item.className = className; return item;
    }
    function invalidate() {
        snapshot = null; download.disabled = true;
        root.replaceChildren(node("p", "선택 범위가 바뀌었습니다. 교대 요약을 다시 조회하세요.", "panel-placeholder"));
    }
    toggle.addEventListener("change", invalidate);
    load.addEventListener("click", async () => {
        snapshot = null; download.disabled = true; load.disabled = true; toggle.disabled = true;
        root.setAttribute("aria-busy", "true"); root.replaceChildren(node("p", "저장된 업무를 읽는 중입니다.", "panel-placeholder"));
        const controller = new AbortController(), timer = setTimeout(() => controller.abort(), 15000);
        try {
            const response = await fetch(`/api/console/investigation-work/handover?include_synthetic=${toggle.checked}`, {
                headers: {Accept: "application/json"}, cache: "no-store", credentials: "same-origin",
                redirect: "error", signal: controller.signal});
            if (!response.ok) throw new Error("unavailable");
            const data = await response.json();
            if (data.scope !== "STORED_WORK_HANDOVER_ONLY" || data.source_binding_status !== "NOT_CHECKED" ||
                data.writable !== false || data.model_calls !== 0 || data.actions_created !== 0 ||
                data.include_synthetic !== toggle.checked || !Array.isArray(data.works) || data.works.length > 50 ||
                !/^[a-f0-9]{64}$/.test(data.report_sha256) || typeof data.report_markdown !== "string") throw new Error("invalid");
            root.replaceChildren(node("p", data.notice, "method-note"));
            root.append(node("p", `조회 ${new Date(data.generated_at_utc).toLocaleString("ko-KR", {timeZone: "Asia/Seoul", hour12: false})} KST · 저장 업무 ${data.counts.total} · 미종결 ${data.counts.open} · 대기 ${data.counts.waiting} · 미배정 ${data.counts.unassigned}`));
            root.append(node("p", `다음 작업 미기록 ${data.counts.next_action_missing} · 질문 묶음 미등록 ${data.counts.questions_not_recorded} · 업무 종결은 조치 완료를 뜻하지 않습니다.`, "source-history"));
            if (data.truncated) root.append(node("p", `미종결 ${data.counts.open}건 중 ${data.displayed}건만 표시합니다.`, "source-history"));
            if (!data.works.length) root.append(node("p", "선택한 저장 범위에 미종결 업무가 없습니다. 현재 경보 0건은 아닙니다.", "panel-placeholder"));
            for (const work of data.works) {
                if (!/^[a-f0-9-]{36}$/.test(work.work_id)) throw new Error("invalid");
                const origin = {NOT_VERIFIED: "미확인", HISTORICAL_MEASURED: "보존 실측", LIVE_MEASURED: "실측 선언 · 현재 확인 별도", SYNTHETIC: "합성"}[work.source_origin] || work.source_origin;
                const card = node("details", "", "method-note");
                card.append(node("summary", `${work.title} · ${origin} · ${labels[work.status] || work.status} · ${work.assignee || "미배정"}`));
                card.append(node("h3", work.title), node("p", `${labels[work.status] || work.status} · ${work.source_origin} · 개정 ${work.revision} · 담당 ${work.assignee || "미배정"}`));
                card.append(node("p", `기록 당시 권고 ${work.recorded_priority.level} · 원천 현재 일치 미확인`, "source-history"));
                for (const reason of work.recorded_priority.reasons) card.append(node("p", reason.text));
                card.append(node("p", `다음 작업: ${work.next_action || "미기록"}`));
                if (!work.questions_recorded) card.append(node("p", "질문 묶음 미등록 · 미확인 질문 0건으로 해석하지 않습니다.", "source-history"));
                const list = node("ul", "");
                for (const q of work.questions) list.append(node("li", `${labels[q.status] || q.status}: ${q.question}`));
                card.append(list);
                const open = node("button", "조사·개선 인계 열기", "iw-button");
                open.type = "button"; open.dataset.workAction = "open"; open.dataset.workId = work.work_id;
                card.append(open); root.append(card);
            }
            const fingerprint = node("p", `보고서 SHA-256: ${data.report_sha256}`, "source-history");
            fingerprint.id = "handover-report-sha"; root.append(fingerprint);
            // Download the exact report from this response, never a second query.
            snapshot = data; download.disabled = false;
        } catch {
            snapshot = null; download.disabled = true;
            root.replaceChildren(node("p", "교대 요약을 읽지 못했습니다. 저장소 연결과 서버 버전을 확인한 뒤 다시 조회하세요. 빈 업무나 정상 상태로 처리하지 않았습니다.", "panel-placeholder"));
        } finally {
            clearTimeout(timer); load.disabled = false; toggle.disabled = false; root.setAttribute("aria-busy", "false");
        }
    });
    download.addEventListener("click", () => {
        if (!snapshot) return;
        const url = URL.createObjectURL(new Blob([snapshot.report_markdown], {type: "text/markdown;charset=utf-8"}));
        const link = document.createElement("a"); link.href = url;
        link.download = `soc-handover-${snapshot.snapshot_sha256.slice(0, 12)}.md`;
        link.click(); setTimeout(() => URL.revokeObjectURL(url), 1000);
    });
})();
