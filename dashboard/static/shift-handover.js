"use strict";
(() => {
    const root = document.getElementById("handover-root"), load = document.getElementById("handover-load");
    if (!root || !load) return;
    const toggle = document.getElementById("handover-synthetic"), download = document.getElementById("handover-download");
    let snapshot = null;
    const labels = {NEW: "미착수", IN_PROGRESS: "조사 중", WAITING: "대기", CLOSED: "업무 종결",
        NOT_STARTED: "미착수", UNKNOWN: "미확인", EVIDENCE_RECORDED: "근거 기록 · 검증 별도"};
    const channels = {AUTHENTICATION: "SSH 인증", WEB_ACCESS: "웹 서비스", AI_CANARY: "AI Canary · Gateway",
        ELK_METADATA: "ELK 수신 사본", CASE: "보존 사건", ASSET: "자산 조사", OTHER: "기타 관측"};
    const inputLabels = {SYNTHETIC_DECLARED: "합성 입력 선언", UNKNOWN_DECLARED: "입력 출처 미확인 선언", NOT_PROVIDED: "입력 선언 미제공"};
    const assessmentLabels = {TRUE_POSITIVE: "정탐", FALSE_POSITIVE: "오탐", BENIGN: "무해", UNRESOLVED: "미확인"};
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
                !data.channel_counts || Object.keys(data.channel_counts).length !== Object.keys(channels).length ||
                Object.keys(channels).some(key => !Number.isSafeInteger(data.channel_counts[key]) || data.channel_counts[key] < 0) ||
                Object.values(data.channel_counts).reduce((a, b) => a + b, 0) !== data.counts.open ||
                !Number.isSafeInteger(data.counts.local_assessments_recorded) || data.counts.local_assessments_recorded < 0 ||
                !Number.isSafeInteger(data.counts.local_assessments_missing) || data.counts.local_assessments_missing < 0 ||
                data.counts.local_assessments_recorded + data.counts.local_assessments_missing !== data.counts.open ||
                !Number.isSafeInteger(data.synthetic_excluded_count) || data.synthetic_excluded_count < 0 ||
                !/^[a-f0-9]{64}$/.test(data.report_sha256) || typeof data.report_markdown !== "string") throw new Error("invalid");
            root.replaceChildren(node("p", data.notice, "method-note"));
            root.append(node("p", `조회 ${new Date(data.generated_at_utc).toLocaleString("ko-KR", {timeZone: "Asia/Seoul", hour12: false})} KST · 저장 업무 ${data.counts.total} · 미종결 ${data.counts.open} · 대기 ${data.counts.waiting} · 미배정 ${data.counts.unassigned}`));
            root.append(node("p", `다음 작업 미기록 ${data.counts.next_action_missing} · AI 채택 질문 묶음 미등록 ${data.counts.questions_not_recorded} · 업무 종결은 조치 완료를 뜻하지 않습니다.`, "source-history"));
            root.append(node("p", "수동 ‘기록 확인’은 별도 기록이며 이 질문 집계에 포함하지 않습니다.", "source-history"));
            root.append(node("p", `미종결 업무의 로컬 결론 기록 ${data.counts.local_assessments_recorded} · 미기록 ${data.counts.local_assessments_missing} · 침해/원천 판정·AI 검토·조치 승인 집계가 아닙니다.`, "source-history"));
            root.append(node("p", `합성 선언 기본 제외 ${data.synthetic_excluded_count}건 · 아래 수치는 미종결 업무 채널이며 현재 경보·고유 사건·같은 공격의 집계가 아닙니다.`, "source-history"));
            const filters = node("div", "", "iw-toolbar"), cards = [], filterButtons = [], selection = node("p", "", "source-history");
            const choose = channel => {
                let shown = 0;
                for (const item of cards) {item.card.hidden = channel !== "ALL" && item.channel !== channel; if (!item.card.hidden) shown++;}
                for (const item of filterButtons) item.button.setAttribute("aria-pressed", String(item.channel === channel));
                selection.textContent = `선택 채널 ${channel === "ALL" ? "전체" : channels[channel]} · 반환 목록 ${shown}건 / 전체 미종결 ${channel === "ALL" ? data.counts.open : data.channel_counts[channel]}건. 최대50개 반환 범위에서만 필터하며 추가 조회·자동 상관은 없습니다.`;
            };
            filters.setAttribute("aria-label", "교대 요약 업무 채널");
            for (const [channel, label] of Object.entries({ALL: "전체", ...channels})) {
                const button = node("button", `${label} ${channel === "ALL" ? data.counts.open : data.channel_counts[channel]}`, "iw-button");
                button.type = "button"; button.setAttribute("aria-pressed", "false"); button.addEventListener("click", () => choose(channel));
                filterButtons.push({channel, button}); filters.append(button);
            }
            root.append(filters, selection);
            if (data.truncated) root.append(node("p", `미종결 ${data.counts.open}건 중 ${data.displayed}건만 표시합니다.`, "source-history"));
            if (!data.works.length) root.append(node("p", "선택한 저장 범위에 미종결 업무가 없습니다. 현재 경보 0건은 아닙니다.", "panel-placeholder"));
            for (const work of data.works) {
                if (!/^[a-f0-9-]{36}$/.test(work.work_id) || !Object.hasOwn(channels, work.channel) ||
                    !Object.hasOwn(inputLabels, work.input_origin) || !toggle.checked && work.input_origin === "SYNTHETIC_DECLARED") throw new Error("invalid");
                const origin = {NOT_VERIFIED: "미확인", HISTORICAL_MEASURED: "보존 실측", LIVE_MEASURED: "실측 선언 · 현재 확인 별도", SYNTHETIC: "합성"}[work.source_origin] || work.source_origin;
                const card = node("details", "", "method-note");
                card.append(node("summary", `${channels[work.channel]} · ${work.title} · ${origin} · ${inputLabels[work.input_origin]} · ${labels[work.status] || work.status} · ${work.assignee || "미배정"}`));
                card.append(node("h3", work.title), node("p", `${labels[work.status] || work.status} · ${work.source_origin} · 개정 ${work.revision} · 담당 ${work.assignee || "미배정"}`));
                card.append(node("p", `기록 당시 권고 ${work.recorded_priority.level} · 원천 현재 일치 미확인`, "source-history"));
                for (const reason of work.recorded_priority.reasons) card.append(node("p", reason.text));
                card.append(node("p", `다음 작업: ${work.next_action || "미기록"}`));
                if (!work.questions_recorded) card.append(node("p", "AI 채택 질문 묶음 미등록 · 미확인 질문 0건으로 해석하지 않습니다. 수동 ‘기록 확인’의 작성 여부와 별도입니다.", "source-history"));
                const list = node("ul", "");
                const assessment = work.saved_analyst_assessment;
                if (assessment && assessment.scope === "LOCAL_TIMELINE_ASSESSMENT_ONLY" &&
                    assessment.principal_trust === "LOCAL_SELF_REPORTED" && Object.hasOwn(assessmentLabels, assessment.verdict)) {
                    card.append(node("p", `저장된 로컬 결론: ${assessmentLabels[assessment.verdict]} · 근거 업무 ${assessment.evidence_work_count}개 · 현재 재검토 아님`, "source-history"));
                    card.append(node("p", "판정 대상·근거·남은 한계는 아래 업무에서 확인하세요. 원천 판정·AI 채택·조치 승인은 별도입니다.", "source-history"));
                } else card.append(node("p", "로컬 결론 미기록 · 무해/침해 없음/조사 완료를 뜻하지 않습니다.", "source-history"));
                for (const q of work.questions) list.append(node("li", `AI 채택 질문 · ${labels[q.status] || q.status}: ${q.question}`));
                card.append(list);
                const open = node("button", "조사·개선 인계 열기", "iw-button");
                open.type = "button"; open.dataset.workAction = "open"; open.dataset.workId = work.work_id;
                card.append(open); cards.push({channel: work.channel, card}); root.append(card);
            }
            choose("ALL");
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


(() => {
    const root = document.getElementById("improvement-queue-root"), load = document.getElementById("improvement-queue-load");
    if (!root || !load) return;
    const download = document.getElementById("improvement-queue-download");
    let snapshot = null;
    const node = (tag, text) => {const n = document.createElement(tag); n.textContent = text; return n;};
    load.addEventListener("click", async () => {
        snapshot = null; download.disabled = true; load.disabled = true; root.setAttribute("aria-busy", "true");
        root.replaceChildren(node("p", "보존 개선 후보를 읽는 중입니다."));
        const controller = new AbortController(), timer = setTimeout(() => controller.abort(), 15000);
        try {
            const response = await fetch("/api/console/investigation-work/improvement-queue", {
                headers: {Accept: "application/json"}, cache: "no-store", credentials: "same-origin", redirect: "error", signal: controller.signal});
            if (!response.ok) throw new Error("unavailable");
            const data = await response.json();
            if (data.scope !== "STORED_IMPROVEMENT_QUEUE_ONLY" || data.writable !== false ||
                data.model_calls !== 0 || data.actions_created !== 0 || !Array.isArray(data.candidates) || data.candidates.length > 100 ||
                !/^[a-f0-9]{64}$/.test(data.report_sha256) || typeof data.report_markdown !== "string") throw new Error("invalid");
            root.replaceChildren(node("p", `읽은 후보 ${data.read_candidate_count} · 전체 ${data.candidate_count === null ? "미확인(일부 저장소 미구성/불가용)" : data.candidate_count} · 절차 문서 본문 확인 ${data.document_confirmed_count}`));
            root.append(node("p", "종결된 업무의 후보도 포함합니다. 저장된 로컬 검토는 현재 검토·인증된 승인과 별개이며, 문서 확인은 운영 적용·재시험 성공을 뜻하지 않습니다."));
            for (const source of data.sources) root.append(node("p", `${({case:"보존 사례 후보", briefing:"사례 브리핑 후보", observation:"수신 관측 후보"})[source.name] || source.name}: ${({AVAILABLE:"조회됨", NOT_CONFIGURED:"미구성", UNAVAILABLE:"조회 불가"})[source.status] || source.status} · ${source.count === null ? "미확인" : source.count + "건"}`));
            if (data.truncated) root.append(node("p", "앞100건만 표시합니다."));
            if (data.conflicting_candidate_ids.length) root.append(node("p", "동일 ID의 내용 충돌이 있어 해당 후보를 제외했습니다. 전체 수를 확정하지 않습니다."));
            for (const candidate of data.candidates) {
                if (!/^[a-f0-9]{64}$/.test(candidate.candidate_id)) throw new Error("invalid");
                const detail = node("details", ""); detail.className = "method-note";
                detail.append(node("summary", `${({PLAYBOOK_UPDATE:"플레이북 보충",DETECTION_TUNING:"탐지 튜닝"})[candidate.kind] || candidate.kind} · ${({HISTORICAL_MEASURED:"보존 실측",NOT_VERIFIED:"미확인",SYNTHETIC:"합성"})[candidate.source_origin] || candidate.source_origin} · 저장 제안 · 문서 ${candidate.publication ? "본문 확인" : "미확인"}`));
                detail.append(node("p", `후보 ${candidate.candidate_id}`), node("p", candidate.lesson), node("p", `제안: ${candidate.proposed_change}`), node("p", `향후 수용 기준: ${candidate.expected_result}`));
                detail.append(node("p", "저장 당시 applied=false · 현재 원천/검토 결속 미확인 · 현재 운영 적용 미확인 · 재시험 미확인"));
                if (candidate.publication) {
                    detail.append(node("p", `절차 문서: ${candidate.publication.path} · SHA-256 ${candidate.publication.sha256}`));
                    if (/^[a-z0-9-]+$/.test(candidate.publication.route_id) && /^[a-f0-9]{64}$/.test(candidate.publication.sha256)) {
                        const link = node("a", "확인한 절차 문서 내려받기");
                        link.href = `/api/console/playbooks/${candidate.publication.route_id}?sha256=${candidate.publication.sha256}`;
                        detail.append(link);
                    }
                }
                for (const link of candidate.links) {
                    if (!/^[a-f0-9-]{36}$/.test(link.work_id)) throw new Error("invalid");
                    detail.append(node("p", `저장 업무 ${link.status} · 현재 저장 개정 ${link.revision} · 후보 작성 개정 ${link.proposal_work_revision ?? "미기록"} · ${link.revision_binding}`));
                    const open = node("button", "연결 조사·검토 열기"); open.type = "button"; open.className = "iw-button";
                    open.dataset.workAction = "open"; open.dataset.workId = link.work_id; detail.append(open);
                }
                if (!candidate.links.length) detail.append(node("p", "등록 업무 연결 미확인 · 원 후보를 보존했습니다."));
                root.append(detail);
            }
            const fingerprint = node("p", `보고서 SHA-256: ${data.report_sha256}`); fingerprint.id = "improvement-queue-report-sha"; root.append(fingerprint);
            snapshot = data; download.disabled = false;
        } catch {
            root.replaceChildren(node("p", "개선 후보 현황을 읽지 못했습니다. 후보0건이나 적용 완료로 처리하지 않았습니다."));
            snapshot = null; download.disabled = true;
        } finally {clearTimeout(timer); load.disabled = false; root.setAttribute("aria-busy", "false");}
    });
    download.addEventListener("click", () => {
        if (!snapshot) return;
        const url = URL.createObjectURL(new Blob([snapshot.report_markdown], {type: "text/markdown;charset=utf-8"}));
        const link = document.createElement("a"); link.href = url; link.download = `soc-improvements-${snapshot.snapshot_sha256.slice(0, 12)}.md`;
        link.click(); setTimeout(() => URL.revokeObjectURL(url), 1000);
    });
})();
(function () {
  "use strict";
  const load = document.getElementById("canary-load"), root = document.getElementById("canary-root");
  if (!load || !root) return;
  const text = (tag, value) => { const el = document.createElement(tag); el.textContent = value; return el; };
  load.addEventListener("click", async () => {
    load.disabled = true; root.replaceChildren(text("p", "조회 중…"));
    try {
      const response = await fetch("/api/console/ai-canary", {cache: "no-store", credentials: "same-origin", redirect: "error"});
      if (!response.ok) throw new Error();
      const data = await response.json();
      if (data.scope !== "MANAGER_CANARY_METADATA_ONLY" || !Array.isArray(data.rows) || data.rows.length > 20) throw new Error();
      root.replaceChildren(text("p", `제한 조회 ${data.rows.length}건 · 전체 건수/침해 미확인 · 유효기한 ${data.expires_at}`));
      for (const row of data.rows) {
        const block = document.createElement("article");
        const checked = row.rule_id === "100135";
        block.append(text("h3", checked ? (row.input_provenance === "SYNTHETIC" ? "합성 응답 시험 · Canary 검사 통과" : "Canary 검사 통과 · 미검토 관측") :
          row.input_provenance === "SYNTHETIC" ? "합성 모델 응답 시험 · Canary 차단" : "미검토 Canary 출력 관측"));
        block.append(text("p", `Manager ${row.manager_alert_id} · 규칙 ${row.rule_id} · 모델 실행 ${row.model_executed === true ? "관측 기록 true" : row.model_executed === false ? "없음" : "미확인"}`));
        block.append(text("p", `토큰 SHA-256 ${row.canary_sha256} · 침해 UNRESOLVED · 자동 조치 없음`));
        const stamp = Date.parse(row.manager_timestamp);
        if (/^[a-f0-9]{64}$/.test(row.canary_sha256) && Number.isFinite(stamp)) {
          const from = new Date(stamp - 60000).toISOString(), to = new Date(stamp + 660000).toISOString();
          const global = `(filters:!(),refreshInterval:(pause:!t,value:0),time:(from:'${from}',to:'${to}'))`;
          const query = `(query:(language:kuery,query:'aegis.gateway.canary_sha256 : "${row.canary_sha256}"'))`;
          const link = text("a", "동일 Canary의 Kibana 메타데이터 조회");
          link.href = `https://localhost:5602/s/soc-lab-live/app/discover#/view/soc-ai-canary-not-verified-v1-recent?_g=${encodeURIComponent(global)}&_a=${encodeURIComponent(query)}`;
          link.target = "_blank"; link.rel = "noopener noreferrer"; block.append(link);
          block.append(text("p", "ELK 실행·로그인이 필요합니다. Manager 시각 −1분~+11분의 수신 기간 제안이며 저장 성공·현재 수집·침해 판정이 아닙니다. 재생·지연 수신은 기간을 직접 확인하세요."));
        }
        const button = text("button", "Canary 조사 접수"); button.className = "button button-secondary"; block.append(button);
        button.addEventListener("click", async () => {
          button.disabled = true;
          try {
            if (Date.now() >= Date.parse(data.expires_at)) throw new Error();
            const saved = await fetch("/api/console/investigation-work", {method: "POST", credentials: "same-origin", redirect: "error",
              headers: {"Content-Type": "application/json", "X-Aegis-Review": "local"},
              body: JSON.stringify({subject_type: "observation", subject_id: row.id, origin: "unverified",
                actor: "Canary 화면 로컬 접수", reason: "사용자의 명시적 Canary 조사 접수. 합성 여부·원천 미확인·침해 UNRESOLVED 유지.",
                next_action: "Canary 검사 결과의 요청/출력 해시·합성 여부와 Manager 수신을 대조한다. 출력 경계 관측은 침해·실제 비밀 유출·조치 승인이 아니다."})});
            if (!saved.ok) throw new Error();
            const value = await saved.json();
            if (!value.work || !/^[a-f0-9-]{36}$/.test(value.work.work_id)) throw new Error();
            const open = text("button", "연결 조사 열기"); open.className = "button button-secondary";
            open.dataset.workAction = "open"; open.dataset.workId = value.work.work_id; block.append(open);
            button.textContent = "접수됨 · 원천/침해 판정 유지";
          } catch (_) { button.textContent = "접수 미확인 · 다시 조회하세요"; }
        });
        root.append(block);
      }
    } catch (_) { root.replaceChildren(text("p", "Canary 수신 미확인 · 0건/정상으로 판정하지 않습니다.")); }
    finally { load.disabled = false; }
  });
})();
