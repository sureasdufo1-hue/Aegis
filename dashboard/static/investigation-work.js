/* Local investigation records only. The controller owns reads and explicit writes. */
(() => {
    "use strict";
    const STATUSES = {NEW: "미착수", IN_PROGRESS: "조사 중", WAITING: "추가 확인", CLOSED: "조사 종료"};
    const PRIORITIES = {SOURCE_REVIEW: "원천 재확인", CONTEXT_REVIEW: "조사 맥락 확인", URGENT: "긴급 조사", HIGH: "우선 조사", NORMAL: "일반 조사", ROUTINE: "정기 확인"};
    const ORIGINS = {measured: "보존 실측", unverified: "출처 미확인", synthetic: "합성 자료"};
    const CRITERIA = {MEASURED_SOURCE_PROVENANCE: "실측 출처 근거", MANUAL_CRITICALITY: "자산 중요도", EXPOSURE: "노출 범위", CURRENT_SOURCE_BINDING: "현재 원천 연결"};
    const QUESTION_STATUSES = {NOT_STARTED: "미조사", IN_PROGRESS: "조사 중", EVIDENCE_RECORDED: "근거 기록", UNKNOWN: "미확인"};
    const authority = "로컬 조사 업무 기록입니다. 작성자는 자체 기재한 표시명이며 인증된 신원이 아닙니다. 원 판정·AI 검토·패치 운영 승인은 별도로 유지됩니다.";
    function node(tag, className, content) {
        const element = document.createElement(tag);
        if (className) element.className = className;
        if (content !== undefined) element.textContent = String(content);
        return element;
    }
    function button(label, action, id = null) {
        const element = node("button", "iw-button", label); element.setAttribute("type", "button");
        element.setAttribute("data-work-action", action);
        if (id) element.setAttribute("data-work-id", id);
        return element;
    }
    function badge(value, kind) {
        const labels = kind === "status" ? STATUSES : PRIORITIES;
        return node("span", `iw-${kind} is-${value.toLowerCase().replaceAll("_", "-")}`, labels[value]);
    }
    function notice(text, kind = "warning") { return node("p", `iw-notice is-${kind}`, text); }
    function modelQuestionDetails(question) {
        const inquiry = question.investigation;
        if (inquiry === undefined) return [node("p", "iw-question-reason", question.reason)];
        const fields = [["기록 종류", "record_type"], ["연결 기준", "correlate_by"], ["확인 목적", "purpose"]];
        if (!inquiry || typeof inquiry !== "object" || Array.isArray(inquiry) || Object.keys(inquiry).length !== (["RECORD_PLAN_SELECTION_V1", "RECORD_PLAN_SELECTION_V2", "RECORD_PLAN_SELECTION_V3"].includes(inquiry.contract) ? 5 : 4) ||
            !["READ_ONLY_RECORD_INQUIRY_V1", "RECORD_PLAN_SELECTION_V1", "RECORD_PLAN_SELECTION_V2", "RECORD_PLAN_SELECTION_V3"].includes(inquiry.contract) ||
            !["contract", ...fields.map(([, key]) => key)].every(key => Object.hasOwn(inquiry, key)) ||
            fields.some(([, key]) => typeof inquiry[key] !== "string" || inquiry[key].length < 6 || inquiry[key].length > 160 ||
                inquiry[key] !== inquiry[key].trim() || !/[가-힣]/.test(inquiry[key]) || !/^[가-힣A-Za-z0-9 .,:?/_()+-]+$/.test(inquiry[key])) ||
            (!["RECORD_PLAN_SELECTION_V1", "RECORD_PLAN_SELECTION_V2", "RECORD_PLAN_SELECTION_V3"].includes(inquiry.contract) && question.reason !== inquiry.purpose)) return [notice("모델 조사 기록의 형식을 확인하지 못했습니다. 원문을 자동 보완하지 않습니다.", "error")];
        if (["RECORD_PLAN_SELECTION_V1", "RECORD_PLAN_SELECTION_V2", "RECORD_PLAN_SELECTION_V3"].includes(inquiry.contract) && (!inquiry.selection ||
            !/^P[1-4]$/.test(inquiry.selection.plan_id) || !/^[a-f0-9]{64}$/.test(inquiry.selection.plan_sha256) ||
            inquiry.selection.record_availability !== "NOT_VERIFIED" || !inquiry.selection.reference_gaps))
            return [notice("조사 계획의 선택 근거를 확인하지 못했습니다.", "error")];
        if (inquiry.contract === "RECORD_PLAN_SELECTION_V3") {
            const chosen = inquiry.selection;
            if (!Array.isArray(chosen.reason_options) || !Array.isArray(chosen.reason_ids) ||
                chosen.reason_ids.length < 1 || chosen.reason_ids.length > 2 ||
                new Set(chosen.reason_ids).size !== chosen.reason_ids.length ||
                !chosen.reason_ids.every(id => chosen.reason_options.some(o => o.id === id)) ||
                question.question !== chosen.question || question.reason !== `근거: ${chosen.reason_options.filter(o => chosen.reason_ids.includes(o.id)).map(o => o.text).join(" ")}`)
                return [notice("허용 근거와 표시 이유가 일치하지 않습니다.", "error")];
        }
        const detail = fields.map(([label, key]) => node("p", "iw-question-investigation", `${label} · ${inquiry.selection ? "앱 작성 미실행 절차" : "모델 원문"}: ${inquiry[key]}`));
        if (inquiry.selection) detail.push(node("p", "iw-question-reason", `${inquiry.contract === "RECORD_PLAN_SELECTION_V3" ? "선택 근거에서 앱이 변환한 이유" : "모델 선택 이유"}: ${question.reason}`),
            node("p", "iw-caption", `근거별 제공 여부 · 수집 확인 아님: ${JSON.stringify(inquiry.selection.reference_gaps)}`));
        return detail;
    }
    function field(label, name, value, mode, options = null, required = false, maximum = 2000) {
        const wrap = node("div", "iw-field"), id = `iw-${mode}-${name}`;
        const control = node(options ? "select" : ["reason", "next_action", "closure_summary", "context_reason"].includes(name) ? "textarea" : "input");
        control.setAttribute("id", id); control.setAttribute("name", name); control.setAttribute("data-work-field", name);
        control.setAttribute("data-work-form", mode);
        if (options) for (const [key, text] of Object.entries(options)) { const option = node("option", "", text); option.setAttribute("value", key); control.append(option); }
        else { control.setAttribute("maxlength", maximum); if (control.tagName === "TEXTAREA") control.setAttribute("rows", "3"); }
        control.value = value ?? "";
        if (required) control.setAttribute("required", "");
        const caption = node("label", "", label); caption.setAttribute("for", id); wrap.append(caption, control); return wrap;
    }
    function sourceLinks(source) {
        const links = node("div", "iw-actions");
        if (["AI_DECEPTION_CANARY_LEAK", "AI_DECEPTION_CANARY_CHECKED"].includes(source.native_facts?.observation?.signature) && source.native_facts.canary_sha256) {
            links.append(node("p", "iw-caption", "같은 화면 위 Canary 수신 조회에서 현재 자료를 확인합니다. 보존된 합성 표식과 원천 미확인은 별도입니다."));
            return links;
        }
        if (source.subject_type === "observation") {
            const scope = source.native_facts.observation.source_scope;
            const service = scope === "MANAGER_WEB_ACCESS_METADATA_ONLY", authentication = scope === "MANAGER_SSH_AUTH_METADATA_ONLY", elk = scope === "ELK_WAZUH_ALERT_METADATA_ONLY";
            const link = button(elk ? "ELK 수집 자료 보기" : authentication ? "인증 수집 로그 보기" : service ? "서비스 수집 로그 보기" : "현재 수신 목록 보기", "source-observation"); link.removeAttribute("data-work-action");
            link.setAttribute("data-view", service || authentication || elk ? "collection" : "overview"); links.append(link);
        } else if (source.subject_type === "case") {
            const link = button("원 사례 조사 열기", "source-case"); link.removeAttribute("data-work-action"); link.setAttribute("data-case-id", source.subject_id); links.append(link);
        } else {
            const link = button("원 자산 자료 열기", "source-asset"); link.removeAttribute("data-work-action");
            link.setAttribute("data-workbench-asset-id", source.subject_id); link.setAttribute("data-workbench-origin", source.origin); links.append(link);
            if (source.origin === "measured") { const ai = button("자산 AI 조사 기록 보기", "source-ai"); ai.removeAttribute("data-work-action");
                ai.setAttribute("data-workbench-asset-id", source.subject_id); ai.setAttribute("data-workbench-origin", source.origin); ai.setAttribute("data-workbench-ai", "true"); links.append(ai); }
        }
        return links;
    }
    function sourceContext(source) {
        const section = node("section", "iw-section iw-context"), facts = node("dl", "iw-facts");
        section.append(node("h3", "", source.title));
        for (const [label, value] of [["대상", `${{case: "사례", asset: "자산", observation: "수신 관측"}[source.subject_type]} · ${source.subject_id}`],
            ["자료 범위", ORIGINS[source.origin]], ["원천 출처", source.source_origin], ["관측 시각", source.observed_at || "원천 시각 미제공"],
            ["원천 맥락 SHA-256", source.source_context_sha256]]) {
            facts.append(node("dt", "", label), node("dd", "", value));
        }
        section.append(facts, sourceLinks(source));
        if (source.subject_type === "observation") {
            section.append(notice("미검토 수신 기록의 조사 접수입니다. 식별 해시는 중복 접수용이며 원천 인증·실측 승인·침해 확정이 아닙니다."));
            const observation = source.native_facts.observation, metadata = node("dl", "iw-facts");
            const service = observation.source_scope === "MANAGER_WEB_ACCESS_METADATA_ONLY", authentication = observation.source_scope === "MANAGER_SSH_AUTH_METADATA_ONLY", elk = observation.source_scope === "ELK_WAZUH_ALERT_METADATA_ONLY";
            const canary = ["AI_DECEPTION_CANARY_LEAK", "AI_DECEPTION_CANARY_CHECKED"].includes(observation.signature) && source.native_facts.canary_sha256;
            const labels = {index: "원천 index", document_id: "Document ID", manager_alert_id: "Manager 경보 ID",
                manager_timestamp: "Manager 수신 시각", timestamp: "원천 발생 시각", agent_id: "Agent ID", agent_name: "Agent 이름",
                rule_id: "Wazuh 규칙", native_level: "원문 level", signature: "탐지 내용", sid: "IDS SID", rev: "규칙 rev",
                src_ip: "출발 IP", dst_ip: "목적 IP", src_port: "출발 port", dst_port: "목적 port", protocol: "프로토콜"};
            if (canary) {
                for (const key of ["index", "document_id", "agent_id", "agent_name", "sid", "rev", "src_ip", "dst_ip", "src_port", "dst_port", "protocol"]) delete labels[key];
                const model = source.native_facts.model_executed;
                section.append(node("h4", "", "Canary 판정 범위 · 출력 경계와 실제 침해 구분"),
                    node("p", "iw-caption", "보존 이벤트는 요청별 합성 경계 표식의 검사 기록입니다. 실제 비밀 유출·침해·조치 승인과 별개입니다. 후속 조사에서 근거를 대조하고 타임라인에 로컬 결론을 남기세요."),
                    node("p", "iw-caption", `Canary SHA-256 ${source.native_facts.canary_sha256} · 모델 실행 감사 기록 ${model === true ? "true" : model === false ? "false" : "미제공"}`));
            }
            if (service) Object.assign(labels, {manager_name: "Manager 이름", identity_basis: "원천 식별 범위", agent_ip: "Agent 등록 주소 · 목적 IP와 별도",
                location: "수집 경로", decoder: "디코더", http_method: "HTTP 메서드", http_status: "HTTP 응답 코드"});
            if (authentication) {
                for (const key of ["sid", "rev", "dst_ip", "dst_port", "protocol", "signature"]) delete labels[key];
                Object.assign(labels, {manager_name: "Manager 이름", identity_basis: "원천 식별 범위", agent_ip: "Agent 등록 주소 · 목적 IP와 별도",
                    location: "수집 경로", decoder: "디코더", auth_outcome: "Wazuh 인증 분류", outcome_authority: "분류 주체·범위", user_ref: "원천 내 계정 참조 SHA-256"});
            }
            if (elk) Object.assign(labels, {index: "Elasticsearch backing index", manager_timestamp: "Manager 경보 기록 시각 · 발생시각 아님",
                elk_ingested_at: "ELK 수신 시각", event_id: "ELK event ID", source_declared_provenance: "선언 출처 · 원천 승인과 별도",
                source_record_sha256: "원 레코드 SHA-256", source_binding_id: "수집 원천 결속", profile_sha256: "수집 프로필 SHA-256"});
            for (const [key, label] of Object.entries(labels)) {
                const value = observation[key];
                metadata.append(node("dt", "", label), node("dd", "", value === null || value === undefined ? "미제공" :
                    authentication && key === "auth_outcome" ? `${value === "SUCCESS" ? "성공" : "실패"} 분류 · Wazuh` : String(value).slice(0, 2048)));
            }
            section.append(metadata, node("p", "iw-caption", elk ?
                (observation.detection_coordinates_contract === "SURICATA_ALERT_COORDINATES_V1" ?
                    "ELK metadata 사본의 EVE 원천 기록 시각·SID/rev입니다. 원 패킷·현재 자산 신원·침해를 인증하지 않습니다. Wazuh Indexer 원 문서·원 Manager ID·원문·서명·PCAP는 미제공이며 원천 승인·AI 검토·조치 승인과 별개입니다." :
                    "ELK metadata 사본입니다. Wazuh Indexer 원 문서·원 Manager ID·네트워크 발생시각·탐지 SID·PCAP는 미제공입니다. 선언 출처는 원천 실측 승인·침해 판정·AI 검토·조치 승인이 아닙니다.") : authentication ?
                "Agent002의 sshd 인증 분류 metadata입니다. 성공·실패는 Wazuh 규칙의 분류이며 침해·정탐·브루트포스 판정이 아닙니다. 계정 원문 대신 원천 범위의 SHA 참조만 보존하며 다른 원천의 같은 사람을 뜻하지 않습니다. Indexer 문서·원천 발생 시각·패킷·현재 자산 신원은 미확인입니다." : service ?
                "Agent002의 정보성 웹 서비스 수집 metadata입니다. Manager 식별자만 보존하며 Indexer 문서·원천 발생 시각·패킷·자산 신원·침해는 미확인입니다." :
                `${observation.synthetic_marker_present ? "합성 표식 있음" : "합성 표식 미관찰 · 실측 미확인"} · ${observation.unknown_marker_present ? "미확인 표식 있음" : "원천 미검토"}`));
            if (observation.signature_withheld) section.append(node("p", "iw-caption", "원 메시지 비공개 · 메타데이터만 표시. 업무의 원천 식별 정보는 유지됩니다."));
        }
        if (source.evidence_refs.length) section.append(node("p", "iw-caption", `근거 참조: ${source.evidence_refs.join(", ")}`));
        return section;
    }
    function priority(item) {
        const section = node("section", "iw-section iw-priority-explanation");
        section.append(node("h3", "", "조사 우선순위와 근거"), badge(item.priority.level, "priority"),
            node("p", "iw-caption", "서버의 설명 가능한 업무 순서입니다. 침해 위험 점수나 운영 조치 승인이 아닙니다."));
        if (item.source_binding_status !== "CURRENT") section.append(notice(item.source_binding_status === "STALE" ?
            "등록 당시 원천과 현재 맥락이 다릅니다. 원천을 다시 확인해야 합니다." : "현재 원천을 확인하지 못했습니다. 재확인이 필요합니다."));
        const reasons = node("ul", "iw-priority-reasons");
        for (const reason of item.priority.reasons) {
            const line = node("li", "", reason.text);
            if (reason.evidence_refs.length) line.append(node("span", "iw-caption", `근거: ${reason.evidence_refs.join(", ")}`));
            reasons.append(line);
        }
        section.append(reasons);
        if (item.priority.missing_criteria.length) section.append(node("p", "iw-caption", `아직 확인할 기준: ${item.priority.missing_criteria.map(value => CRITERIA[value] || value).join(", ")}`));
        section.append(node("p", "iw-caption", "중요도·노출 범위는 분석가가 근거와 함께 입력한 로컬 맥락입니다."));
        if (item.recorded_priority.level !== item.priority.level) section.append(node("p", "iw-caption", `보존된 우선순위: ${PRIORITIES[item.recorded_priority.level]} · 현재 원천 상태에 따라 별도로 표시합니다.`));
        return section;
    }
    function handoffPanel(model, item) {
        const section = node("section", "iw-section iw-handoff"), heading = node("div", "iw-actions");
        const refresh = button(model.handoff ? "후속 조사 다시 조회" : "후속 조사 열기", "handoff-load", item.work_id);
        refresh.disabled = !!model.handoffLoading || !!model.saving || !!model.needsRefresh;
        heading.append(node("h3", "", "다음 조사와 개선 검토"), refresh);
        section.append(heading, node("p", "iw-caption", "선택한 업무의 원천에서 정리한 조사 제안입니다. 새 AI 분석이나 룰 변경·운영 승인이 아닙니다."));
        if (model.handoffError) section.append(notice(model.handoffError, "error"));
        if (model.handoffLoading) { section.append(node("p", "iw-caption", "이 업무에 연결된 후속 조사를 읽고 있습니다.")); return section; }
        const data = model.handoff;
        if (!data) { section.append(node("p", "iw-caption", "후속 조사를 열면 확인할 질문과 개선 제안·향후 재시험 기준을 볼 수 있습니다.")); return section; }
        const handoff = data.handoff, source = item.context, subject = handoff?.subject;
        if (data.work_id !== item.work_id || data.work_revision !== item.revision ||
            data.source_context_sha256 !== source.source_context_sha256 || data.source_binding_status !== item.source_binding_status ||
            subject?.subject_type !== source.subject_type || subject.subject_id !== source.subject_id || subject.origin !== source.origin) {
            section.append(notice("현재 선택한 업무와 후속 조사 기준이 다릅니다. 원천·업무를 다시 조회한 뒤 후속 조사를 여세요."));
            return section;
        }
        section.append(node("p", "iw-caption", `조회 기준: 개정 ${data.work_revision} · ${subject.title}`));
        if (Array.isArray(handoff.response_templates)) {
            const library = node("section", "iw-response-templates");
            library.append(node("h4", "", "기본 대응 초안 · 웹 / 네트워크"),
                node("p", "iw-caption", "앱 작성 참고 틀입니다. AI 생성·학습이나 사건 판정·분석가 채택·조치 승인이 아닙니다. 사건 근거와 적용 조건을 검토하세요."));
            const fields = [["decision", "판정 대상"], ["confirmed", "확인 사실 작성 기준"], ["unknown", "미확인"],
                ["priority", "우선 조치 제안"], ["response", "대응 방안"], ["secure_coding", "시큐어코딩"],
                ["example", "코딩 참고 예시"], ["retest", "재검증"]];
            const groups = {web: node("section", "iw-response-template-web"), network: node("section", "iw-response-template-network")};
            groups.web.append(node("h5", "", "웹 공격 대응"));
            groups.network.append(node("h5", "", "네트워크 공격 대응"));
            const shown = new Set();
            for (const template of handoff.response_templates.slice(0, 32)) {
                if (!template || typeof template.topic !== "string" || !/^[a-z][a-z0-9_-]{0,47}$/.test(template.topic) ||
                    shown.has(template.topic) || !["web", "network"].includes(template.family) ||
                    template.scope !== "APPLICATION_AUTHORED_CONDITIONAL_GUIDANCE_NOT_CASE_EVIDENCE" ||
                    template.review_status !== "DRAFT_REFERENCE" || template.applied !== false ||
                    template.operational_approval !== false || template.model_trained !== false ||
                    typeof template.title !== "string" || template.title.length > 256 ||
                    typeof template.version !== "string" || template.version.length > 128 ||
                    !/^[a-f0-9]{64}$/.test(template.sha256) ||
                    fields.some(([key]) => typeof template[key] !== "string" || template[key].length > 2000)) continue;
                const detail = node("details", "iw-handoff-step"), title = node("summary", "", template.title);
                if (template.topic === handoff.suggested_response_template && Array.isArray(template.sids) && template.sids.length > 0) {
                    detail.open = true; title.append(node("span", "iw-caption", " · 등록 SID 연결 참고 · 취약/침해 판정 아님"));
                }
                detail.append(title, node("p", "iw-caption", `${template.version} · 초안 / 미적용 · ${template.sha256}`));
                for (const [key, label] of fields) detail.append(node("h5", "", label), node("p", "", template[key]));
                if (typeof template.source === "string" && template.source.length <= 2048) detail.append(node("p", "iw-caption", `공식 참고: ${template.source}`));
                shown.add(template.topic);
                groups[template.family].append(detail);
            }
            if (groups.web.children.length > 1) library.append(groups.web);
            if (groups.network.children.length > 1) library.append(groups.network);
            section.append(library);
        }
        if (handoff.status === "SOURCE_REVIEW") section.append(notice("원천과 자료 범위를 먼저 확인해야 합니다. 이 제안으로 실측성이나 개선 효과를 확정하지 않습니다."));
        else if (handoff.status === "UNAVAILABLE") section.append(notice("후속 조사 근거를 현재 확인하지 못했습니다. 기존 업무 기록과 원 판정은 그대로 보존됩니다."));
        const steps = node("div", "iw-handoff-steps");
        for (const step of handoff.steps) {
            const row = node("article", "iw-handoff-step");
            row.append(node("h4", "", step.title), node("p", "", step.text));
            if (step.evidence_refs.length) row.append(node("p", "iw-caption", `근거: ${step.evidence_refs.join(", ")}`));
            const use = button("다음 작업에 입력", "handoff-use", item.work_id);
            use.setAttribute("data-work-step", step.id);
            use.disabled = !!model.saving || !!model.needsRefresh || !model.writable;
            row.append(use); steps.append(row);
        }
        if (handoff.steps.length) section.append(steps, node("p", "iw-caption", "버튼은 저장 전 ‘다음 조사 행동’에 문구만 입력합니다. 사유를 확인하고 업무 기록을 별도로 저장하세요. 조사나 변경을 실행하지 않습니다."));
        else section.append(node("p", "iw-caption", "이 자료에서 확인된 후속 조사 항목이 없습니다. 조사가 완료됐다는 뜻은 아닙니다."));
        if (handoff.proposal) {
            const proposal = node("article", "iw-handoff-proposal");
            proposal.append(node("h4", "", "미적용 개선 제안"), node("p", "", handoff.proposal.lesson), node("p", "", handoff.proposal.text),
                node("p", "iw-caption", "원 사례의 근거 정리에서 가져온 제안입니다. 새 AI 생성·검토된 후보 등록·배포 결과가 아닙니다."));
            if (handoff.proposal.evidence_refs.length) proposal.append(node("p", "iw-caption", `근거: ${handoff.proposal.evidence_refs.join(", ")}`));
            section.append(proposal);
        }
        const review = handoff.candidate_review, candidate = node("article", "iw-handoff-review");
        candidate.append(node("h4", "", "기존 개선 후보 검토"));
        if (review.status === "AVAILABLE") {
            candidate.append(node("p", "iw-caption", review.candidate_count === null ? "등록 후보 수는 미확인입니다." : `이 사건의 등록 후보 ${review.candidate_count}건`),
                node("p", "iw-caption", review.writable ? "원 조사 화면에서 현재 초안·검토 근거를 확인한 뒤 후보 등록을 진행할 수 있습니다. 운영 승인은 별도입니다." :
                    "후보를 열람할 수 있습니다. 새 등록에는 해당 사건의 현재 초안과 검토 근거 확인이 필요합니다."));
            if (source.subject_type === "case" && review.case_id === source.subject_id) {
                const link = button("원 사건의 검토·개선 후보 보기", "source-case"); link.removeAttribute("data-work-action");
                link.setAttribute("data-case-id", review.case_id); candidate.append(link);
            }
        } else candidate.append(node("p", "iw-caption", review.status === "NOT_SUPPORTED" ?
            "이 대상에는 검토된 후보 등록 경로가 준비되지 않았습니다. 표시된 개선 제안과 등록된 후보를 구분하세요." :
            "이 사건의 검토·후보 저장소를 현재 확인하지 못했습니다. 후보가 0건이거나 검토가 끝났다고 해석하지 않습니다."));
        section.append(candidate);
        const retest = node("article", "iw-handoff-retest");
        retest.append(node("h4", "", "향후 재시험 기준"), node("p", "iw-caption", "앞으로 확인할 수용 기준입니다. 이번 화면에서 재시험을 실행하거나 PASS를 부여하지 않습니다."));
        const criteria = node("ul", "iw-priority-reasons");
        for (const criterion of handoff.retest.criteria) {
            const row = node("li"); row.append(node("strong", "", criterion.title), node("p", "", criterion.text));
            if (criterion.evidence_refs.length) row.append(node("p", "iw-caption", `근거: ${criterion.evidence_refs.join(", ")}`));
            criteria.append(row);
        }
        if (handoff.retest.criteria.length) retest.append(criteria);
        else retest.append(node("p", "iw-caption", "자료 범위와 변경 대상을 확인한 뒤 기준을 정해야 합니다. 실제 재시험 결과는 없습니다."));
        section.append(retest);
        if (handoff.linked_cases.length) {
            const linked = node("div", "iw-actions");
            for (const related of handoff.linked_cases) {
                const link = button(`연결된 원 사건: ${related.title}`, "source-case"); link.removeAttribute("data-work-action");
                link.setAttribute("data-case-id", related.case_id); linked.append(link);
            }
            section.append(node("p", "iw-caption", "등록 자산에 명시적으로 연결된 사건입니다. 다른 사건의 검토를 이 업무에 적용하지 않습니다."), linked);
        }
        return section;
    }
    function recordChecksPanel(model, item) {
        const section = node("section", "iw-section iw-record-checks"), heading = node("div", "iw-actions");
        section.setAttribute("aria-label", "기록 확인 · 앱 초안과 수동 조사 기록");
        const load = button(model.recordChecks ? "기록 확인 다시 조회" : "기록 확인 열기", "record-checks-load", item.work_id);
        load.disabled = !!model.recordChecksLoading || !!model.saving || !!model.needsRefresh || !!model.recordChecksDirty;
        heading.append(node("h3", "", "기록 확인"), load);
        section.append(heading, node("p", "iw-caption", "앱이 작성한 참고 질문에 수동으로 답을 기록합니다. AI가 채택한 질문과 별개이며 모델 호출이나 로그 조회를 실행하지 않습니다."),
            node("p", "iw-authority", "앱 초안 · 수동 기록 LOCAL_SELF_REPORTED · 원천 검토 NOT_VERIFIED · 해당 서버·DB 기록의 실제 존재 여부는 미확인입니다."));
        const download = node("a", "iw-button", "기록 확인 보충 절차 초안 내려받기");
        download.setAttribute("href", "/api/console/playbooks/04-app-record-review");
        section.append(download, node("p", "iw-caption", "DRAFT 참고 절차입니다. RAG 검토·지식 등록이나 운영 적용 승인으로 취급하지 않습니다."));
        if (model.recordChecksError) section.append(notice(model.recordChecksError, "error"));
        if (model.recordChecksLoading) { section.append(node("p", "iw-caption", "선택한 업무의 보존 문맥과 기록 확인 참고 질문을 읽고 있습니다.")); return section; }
        const data = model.recordChecks;
        if (!data) { section.append(node("p", "iw-caption", "명시적으로 열면 웹·네트워크 19종의 참고 유형을 선택할 수 있습니다. 선택한 유형이 이 사건의 공격 분류가 되지는 않습니다.")); return section; }
        const checks = data.record_checks, bound = data.work_id === item.work_id && data.work_revision === item.revision &&
            data.source_context_sha256 === item.context.source_context_sha256 && data.source_binding_status === item.source_binding_status;
        const pending = !!model.saving || !!model.needsRefresh || !!model.detailLoading || !!model.timeline?.dirty || !!model.questionsDirty ||
            !!model.feedbackMutations?.has(item.work_id) || !!model.observationMutations?.has(item.work_id);
        const writable = bound && checks.status === "AVAILABLE" && checks.writable && item.status !== "CLOSED" && model.writable && !pending;
        const stored = checks.selection_basis === "STORED_REFERENCE" || !!item.record_investigation;
        const selected = model.recordChecksTopic ?? checks.basis?.topic ?? checks.suggested_topic ?? "";
        const topicField = node("div", "iw-field"), topicLabel = node("label", "", "참고 유형 · 명시적 선택"), topic = node("select");
        topicLabel.setAttribute("for", "iw-record-topic"); topic.setAttribute("id", "iw-record-topic"); topic.setAttribute("data-work-record-topic", "true");
        const blank = node("option", "", "참고 유형 선택"); blank.setAttribute("value", ""); topic.append(blank);
        for (const entry of checks.available_topics) { const option = node("option", "", `${entry.family === "network" ? "네트워크" : "웹"} · ${entry.title}`); option.setAttribute("value", entry.topic); topic.append(option); }
        if (stored && selected && !checks.available_topics.some(entry => entry.topic === selected)) { const option = node("option", "", `보존 참고 유형 · ${selected}`); option.setAttribute("value", selected); topic.append(option); }
        topic.value = selected; topic.disabled = stored || !bound || pending || !!model.recordChecksDirty || item.status === "CLOSED";
        topicField.append(topicLabel, topic); section.append(topicField);
        section.append(node("p", "iw-caption", checks.selection_basis === "EXACT_SID_REFERENCE" ?
            "승인된 정확한 SID 매핑의 참고 유형 제안입니다. 실제 공격 성공·자산 영향 판정은 아닙니다." :
            "참고 유형은 조사 질문을 고르는 용도입니다. 사건 분류·탐지 결과를 변경하지 않으며, 저장한 유형은 자동 교체하지 않습니다."));
        if (!bound) section.append(notice("업무 개정이나 보존 문맥이 바뀌었습니다. 기존 답변을 읽기 전용으로 유지하며 최신 자료로 자동 이월하지 않습니다."));
        if (checks.status === "STALE") section.append(notice("저장 당시 참고 질문과 현재 참고 절차의 기준이 다릅니다. 이전 기록을 읽기 전용으로 보존합니다."));
        section.append(notice(item.source_binding_status === "CURRENT" ?
            "이번 조회의 원천 연결은 일치합니다. 이 참고 질문 자체와 추가 서버·DB 기록은 확인되지 않았습니다." :
            "보존 자료를 기준으로 기록합니다. 현재 원천은 미확인 또는 변경 상태이며, 현재 로그 수신·자산 상태의 증거가 아닙니다."));
        if (item.status === "CLOSED") section.append(notice("종료된 업무의 기록 확인은 읽기 전용입니다. 재개할 경우 업무 상태와 사유를 별도로 저장하세요."));
        if (model.timeline?.dirty || model.questionsDirty) section.append(notice("미저장 비교·AI 질문 입력을 유지하고 있습니다. 먼저 해당 입력을 저장하거나 명시적으로 폐기하세요."));
        if (checks.status === "NOT_SELECTED") section.append(node("p", "iw-caption", "유형을 선택한 뒤 ‘기록 확인 다시 조회’를 눌러 참고 질문을 불러오세요. 조회만으로 업무에 저장되지 않습니다."));
        const review = checks.basis?.record_review;
        if (review) {
            const guide = node("details", "iw-record-guide"), summary = node("summary", "", "읽기 전용 기록 확인 가이드 전체 보기");
            guide.append(summary, node("p", "iw-caption", `기록 유형: ${review.record_types.join(" · ")}`),
                node("p", "iw-caption", `대조 기준: ${review.correlate_by.join(" · ")}`), node("p", "iw-caption", `확인 목적: ${review.purpose}`),
                node("p", "iw-caption", "READ_ONLY_RECORD_TYPES_NOT_OBSERVED_CASE_FACTS · NOT_VERIFIED. 기록 종류와 대조 방법의 참고이며 실제 보존 로그가 있다는 뜻은 아닙니다."));
            section.append(node("p", "iw-caption", `확인할 기록: ${review.record_types.join(" · ")}`),
                node("p", "iw-caption", `대조 기준: ${review.correlate_by.join(" · ")}`), node("p", "iw-caption", `확인 목적: ${review.purpose}`), guide);
        }
        for (const [index, question] of checks.items.entries()) {
            const response = model.recordCheckResponses?.[question.question_id] || question, row = node("article", "iw-question"), fields = node("fieldset", "iw-record-fields");
            fields.disabled = !writable;
            row.append(node("h4", "", `${index + 1}. ${question.question}`), node("p", "iw-caption", `기록 종류: ${question.record_type}`), node("p", "iw-question-reason", question.reason));
            const statusId = `iw-record-${question.question_id}-status`, statusLabel = node("label", "", "확인 상태"), status = node("select"), statusField = node("div", "iw-field");
            statusLabel.setAttribute("for", statusId); status.setAttribute("id", statusId);
            status.setAttribute("data-work-record-id", question.question_id); status.setAttribute("data-work-record-field", "status");
            for (const [value, title] of Object.entries(QUESTION_STATUSES)) { const option = node("option", "", title); option.setAttribute("value", value); status.append(option); }
            status.value = response.status; statusField.append(statusLabel, status); fields.append(statusField);
            const answerId = `iw-record-${question.question_id}-answer`, answerLabel = node("label", "", "수동 확인 답변 · 미확인은 사유 기록"), answer = node("textarea"), answerField = node("div", "iw-field");
            answerLabel.setAttribute("for", answerId); answer.setAttribute("id", answerId); answer.setAttribute("rows", "4"); answer.setAttribute("maxlength", "2000");
            answer.setAttribute("data-work-record-id", question.question_id); answer.setAttribute("data-work-record-field", "answer");
            answer.value = response.answer || ""; answerField.append(answerLabel, answer); fields.append(answerField);
            const refs = node("div", "iw-question-refs"); refs.append(node("p", "iw-caption", "답변에 연결할 이 업무의 기존 근거 · 새 로그의 실측 확인은 별도 기록"));
            for (const ref of question.evidence_refs) {
                const label = node("label", "iw-question-ref"), checkbox = node("input"); checkbox.setAttribute("type", "checkbox");
                checkbox.setAttribute("data-work-record-id", question.question_id); checkbox.setAttribute("data-work-record-field", "evidence");
                checkbox.setAttribute("value", ref); checkbox.value = ref; checkbox.checked = response.answer_evidence_refs.includes(ref);
                label.append(checkbox, node("span", "", ref)); refs.append(label);
            }
            if (!question.evidence_refs.length) refs.append(node("p", "iw-caption", "현재 업무에 연결된 선택 가능한 근거가 없습니다. 기록 존재나 내용을 확인했다고 처리하지 마세요."));
            fields.append(refs, node("p", "iw-caption", "‘근거 기록’은 수동 답변과 기존 참조를 남긴 상태이며 실측 PASS·침해 확정이 아닙니다. 미조사는 답변·근거를 비우고, 미확인은 사유를 기록하세요."));
            row.append(fields); section.append(row);
        }
        if (checks.items.length) {
            const actions = node("div", "iw-actions"), save = button("기록 확인 저장", "record-checks-save", item.work_id), discard = button("미저장 기록 버리고 다시 조회", "record-checks-discard", item.work_id);
            save.setAttribute("id", "iw-record-save"); save.disabled = !writable || !model.recordChecksDirty;
            discard.setAttribute("id", "iw-record-discard"); discard.disabled = !model.recordChecksDirty || !!model.saving || !!model.needsRefresh;
            actions.append(save, discard); section.append(node("p", "iw-caption", "아래 업무 폼의 작성자 표시명·기록 사유로 이 기록만 저장합니다. 업무 본문·AI 검토·원 판정·조치 승인은 변경하지 않습니다."), actions);
        }
        return section;
    }
    function questionChecklist(model, item) {
        const section = node("section", "iw-section iw-questions"), heading = node("div", "iw-actions");
        const load = button(model.questions ? "질문 기록 다시 조회" : "AI 질문 체크리스트 열기", "questions-load", item.work_id);
        load.disabled = !!model.questionsLoading || !!model.saving || !!model.needsRefresh;
        heading.append(node("h3", "", "AI 질문 체크리스트"), load);
        section.append(heading, node("p", "iw-caption", "기존 AI 브리핑에서 검토된 조사 질문을 명시적으로 조회합니다. 새 모델 요청이나 조사는 실행하지 않습니다."));
        if (item.context.subject_type === "observation") section.append(notice("접수 당시 보존 관측의 AI 초안에서 로컬 채택한 질문입니다. 현재 수신 원천의 연결·정상 상태나 실측 승인을 뜻하지 않습니다."));
        if (model.questionsError) section.append(notice(model.questionsError, "error"));
        if (model.questionsLoading) { section.append(node("p", "iw-caption", "선택한 업무와 기존 브리핑의 질문 연결을 읽고 있습니다.")); return section; }
        const data = model.questions;
        if (!data) { section.append(node("p", "iw-caption", "질문을 열어 각 조사 상태·답변·기존 근거를 별도로 기록할 수 있습니다.")); return section; }
        const checklist = data.checklist;
        const bound = data.work_id === item.work_id && data.work_revision === item.revision &&
            data.source_context_sha256 === item.context.source_context_sha256 && data.source_binding_status === item.source_binding_status;
        const writable = bound && checklist.status === "AVAILABLE" && checklist.writable && item.status !== "CLOSED" &&
            model.writable && !model.saving && !model.needsRefresh && !model.timeline?.dirty && !model.recordChecksDirty && !model.feedbackMutations?.has(item.work_id);
        if (!bound) section.append(notice("업무 개정이나 원천 연결이 바뀌었습니다. 이전 입력을 읽기 전용으로 보존합니다. 최신 질문으로 자동 이월하지 않습니다."));
        if (checklist.status === "STALE") section.append(notice("이전 원천·브리핑 검토에 연결된 보존 기록입니다. 현재 근거로 확인되지 않았으며 답변을 자동 이월하지 않습니다."));
        if (item.status === "CLOSED") section.append(notice("종료된 업무의 질문은 읽기 전용입니다. 답변을 이어 쓰려면 아래 업무 상태에서 ‘조사 중’으로 명시적으로 재개하고 사유와 함께 업무 기록을 저장한 뒤 질문을 다시 조회하세요."));
        if (["UNAVAILABLE", "NOT_SUPPORTED"].includes(checklist.status)) section.append(node("p", "iw-caption", checklist.status === "NOT_SUPPORTED" ?
            "이 대상에는 현재 검토된 AI 질문 체크리스트가 연결되지 않았습니다. 원천 재확인과 기존 조사 업무는 계속할 수 있습니다." :
            "현재 브리핑·검토 근거를 확인하지 못했습니다. 조사 질문이 없거나 조사가 끝났다는 뜻은 아닙니다."));
        if (checklist.binding) {
            section.append(node("p", "iw-caption", `조회 기준: 업무 개정 ${data.work_revision} · ${item.context.subject_type === "observation" ? "접수 관측" : "원 사건"} ${checklist.binding.case_id}`),
                node("p", "iw-caption", `브리핑 검토: ${checklist.binding.review_id} · 원천 SHA-256: ${checklist.binding.source_sha256}`));
        }
        for (const [index, question] of checklist.items.entries()) {
            const response = model.questionResponses?.[question.question_id] || question;
            const row = node("article", "iw-question"), fields = node("fieldset", "iw-question-fields");
            fields.disabled = !writable;
            if (question.target) row.append(node("p", "iw-caption", `조사 대상: ${question.target.label}${question.target.field ? ` · ${question.target.field} = ${question.target.address}` : ""}`));
            row.append(node("h4", "", `${index + 1}. ${question.question}`), ...modelQuestionDetails(question));
            row.append(node("p", "iw-caption", question.evidence_refs.length ?
                `브리핑 근거: ${question.evidence_refs.join(", ")} · 원 사건 AI 근거에서 확인하세요.` : "이 질문에 연결된 브리핑 근거는 없습니다."));
            const statusId = `iw-question-${question.question_id}-status`, statusField = node("div", "iw-field");
            const statusLabel = node("label", "", "조사 상태"), status = node("select"); statusLabel.setAttribute("for", statusId);
            status.setAttribute("id", statusId); status.setAttribute("data-work-question-id", question.question_id); status.setAttribute("data-work-question-field", "status");
            for (const [value, title] of Object.entries(QUESTION_STATUSES)) { const option = node("option", "", title); option.setAttribute("value", value); status.append(option); }
            status.value = response.status; statusField.append(statusLabel, status); fields.append(statusField);
            const answerId = `iw-question-${question.question_id}-answer`, answerField = node("div", "iw-field");
            const answerLabel = node("label", "", "조사 답변 · 미확인은 사유 기록"), answer = node("textarea"); answerLabel.setAttribute("for", answerId);
            answer.setAttribute("id", answerId); answer.setAttribute("rows", "4"); answer.setAttribute("maxlength", "2000");
            answer.setAttribute("data-work-question-id", question.question_id); answer.setAttribute("data-work-question-field", "answer");
            answer.value = response.answer || ""; answerField.append(answerLabel, answer); fields.append(answerField);
            if (question.evidence_refs.length) {
                const refs = node("div", "iw-question-refs"); refs.append(node("p", "iw-caption", "답변에 연결할 기존 브리핑 근거"));
                for (const ref of question.evidence_refs) {
                    const label = node("label", "iw-question-ref"), checkbox = node("input"); checkbox.setAttribute("type", "checkbox");
                    checkbox.setAttribute("data-work-question-id", question.question_id); checkbox.setAttribute("data-work-question-field", "evidence");
                    checkbox.setAttribute("value", ref); checkbox.value = ref; checkbox.checked = response.answer_evidence_refs.includes(ref);
                    label.append(checkbox, node("span", "", ref)); refs.append(label);
                }
                fields.append(refs);
            }
            fields.append(node("p", "iw-caption", "‘근거 기록’은 답변과 기존 참조를 남긴 상태입니다. 확인 완료·검증 성공 판정이 아닙니다. 미조사는 답변과 선택 근거를 비워 두세요."));
            row.append(fields); section.append(row);
        }
        if (checklist.items.length) {
            section.append(node("p", "iw-authority", "질문 답변은 로컬 조사 기록입니다. AI 참고 지식·다른 사건의 근거는 이 사건의 새 실측 증거가 아닙니다. 원 판정·AI 검토·조치 승인은 별도로 유지됩니다."));
            const actions = node("div", "iw-actions"), save = button("질문 기록 저장", "questions-save", item.work_id);
            save.setAttribute("id", "iw-questions-save"); save.disabled = !writable || !model.questionsDirty; actions.append(save);
            const discard = button("미저장 답변 버리고 다시 조회", "questions-discard-reload", item.work_id);
            discard.setAttribute("id", "iw-questions-discard"); discard.disabled = !model.questionsDirty || !!model.saving || !!model.needsRefresh; actions.append(discard);
            section.append(node("p", "iw-caption", "저장 시 아래 업무 입력의 작성자 표시명·기록 사유를 사용합니다. 질문만 별도로 저장하며 업무 상태·다음 행동은 업무 기록 저장에서 반영합니다."), actions);
        }
        return section;
    }
    function form(model, mode) {
        const values = mode === "create" ? model.createForm : model.editForm;
        const result = node("form", "iw-form"), fields = node("fieldset"); fields.disabled = model.saving || model.needsRefresh || !model.writable || !!model.feedbackMutations?.has(model.detail?.work.work_id);
        result.setAttribute("id", `investigation-work-${mode}-form`);
        fields.append(node("legend", "", mode === "create" ? "선택한 원천에서 조사 업무 등록" : "로컬 업무 상태와 맥락 기록"));
        if (mode !== "create") fields.append(field("업무 상태", "status", values.status, mode, STATUSES));
        fields.append(field("작성자 표시명 · 자체 기재", "actor", values.actor, mode, null, true, 80),
            field("기록 사유", "reason", values.reason, mode, null, true), field("담당자 · 선택", "assignee", values.assignee, mode, null, false, 80),
            field("다음 조사 행동 · 선택", "next_action", values.next_action, mode, null, false, 1000),
            field("수동 자산 중요도", "manual_criticality", values.manual_criticality, mode,
                {UNKNOWN: "미확인", STANDARD: "일반", IMPORTANT: "중요", CRITICAL: "핵심"}),
            field("노출 범위", "exposure", values.exposure, mode, {UNKNOWN: "미확인", INTERNAL: "내부", EXTERNAL: "외부"}),
            field("중요도·노출 범위의 근거", "context_reason", values.context_reason, mode, null,
                values.manual_criticality !== "UNKNOWN" || values.exposure !== "UNKNOWN"));
        if (mode !== "create") fields.append(field("종료 요약 · 종료할 때 필수", "closure_summary", values.closure_summary, mode, null, values.status === "CLOSED"));
        const actions = node("div", "iw-actions"), submit = node("button", "iw-button iw-primary", model.saving ? "저장 중" : mode === "create" ? "조사 업무 등록" : "업무 기록 저장");
        submit.setAttribute("type", "submit"); actions.append(submit); fields.append(actions); result.append(fields); return result;
    }
    const TIMELINE_VERDICTS = {TRUE_POSITIVE: "정탐 · 로컬 결론", FALSE_POSITIVE: "오탐 · 로컬 결론", BENIGN: "무해 · 로컬 결론", UNRESOLVED: "미확인 · 추가 조사"};
    const TIME_ROLES = {SOURCE_EVENT_TIME: "원천 발생 시각", MANAGER_RECORD_TIME: "Manager 기록 시각", RECEIVED_OBSERVATION_TIME: "접수 관측 시각", NOT_PROVIDED: "비교 시각 미제공"};
    const SOURCE_BINDINGS = {CURRENT: "이번 조회의 원천 연결 일치", STALE: "보존 자료 · 원천 연결 변경", UNAVAILABLE: "보존 자료 · 현재 원천 미확인", NOT_RECHECKED: "이번 조회에서 원천 재확인 안 함"};
    function timelineOrder(items) {
        return [...items].sort((a, b) => (a.observed_at === null ? Infinity : Date.parse(a.observed_at)) -
            (b.observed_at === null ? Infinity : Date.parse(b.observed_at)) || a.work_id.localeCompare(b.work_id));
    }
    function timelineMetadataLine(item) {
        const metadata = item.metadata, parts = [], provided = key => metadata[key] !== undefined && metadata[key] !== null;
        if (provided("sid")) parts.push(`SID ${metadata.sid}${provided("rev") ? ` / rev ${metadata.rev}` : ""}`);
        else if (provided("rev")) parts.push(`rev ${metadata.rev}`);
        const agent = [metadata.agent_id, metadata.agent_name].filter(value => value !== undefined && value !== null);
        if (agent.length) parts.push(`Agent ${agent.join(" · ")}`);
        const endpoint = (ip, port, label) => provided(ip) ? `${metadata[ip]}${provided(port) ? `:${metadata[port]}` : ""}` : provided(port) ? `${label} port ${metadata[port]}` : null;
        const source = endpoint("src_ip", "src_port", "출발"), destination = endpoint("dst_ip", "dst_port", "목적");
        if (source !== null && destination !== null) parts.push(`${source} → ${destination}`);
        else if (source !== null) parts.push(`출발 ${source}`);
        else if (destination !== null) parts.push(`목적 ${destination}`);
        return parts.join(" · ");
    }
    const relatedFilters = new WeakMap();
    function sameRecordedSource(left, right) {
        return ["subject_type", "origin", "source_origin"].every(key => left[key] === right[key]) &&
            ["source_scope", "agent_id", "agent_name"].every(key => typeof left.metadata[key] === "string" &&
                left.metadata[key].length > 0 && left.metadata[key] === right.metadata[key]);
    }
    function relatedReasons(anchor, candidate) {
        const left = anchor.metadata, right = candidate.metadata, reasons = [];
        for (const [key, label] of [["src_ip", "출발 IP"], ["dst_ip", "목적 IP"], ["agent_ip", "Agent 등록 IP"]]) {
            if (typeof left[key] === "string" && left[key].length > 0 && left[key] === right[key]) reasons.push(`${label} 값 일치: ${left[key]}`);
        }
        if (sameRecordedSource(anchor, candidate)) {
            if (left.sid !== undefined && left.sid !== null && left.sid === right.sid &&
                left.rev !== undefined && left.rev !== null && left.rev === right.rev) reasons.push(`같은 출처의 IDS SID ${left.sid} / rev ${left.rev} 일치`);
            if (typeof left.rule_id === "string" && left.rule_id.length > 0 && left.rule_id === right.rule_id) reasons.push(`같은 출처의 Wazuh 규칙 ${left.rule_id} 일치`);
            if (left.source_scope === "MANAGER_SSH_AUTH_METADATA_ONLY" && left.decoder === "sshd" && right.decoder === "sshd" &&
                typeof left.user_ref === "string" && /^user-sha256:[0-9a-f]{64}$/.test(left.user_ref) && left.user_ref === right.user_ref &&
                [left.auth_outcome, right.auth_outcome].every(value => ["SUCCESS", "FAILURE"].includes(value))) {
                reasons.push(`같은 원천 내 가명 계정 참조 일치 · Wazuh 분류 ${left.auth_outcome} ↔ ${right.auth_outcome}`);
            }
        }
        return reasons;
    }
    function workNavigationBlock(model, anchor) {
        const current = model.detail?.work;
        if (model.selected !== anchor.work_id || current?.work_id !== anchor.work_id || current.revision !== anchor.revision ||
            current.context.source_context_sha256 !== anchor.context.source_context_sha256) return "조사 기준이 바뀌었습니다. 현재 업무에서 다시 선택하세요.";
        if (model.saving || model.detailLoading || model.contextLoading || model.feedbackMutations?.size || model.observationMutations?.size) return "현재 조회·저장이 끝난 뒤 이동하세요.";
        if (model.timeline?.dirty || model.questionsDirty) return "미저장 비교·질문 입력을 유지했습니다. 저장하거나 기존 폐기 버튼으로 명시적으로 정리한 뒤 이동하세요.";
        if (model.recordChecksDirty) return "미저장 기록 확인을 유지했습니다. 저장하거나 해당 입력을 명시적으로 폐기한 뒤 이동하세요.";
        const form = model.editForm;
        if (form && (String(form.reason ?? "") !== "" || String(form.actor ?? "") !== "" && form.actor !== current.actor ||
            ["status", "assignee", "next_action", "closure_summary", "manual_criticality", "exposure", "context_reason"].some(key =>
                String(form[key] ?? "") !== String(current[key] ?? (["manual_criticality", "exposure"].includes(key) ? "UNKNOWN" : ""))))) {
            return "미저장 업무 입력을 유지했습니다. 업무를 저장하거나 해당 입력을 직접 정리한 뒤 이동하세요.";
        }
        return null;
    }
    function guardedWorkOpen(model, anchor, id, feedback) {
        const open = button("이 업무 열기", "open", id);
        open.onclick = event => {
            const blocked = workNavigationBlock(model, anchor);
            if (blocked) { event.preventDefault(); event.stopImmediatePropagation(); feedback.textContent = blocked; }
        };
        return open;
    }
    function relatedWorkNavigation(model, item, data) {
        const section = node("section", "iw-section iw-related-work"), filters = node("div", "iw-actions"), list = node("div", "iw-timeline-choices");
        const feedback = node("p", "iw-caption"); feedback.setAttribute("role", "status"); feedback.setAttribute("aria-live", "polite");
        section.append(node("h4", "", "관련 등록 업무 찾아보기"), node("p", "iw-caption",
            "제공된 같은 역할의 주소·같은 출처의 규칙 값만 비교합니다. 주소 일치는 자산 신원이나 같은 공격의 증명이 아닙니다. 필터는 아래 비교 선택·미저장 입력을 바꾸지 않습니다."));
        const choices = timelineOrder(data.candidates).map(candidate => ({candidate, reasons: relatedReasons(data.anchor, candidate), sameSource: sameRecordedSource(data.anchor, candidate)}));
        const buttons = new Map(), labels = {RELATED: "관련 값 일치", ALL: "전체 등록 업무", SOURCE: "같은 출처"};
        function show(filter) {
            relatedFilters.set(data, filter); list.replaceChildren();
            for (const [key, control] of buttons) { control.setAttribute("aria-pressed", key === filter ? "true" : "false"); control.className = `iw-button${key === filter ? " iw-primary" : ""}`; }
            const visible = choices.filter(value => filter === "ALL" || (filter === "SOURCE" ? value.sameSource : value.reasons.length > 0));
            list.append(node("p", "iw-caption", `표시 ${visible.length} / 다른 등록 업무 ${choices.length} · 현재 원천·신원을 재확인한 집계가 아닙니다.`));
            if (!visible.length) list.append(node("p", "iw-caption", "이 필터에서 명시적으로 일치한 보존 업무가 없습니다. 전체 등록 업무에서 직접 살펴볼 수 있으며 안전·관련 사건 없음 판정은 아닙니다."));
            for (const {candidate, reasons, sameSource} of visible) {
                const row = node("article", "iw-timeline-choice"); row.setAttribute("data-work-related-id", candidate.work_id);
                const heading = node("div", "iw-actions"); heading.append(node("h5", "", candidate.title), guardedWorkOpen(model, item, candidate.work_id, feedback));
                row.append(heading, node("p", "iw-caption", `${ORIGINS[candidate.origin]} · ${candidate.source_origin} · ${SOURCE_BINDINGS[candidate.source_binding_status]}`),
                    node("p", "iw-caption", `${candidate.observed_at || "시각 미제공"} · ${TIME_ROLES[candidate.observed_at_role]} · 업무 개정 ${candidate.work_revision}`));
                const metadataLine = timelineMetadataLine(candidate); if (metadataLine) row.append(node("p", "iw-caption", metadataLine));
                for (const reason of reasons) row.append(node("p", "iw-caption", reason));
                if (!reasons.length) row.append(node("p", "iw-caption", "같은 역할의 주소·규칙·가명 참조 일치 근거 미제공"));
                if (sameSource) row.append(node("p", "iw-caption", "같은 보존 출처 범위 · 현재 원천 재확인 아님"));
                if (candidate.metadata.user_ref) row.append(node("p", "iw-caption", "가명 참조는 이 원천의 분류 비교용이며 사람의 신원·다른 원천의 계정 연결이 아닙니다."));
                list.append(row);
            }
        }
        for (const [key, label] of Object.entries(labels)) {
            const control = node("button", "iw-button", label); control.setAttribute("type", "button"); control.setAttribute("data-work-related-filter", key);
            control.onclick = () => show(key); buttons.set(key, control); filters.append(control);
        }
        section.append(filters, node("p", "iw-caption", "같은 출처는 자료 유형·자료 구분·원천 범위·Agent ID·이름이 모두 제공되어 일치할 때만 표시합니다."), list, feedback);
        show(relatedFilters.get(data) || "RELATED"); return section;
    }
    function timelineItem(item, anchorId) {
        const row = node("li", "iw-timeline-event"), heading = node("div", "iw-actions");
        const open = button(item.work_id === anchorId ? "현재 조사 기준" : "이 업무 열기", "open", item.work_id);
        if (item.work_id === anchorId) open.disabled = true;
        heading.append(node("h4", "", item.title), open); row.append(heading);
        row.append(node("p", "iw-caption", `${item.observed_at || "시각 미제공"} · ${TIME_ROLES[item.observed_at_role]}`),
            node("p", "iw-caption", `${ORIGINS[item.origin]} · ${item.source_origin} · ${SOURCE_BINDINGS[item.source_binding_status]}`),
            node("p", "iw-caption", `보존 업무 개정 ${item.work_revision} · ${item.work_id}`));
        if (item.selection_revision_status !== "CURRENT") row.append(notice(item.selection_revision_status === "REVISION_CHANGED" ?
            `선택 당시 개정과 현재 업무 개정 ${item.current_work_revision}이 다릅니다. 보존된 비교 자료를 현재 자료로 바꾸지 않습니다.` : "선택 당시 보존 자료입니다. 현재 업무 개정을 확인하지 못했습니다."));
        const facts = node("dl", "iw-facts");
        const labels = {agent_id: "Agent", agent_name: "Agent 이름", src_ip: "출발 IP", src_port: "출발 port", dst_ip: "목적 IP", dst_port: "목적 port", rule_id: "Wazuh 규칙", sid: "IDS SID", rev: "규칙 rev",
            http_method: "HTTP 메서드", http_status: "HTTP 코드", auth_outcome: "Wazuh 인증 분류", observed_rules: "관측 규칙"};
        for (const [key, label] of Object.entries(labels)) {
            const value = item.metadata[key]; if (value === undefined || value === null) continue;
            facts.append(node("dt", "", label), node("dd", "", Array.isArray(value) ? value.join(", ") : value));
        }
        facts.append(node("dt", "", "원천 판정 · 해당 원천 범위"), node("dd", "", item.source_verdict || "미제공"),
            node("dt", "", "분류 결과 · 원천 판정과 별도"), node("dd", "", item.classification_verdict || "미제공"));
        for (const [key, label] of [["synthetic_marker_present", "원천 합성 표식"], ["unknown_marker_present", "원천 미확인 표식"]]) {
            const value = item.metadata[key]; facts.append(node("dt", "", label), node("dd", "", value === true ? "있음" : value === false ? "없음으로 제공됨" : "미제공"));
        }
        row.append(facts);
        if (item.note) row.append(node("p", "iw-timeline-note", item.note));
        if (item.evidence_refs.length) row.append(node("p", "iw-caption", `보존 참조: ${item.evidence_refs.join(", ")}${item.evidence_refs_truncated ? " · 일부 참조만 표시" : ""}`));
        row.append(node("p", "iw-caption", `원천 맥락 SHA-256 ${item.source_context_sha256}`));
        return row;
    }
    function timelineInput(label, key, value, maximum, workId = null) {
        const wrap = node("div", "iw-field"), id = `iw-timeline-${key}${workId ? `-${workId}` : ""}`;
        const caption = node("label", "", label), input = node("textarea"); caption.setAttribute("for", id);
        input.setAttribute("id", id); input.setAttribute("rows", key === "note" ? "2" : "4"); input.setAttribute("maxlength", maximum);
        input.setAttribute("data-work-timeline-field", key); if (workId) input.setAttribute("data-timeline-work-id", workId);
        input.value = value; wrap.append(caption, input); return wrap;
    }
    function retainedFieldComparison(data) {
        const section = node("section", "iw-section iw-field-comparison");
        section.setAttribute("aria-label", "보존 필드 비교");
        section.append(node("h4", "", "보존 필드 비교"),
            node("p", "iw-caption", "저장된 선택의 값만 대조합니다. 같은 주소·포트·가까운 시각만으로 같은 흐름·사건·현재 자산 신원을 확정하지 않습니다."),
            node("p", "iw-caption", "주소 표기는 정규화하고 시각은 같은 역할끼리 UTC 기준으로 비교합니다. 미제공끼리는 일치가 아닙니다. 작성 중인 선택은 저장한 뒤 반영됩니다."));
        const labels = {SAME_VALUE: "값 일치", DIFFERENT_VALUE: "값 다름", MISSING_BOTH: "양쪽 미제공", MISSING_ANCHOR: "기준 업무 미제공", MISSING_SELECTED: "선택 업무 미제공"};
        if (!data.field_comparisons.length) section.append(node("p", "iw-caption", "저장된 비교 대상이 없습니다. 아래에서 다른 등록 업무를 명시 선택할 수 있습니다."));
        for (const comparison of data.field_comparisons) {
            const selected = data.timeline.selected.find(item => item.work_id === comparison.selected_work_id);
            const article = node("article", "iw-comparison-pair"), table = node("table", "iw-table"), header = node("tr"), body = node("tbody");
            article.append(node("h5", "", selected.title), node("p", "iw-caption", `선택 당시 개정 ${selected.work_revision} · ${selected.source_origin} · ${SOURCE_BINDINGS[selected.source_binding_status]} · 이 표로 동일 사건을 확정하지 않음`));
            table.setAttribute("aria-label", `${selected.title} 필드 비교`);
            for (const text of ["항목", "기준 업무", "선택 업무", "비교"]) { const cell = node("th", "", text); cell.setAttribute("scope", "col"); header.append(cell); }
            const head = node("thead"); head.append(header); table.append(head);
            for (const field of comparison.fields) {
                const row = node("tr"), relation = labels[field.relation] + (field.delta_seconds === null ? "" : ` · 선택−기준 ${field.delta_seconds >= 0 ? "+" : ""}${field.delta_seconds}초`);
                for (const value of [field.label, field.anchor_value, field.selected_value, relation]) row.append(node("td", "", value === null ? "미제공" : String(value)));
                body.append(row);
            }
            table.append(body); article.append(table); section.append(article);
        }
        return section;
    }
    function timelinePanel(model, item) {
        const section = node("section", "iw-section iw-timeline"), view = model.timeline;
        if (["AI_DECEPTION_CANARY_LEAK", "AI_DECEPTION_CANARY_CHECKED"].includes(item.context.native_facts?.observation?.signature)) section.append(
            node("p", "iw-authority", "Canary 결론의 판정 대상: 요청별 출력 경계 관측. 정탐은 실제 비밀 유출·서비스 침해 성공을 뜻하지 않습니다. 분석 사유에 판정 대상·확인 사실·미확인·근거를 명시하세요. 대응 권고는 다음 조사 행동에 별도 저장하며 운영 승인으로 처리하지 않습니다."));
        const controls = node("div", "iw-actions"), load = button(view?.data ? "비교 자료 다시 조회" : "조사 타임라인 열기", "timeline-load", item.work_id);
        load.disabled = !!view?.loading || !!model.saving || !!model.detailLoading;
        controls.append(node("h3", "", "조사 타임라인 · 분석가 결론"), load); section.append(controls,
            node("p", "iw-caption", "현재 업무를 기준으로 다른 등록 업무를 최대 8개 비교합니다. 원천 발생·Manager 기록·접수 시각의 역할을 구분하며 시간순 나열만으로 같은 사건이나 인과관계가 성립하지 않습니다."),
            node("p", "iw-caption", "로컬 분석가 결론은 원천 판정·AI 초안 검토·조치 승인과 별개입니다. 기존 AI 초안이 이 타임라인을 읽었다는 뜻은 아닙니다."));
        if (!view || view.workId !== item.work_id) { section.append(node("p", "iw-caption", "명시적으로 열면 이미 등록된 업무의 보존 맥락을 비교할 수 있습니다. 새 원천 수집이나 업무 자동 등록은 없습니다.")); return section; }
        if (view.error) section.append(notice(view.error, "error"));
        if (view.loading) { section.append(node("p", "iw-caption", "등록된 비교 자료와 보존 결론을 읽고 있습니다.")); return section; }
        if (!view.data || !view.form) { section.append(node("p", "iw-caption", "비교 자료를 확인하지 못했습니다. 기존 조사와 보고서는 계속 사용할 수 있습니다.")); return section; }
        const data = view.data, timeline = data.timeline, formValues = view.form;
        const bound = view.workRevision === item.revision && view.sourceSha === item.context.source_context_sha256 && data.work_revision === item.revision;
        const writable = bound && !view.needsRefresh && timeline.writable && model.writable && !model.saving && !model.needsRefresh && item.status !== "CLOSED" && !model.questionsDirty && !model.recordChecksDirty &&
            !model.feedbackMutations?.has(item.work_id) && !model.observationMutations?.has(item.work_id);
        if (!bound || view.needsRefresh) section.append(notice("업무 개정이나 비교 기준이 바뀌었습니다. 미저장 입력은 유지하며 최신 자료에 자동 이월하지 않습니다."));
        if (item.status === "CLOSED") section.append(notice("종료된 업무의 비교와 분석가 결론은 읽기 전용입니다. 업무를 명시적으로 재개한 뒤 다시 조회하세요."));
        if (model.questionsDirty) section.append(notice("질문 답변을 작성 중입니다. 질문을 저장하거나 입력을 명시적으로 폐기한 뒤 비교 자료를 편집하세요."));
        if (model.recordChecksDirty) section.append(notice("기록 확인을 작성 중입니다. 기록을 저장하거나 입력을 명시적으로 폐기한 뒤 비교 자료를 편집하세요."));
        if (timeline.status === "RETAINED_WITH_CHANGES") section.append(notice("현재 원천 연결 또는 업무 개정을 다시 확인해야 합니다. 저장한 비교와 결론은 보존 자료로 읽을 수 있습니다."));
        const sequence = node("ol", "iw-timeline-events");
        for (const value of timelineOrder([data.anchor, ...timeline.selected])) sequence.append(timelineItem(value, item.work_id));
        section.append(sequence, retainedFieldComparison(data));
        if (timeline.analyst_assessment) {
            const saved = timeline.analyst_assessment, conclusion = node("div", "iw-timeline-conclusion");
            conclusion.append(node("h4", "", "보존된 로컬 분석가 결론"), node("p", "", TIMELINE_VERDICTS[saved.verdict]), node("p", "", saved.reason),
                node("p", "iw-caption", `근거 업무: ${saved.evidence_work_ids.join(", ")} · LOCAL_SELF_REPORTED · 원천 판정 변경 없음 · 조치 승인 없음`));
            section.append(conclusion);
        } else section.append(node("p", "iw-caption", "저장된 비교 선택·분석가 결론이 없습니다. 원천의 판정이 비어 있다는 의미는 아닙니다."));
        section.append(relatedWorkNavigation(model, item, data));
        const form = node("form", "iw-form"), fields = node("fieldset"); form.setAttribute("id", "investigation-work-timeline-form"); fields.disabled = !writable;
        fields.append(node("legend", "", "비교 선택과 별도 로컬 결론 기록"), node("p", "iw-caption", "아래 선택은 저장 전 미리보기입니다. 원 판정과 기존 AI 입력·검토를 변경하지 않습니다."));
        const candidateList = node("div", "iw-timeline-choices");
        for (const candidate of timelineOrder(data.candidates)) {
            const choice = node("div", "iw-timeline-choice"), label = node("label", "iw-question-ref"), checkbox = node("input");
            checkbox.setAttribute("type", "checkbox"); checkbox.setAttribute("data-work-timeline-field", "selection"); checkbox.setAttribute("data-timeline-work-id", candidate.work_id);
            checkbox.checked = Object.hasOwn(formValues.selected, candidate.work_id);
            label.append(checkbox, node("span", "", `${candidate.title} · 개정 ${candidate.work_revision} · ${ORIGINS[candidate.origin]}`));
            choice.append(label, node("p", "iw-caption", `${candidate.observed_at || "시각 미제공"} · ${TIME_ROLES[candidate.observed_at_role]} · 이번 조회에서 원천 재확인 안 함`));
            const metadataLine = timelineMetadataLine(candidate);
            if (metadataLine) choice.append(node("p", "iw-caption", metadataLine));
            if (checkbox.checked) {
                const selected = formValues.selected[candidate.work_id];
                if (selected.expected_revision !== candidate.work_revision) choice.append(notice("선택 당시 업무 개정입니다. 현재 개정으로 비교하려면 선택을 해제한 뒤 다시 선택하고 분석 사유를 확인하세요."));
                choice.append(timelineInput("이 업무를 비교하는 이유 · 선택", "note", selected.note, 1000, candidate.work_id));
            }
            candidateList.append(choice);
        }
        for (const id of Object.keys(formValues.selected).filter(value => !data.candidates.some(candidate => candidate.work_id === value))) {
            const missing = node("div", "iw-timeline-choice"), remove = button("미확인 비교 선택 해제", "timeline-remove"); remove.setAttribute("data-timeline-work-id", id);
            missing.append(notice(`현재 목록에서 확인하지 못한 보존 선택 ${id}`), remove); candidateList.append(missing);
        }
        if (!data.candidates.length) candidateList.append(node("p", "iw-caption", "비교할 다른 등록 업무가 없습니다. 현재 조사 기준만으로도 결론을 남길 수 있으며 자료를 자동 생성하지 않습니다."));
        fields.append(candidateList);
        const verdictId = "iw-timeline-verdict", verdictWrap = node("div", "iw-field"), verdictLabel = node("label", "", "분석가 결론 · 원천 판정과 별도"), verdict = node("select");
        verdictLabel.setAttribute("for", verdictId); verdict.setAttribute("id", verdictId); verdict.setAttribute("data-work-timeline-field", "verdict");
        for (const [value, label] of Object.entries(TIMELINE_VERDICTS)) { const option = node("option", "", label); option.setAttribute("value", value); verdict.append(option); }
        verdict.value = formValues.verdict; verdictWrap.append(verdictLabel, verdict); fields.append(verdictWrap,
            timelineInput("분석 사유 · 확인한 범위와 남은 한계", "assessment_reason", formValues.assessment_reason, 2000));
        const references = node("div", "iw-question-refs"); references.append(node("p", "iw-caption", "이 결론의 근거 업무를 명시적으로 선택하세요. 근거 선택은 원천 승인이나 현재 침해 증명이 아닙니다."));
        for (const id of [item.work_id, ...Object.keys(formValues.selected)]) {
            const candidate = id === item.work_id ? data.anchor : data.candidates.find(value => value.work_id === id) || timeline.selected.find(value => value.work_id === id);
            const label = node("label", "iw-question-ref"), checkbox = node("input"); checkbox.setAttribute("type", "checkbox");
            checkbox.setAttribute("data-work-timeline-field", "evidence"); checkbox.setAttribute("data-timeline-work-id", id); checkbox.checked = formValues.evidence_work_ids.includes(id);
            label.append(checkbox, node("span", "", `${id === item.work_id ? "현재 조사" : "비교 업무"} · ${candidate?.title || id}`)); references.append(label);
        }
        fields.append(references, node("p", "iw-caption", "작성자 표시명과 기록 사유는 아래 기존 업무 폼에서 입력합니다. 비교 저장은 다른 업무 입력을 덮어쓰지 않으며 보고서에는 별도 기록으로 연결됩니다."));
        const actions = node("div", "iw-actions"), save = node("button", "iw-button iw-primary", model.saving ? "저장 중" : "비교와 분석가 결론 저장");
        save.setAttribute("id", "iw-timeline-save"); save.setAttribute("type", "button"); save.setAttribute("data-work-action", "timeline-save"); save.disabled = !writable || !view.dirty; actions.append(save); fields.append(actions); form.append(fields); section.append(form);
        const discard = button("비교 입력만 폐기하고 다시 조회", "timeline-discard-reload", item.work_id); discard.setAttribute("id", "iw-timeline-discard");
        discard.disabled = !!model.saving || !!view.loading || !view.dirty && !view.needsRefresh && bound; section.append(discard);
        if (view.dirty) section.append(notice("미저장 비교 입력이 있습니다. 저장하거나 위 버튼으로 명시적으로 폐기하기 전에는 다른 업무 선택과 업무·질문 저장을 보류합니다."));
        for (const limitation of data.limitations) section.append(node("p", "iw-caption", limitation));
        return section;
    }
    function renderDetail(target, model) {
        target.replaceChildren();
        if (model.detailLoading || model.contextLoading) { target.append(node("p", "iw-caption", "선택한 조사 업무의 원천과 이력을 읽고 있습니다.")); return; }
        if (model.error) target.append(notice(model.error, "error"));
        if (model.notice) target.append(notice(model.notice, "info"));
        if (model.needsRefresh) target.append(notice("저장 결과나 개정 번호를 다시 확인해야 합니다. 입력은 유지됩니다. 다시 조회한 뒤 명시적으로 저장하세요."));
        if (model.detail) {
            const item = model.detail.work;
            const header = node("header", "iw-detail-heading"); header.append(node("h2", "", "조사 업무 기록"), badge(item.status, "status"),
                node("p", "iw-caption", `개정 ${item.revision} · ${item.work_id}`), button("원천·업무 다시 조회", "refresh-detail", item.work_id), button("업무 부록 내려받기", "report", item.work_id));
            target.append(header, sourceContext(item.context), priority(item));
            if (item.context.subject_type === "observation") {
                const intelligence = node("section", "iw-section iw-observation-intelligence");
                intelligence.setAttribute("id", "work-observation-intelligence"); intelligence.setAttribute("aria-label", "보존 관측 인텔리전스와 AI 검토");
                target.append(intelligence);
            }
            target.append(timelinePanel(model, item), handoffPanel(model, item), recordChecksPanel(model, item), questionChecklist(model, item));
            if (item.context.subject_type === "observation") {
                const feedback = node("section", "iw-section iw-observation-feedback");
                feedback.setAttribute("id", "work-observation-feedback"); feedback.setAttribute("aria-label", "검토 답변과 미적용 개선 후보"); target.append(feedback);
            }
            target.append(form(model, "edit"));
            const history = node("section", "iw-section iw-history"); history.append(node("h3", "", "변경 이력 · 보존 기록"));
            for (const entry of model.detail.history) {
                const line = node("article", "iw-history-entry"); line.append(node("h4", "", `개정 ${entry.revision} · ${STATUSES[entry.status]}`),
                    node("p", "", `${entry.actor} · ${entry.recorded_at_utc ?? entry.updated_at_utc}`), node("p", "", entry.reason));
                line.append(node("p", "iw-caption", `담당자: ${entry.assignee || "미지정"} · 다음 조사: ${entry.next_action || "미기록"}`),
                    node("p", "iw-caption", `기록된 맥락: ${entry.manual_criticality} / ${entry.exposure} · 당시 권고: ${PRIORITIES[entry.priority.level]}`));
                if (entry.context_reason) line.append(node("p", "iw-caption", `맥락 근거: ${entry.context_reason}`));
                if (entry.closure_summary) line.append(node("p", "", `종료 요약: ${entry.closure_summary}`));
                history.append(line);
            }
            target.append(history);
        } else if (model.context) {
            target.append(sourceContext(model.context.source));
            if (model.context.store_status !== "AVAILABLE") target.append(notice("원천 자료는 확인했지만 업무 저장소 연결은 미확인입니다. 현재 등록할 수 없습니다."));
            if (model.needsRefresh) target.append(button("등록 원천 다시 조회", "refresh-context"));
            if (model.context.existing_work_id) target.append(notice("이 대상에 등록된 조사 업무가 있습니다. 기존 기록을 열어 이어서 확인하세요."), button("기존 업무 열기", "open", model.context.existing_work_id));
            else target.append(form(model, "create"));
        } else {
            target.append(node("p", "iw-caption", "등록된 업무를 선택하세요. 새 업무는 수신 기록·사례·자산을 선택한 뒤 명시적으로 등록합니다."));
            if (model.subject) target.append(button("등록 원천 다시 조회", "refresh-context"));
        }
        target.append(node("p", "iw-authority", authority));
    }
    function render(target, model) {
        if (!target) return;
        const shell = node("div", "iw-shell"), toolbar = node("header", "iw-toolbar");
        toolbar.append(node("div", "", "직접 등록한 조사 업무"), button("업무 목록 다시 조회", "refresh"));
        if (model.listError) toolbar.append(notice(model.listError, "error"));
        const layout = node("div", "iw-layout"), queue = node("section", "iw-queue"), detail = node("section", "iw-detail");
        queue.append(node("h2", "", "조사 업무 목록"));
        if (model.loading) queue.append(node("p", "iw-caption", "등록된 업무를 읽고 있습니다."));
        else if (!model.list) queue.append(node("p", "iw-caption", "업무 저장소의 등록 범위는 미확인입니다. 사례나 자산을 자동 등록하지 않습니다."));
        else {
            const table = node("table", "iw-table"), head = node("thead"), headRow = node("tr"), body = node("tbody");
            for (const label of ["조사 대상", "업무 상태", "우선순위", "담당자", "개정"]) headRow.append(node("th", "", label)); head.append(headRow);
            for (const item of model.list.works) {
                const row = node("tr"), title = node("td"), state = node("td"), rank = node("td");
                title.append(button(item.context.title, "open", item.work_id), node("p", "iw-caption", `${item.context.subject_id} · ${ORIGINS[item.context.origin]}`));
                state.append(badge(item.status, "status")); rank.append(badge(item.priority.level, "priority"));
                row.append(title, state, rank, node("td", "", item.assignee || "미지정"), node("td", "", item.revision)); body.append(row);
            }
            table.append(head, body); const wrap = node("div", "iw-table-wrap"); wrap.append(table); queue.append(wrap);
            if (!model.list.works.length) queue.append(node("p", "iw-caption", "직접 등록한 업무가 없습니다. 보존 사례 수를 업무 수로 대신하지 않습니다."));
        }
        renderDetail(detail, model); layout.append(queue, detail); shell.append(toolbar, layout); target.replaceChildren(shell);
    }
    function renderSummary(target, model) {
        if (!target) return;
        const section = node("section", "iw-summary"); section.append(node("h2", "", "등록된 조사 업무"));
        if (model.loading) section.append(node("p", "iw-caption", "업무 목록을 확인하고 있습니다."));
        else if (model.list) { const counts = model.list.counts;
            section.append(node("p", "", `전체 ${counts.total} · 미착수 ${counts.new} · 조사 중 ${counts.in_progress} · 추가 확인 ${counts.waiting} · 조사 종료 ${counts.closed}`));
            const summary = model.list.followup_summary;
            if (summary) {
                const followup = node("div", "iw-followup-summary"), questions = summary.question_counts;
                followup.append(node("p", "", `미종료 업무에 저장된 AI 채택 질문 ${questions.saved} · 미조사 ${questions.not_started} · 미확인 ${questions.unknown} · 조사 중 ${questions.in_progress} · 근거 기록 ${questions.evidence_recorded}`),
                    node("p", "iw-caption", `관측 개선 후보 ${summary.candidate_count === null ? "수 미확인" : `${summary.candidate_count}${summary.candidates_status === "PARTIAL" ? " (조회된 기록만)" : ""}`}${summary.candidates_status === "PARTIAL" ? " · 후보 저장 상태 미확인" : summary.candidates_status === "NOT_CONFIGURED" ? " · 저장 연결 없음" : " · 미종료 관측 업무의 보존 후보"}`),
                    node("p", "iw-caption", "AI 채택 질문과 미적용 후보만 집계합니다. 수동 ‘기록 확인’은 별도이며 이 수치에 포함하지 않습니다. 현재 AI 채택·근거 연결을 재확인한 수치는 아닙니다. ‘근거 기록’은 조사 완료·검증 성공 판정이 아닙니다."));
                for (const [heading, ids] of [["추가 조사가 남은 업무", summary.unresolved_work_ids], ["보존 후보가 있는 관측 업무", summary.proposal_work_ids]]) {
                    if (!ids.length) continue;
                    const links = node("div", "iw-actions"); links.append(node("span", "iw-caption", heading));
                    for (const id of ids.slice(0, 6)) { const item = model.list.works.find(work => work.work_id === id); if (item) links.append(button(item.context.title, "open", id)); }
                    if (ids.length > 6) links.append(node("span", "iw-caption", `등록 업무 ${ids.length}개 중 6개 표시 · 전체 업무에서 나머지 확인`));
                    followup.append(links);
                }
                section.append(followup);
            } else if (model.list.followupSummaryError) section.append(node("p", "iw-caption", "AI 채택 질문·후속 후보 집계는 미확인입니다. 수동 ‘기록 확인’과 등록 업무 수는 별도로 유지합니다."));
        } else section.append(node("p", "iw-caption", model.loading ? "업무 목록을 확인하고 있습니다." : "등록 업무 수 미확인 · 사례를 자동 등록하지 않습니다."));
        section.append(button("조사 업무 열기", "navigate")); target.replaceChildren(section);
        globalThis.AegisCanaryWorkSummary?.render(document.getElementById("canary-work-summary"), model);
    }
    globalThis.AegisInvestigationWork = Object.freeze({render, renderSummary});
})();
