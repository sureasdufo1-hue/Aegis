/* Measured-evidence console. Historical records never become live metrics. */
(() => {
    "use strict";

    const HISTORY = "HISTORICAL_MEASURED";
    const SCOPE = "HISTORICAL_MEASURED_EVIDENCE_ONLY";
    const CASE_ID = /^[a-z][a-z0-9-]{0,79}$/;
    const ASSET_ID = /^[a-z][a-z0-9-]{0,95}$/;
    const HASH = /^[a-f0-9]{64}$/;
    const OBSERVATION_ID = /^obs-[a-f0-9]{64}$/;
    const OBSERVATION_PLAYBOOK = "playbooks/supplements/04_observation_reviewed_followup_2026-11-28.md";
    const OBSERVATION_PLAYBOOK_ROUTE = "04-observation-reviewed-followup";
    const OBSERVATION_SECTION_REFERENCE_SHA = "6a892e30af61ac9a54caffd229cc888b4bb17df09132e927a321752ec30a9ba6";
    const REVIEW_ID = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/i;
    const isImprovementHash = value => typeof value === "string" && HASH.test(value);
    const isImprovementReviewId = value => typeof value === "string" && REVIEW_ID.test(value);
    const IMPROVEMENT_KINDS = Object.freeze({PLAYBOOK_UPDATE: "조사 절차 개선", DETECTION_TUNING: "탐지 조정 검토"});
    const PLAYBOOK_PATHS = new Set(["playbooks/01_port_scan_investigation.md", "playbooks/03_web_attack_investigation.md"]);
    const AI_CASES = new Set(["web-sql-20261125", "diagnostic-20261124"]);
    const IMPROVEMENT_CASES = new Set(["web-sql-20261125", "diagnostic-20261124", "web-sql-20261126-01"]);
    const WEB_IMPROVEMENT_CASES = new Set(["web-sql-20261125", "web-sql-20261126-01"]);
    const BRIEFING_IMPROVEMENT_CASES = new Set(["web-sql-20261126-01"]);
    const REVIEWED_QUESTION_CANDIDATE = "98cc02215eaeaaf774d0ea4bbac52319ffae3057a01250796d0ba96fc74cc8bd";
    const CURRENT_LINK_BASIS = "EXACT_CURRENT_SOURCE_TO_REVERIFIED_RETAINED_CASE";
    const PAGES = {
        overview: ["SOC Dashboard", "SSH · 중요 Syslog · 웹 · IDS 경보로 자산의 현재 보안 상태를 파악합니다."],
        deception: ["Deception SOC", "웹·비웹 가짜 미끼와 Azure Cowrie 허니팟으로 공격자를 유인하고 커널 TTL 자동 차단·EDL 피드로 선제 대응합니다."],
        intelligence: ["AI for Sec", "자가 보안 감사(CTEM), AI 사건 브리핑, 연관 위협 탐색으로 보안 운영을 고도화합니다."],
        "sec-for-ai": ["Sec for AI", "AI Prompt Canary 유출 감시, TLS DLP, 사전 RAG ACL, HITL 2인 승인으로 AI 시스템을 보호합니다."],
        alerts: ["경보 · 사건", "지금까지 탐지된 보안 경보와 조사 사례를 한곳에서 살펴봅니다."],
        investigation: ["조사 작업대", "선택한 사건의 발생 시각, 탐지 규칙, 패킷 근거를 자세히 분석합니다."],
        assets: ["자산 · 통합 결과", "관리 중인 서버별 보안 상태와 연결된 원본 근거를 확인합니다."],
        evidence: ["실증 기록", "보안 테스트와 관제 시점에 확보해 둔 원본 증적 보관함입니다."],
        work: ["조사 업무", "진행 중인 보안 조사, 교대 요약, AI 카나리 감시 기록을 관리합니다."],
        collection: ["수집 로그", "Wazuh와 ELK에 들어온 실시간 보안 로그를 조건별로 바로 조회합니다."],
    };
    const state = {view: "overview", scope: "current", snapshot: null, detail: null,
        selectedCase: null, currentCaseHandoff: null, loading: false, caseLoading: false, error: null, caseError: null,
        snapshotController: null, caseController: null, snapshotEpoch: 0, caseEpoch: 0,
        expiryTimer: null, expiryDeadline: null, locallyExpired: false, snapshotRequestAt: null,
        receivedTimer: null, receivedDeadline: null, readerOperationsTimer: null, readerOperationsExpired: false,
        currentCorrelation: {candidate: null, observation: null},
        ai: null, aiController: null, aiEpoch: 0, aiMutations: new Set(),
        briefing: null, briefingController: null, briefingEpoch: 0, briefingMutations: new Set(),
        improvements: null, improvementController: null, improvementEpoch: 0, improvementMutations: new Set(),
        relations: null, relationController: null, relationEpoch: 0, relationLoading: false, relationError: null,
        relationFilters: {asset: null, behavior: null, case_id: null},
        workspace: {overview: null, briefings: [], loading: false, aiLoading: false, error: null, search: "",
            controller: null, epoch: 0, aiChecked: null, aiTotal: null},
        collectionLogs: {data: null, loading: false, error: null, expired: false, filter: "ALL", controller: null, epoch: 0, expiryTimer: null, expiryEpoch: 0, expiryDeadline: null},
        elkRuntime: {data: null, loading: false, error: null, expired: false, controller: null, epoch: 0, expiryEpoch: 0, expiryTimer: null, expiryDeadline: null},
        elkLogs: {data: null, loading: false, error: null, expired: false, provenance: "NOT_VERIFIED", start: "", end: "", agentId: "", ruleId: "", controller: null, epoch: 0, expiryEpoch: 0, expiryTimer: null, expiryDeadline: null,
            workStatus: null, workStatusController: null, workStatusEpoch: 0},
        work: {list: null, detail: null, context: null, subject: null, selected: null, loading: false, detailLoading: false, contextLoading: false,
            listError: null, error: null, notice: null, writable: false, saving: false, needsRefresh: false, createForm: null, editForm: null,
            revision: null, registrationSource: null, listEpoch: 0, detailEpoch: 0, contextEpoch: 0, listController: null, detailController: null, contextController: null, mutations: new Set(),
            handoff: null, handoffLoading: false, handoffError: null, handoffController: null, handoffEpoch: 0,
            assetImpactGuide: null, assetImpactGuideNotice: null,
            questions: null, questionResponses: null, questionsDirty: false, questionsLoading: false, questionsError: null,
            questionsController: null, questionsEpoch: 0,
            recordChecks: null, recordCheckResponses: null, recordChecksTopic: "", recordChecksDirty: false,
            recordChecksLoading: false, recordChecksError: null, recordChecksController: null, recordChecksEpoch: 0,
            timeline: null, timelineController: null, timelineEpoch: 0,
            observationIntel: null, observationController: null, observationEpoch: 0, observationMutations: new Set(),
            observationFeedback: null, feedbackController: null, feedbackEpoch: 0, feedbackMutations: new Set()},
        assets: {origin: "measured", overview: null, selected: null, detail: null, report: null,
            section: null, referenceId: null, rowLimit: 12, aiOpen: false,
            loading: false, detailLoading: false, error: null, detailError: null,
            controller: null, detailController: null, epoch: 0, detailEpoch: 0,
            briefing: null, briefingController: null, briefingEpoch: 0, mutations: new Set(),
            reportController: null, reportEpoch: 0, reportLoading: false, reportError: null}};
    const byId = id => document.getElementById(id);
    const countFormat = new Intl.NumberFormat("ko-KR");
    const dateFormat = new Intl.DateTimeFormat("ko-KR", {timeZone: "Asia/Seoul", year: "numeric",
        month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23"});
    const shortDateFormat = new Intl.DateTimeFormat("ko-KR", {timeZone: "Asia/Seoul", month: "2-digit",
        day: "2-digit", hour: "2-digit", minute: "2-digit", hourCycle: "h23"});
    const timeFormat = new Intl.DateTimeFormat("ko-KR", {timeZone: "Asia/Seoul", hour: "2-digit",
        minute: "2-digit", second: "2-digit", hourCycle: "h23"});
    const minuteFormat = new Intl.DateTimeFormat("ko-KR", {timeZone: "Asia/Seoul", month: "2-digit",
        day: "2-digit", hour: "2-digit", minute: "2-digit", hourCycle: "h23"});

    class ViewError extends Error {}
    const STEP_STATUS_LABELS = Object.freeze({
        HISTORICAL_SCOPE_ONLY: "기존 관측 범위",
        "NOT VERIFIED": "미확인",
        BLOCKED: "검증 대기",
        FAIL: "과거 관측 FAIL",
    });
    const isObject = value => value !== null && typeof value === "object" && !Array.isArray(value);
    const isText = (value, maximum = 4096) => typeof value === "string" && value.length <= maximum;
    const isCount = value => Number.isSafeInteger(value) && value >= 0 && value <= 1000000;
    const isTime = value => isText(value, 64) && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:?\d{2})$/.test(value) && Number.isFinite(Date.parse(value));
    function requireValue(value) { if (!value) throw new ViewError("자료 형식이나 실측 출처의 연결을 확인할 수 없습니다."); }
    function formattedTime(value, format = dateFormat) {
        return isTime(value) ? format.format(new Date(value)) : "관측 시각 없음";
    }
    function bytesLabel(value) {
        if (!isCount(value)) return "크기 미확인";
        return value < 1024 ? `${countFormat.format(value)} B` : `${(value / 1024).toLocaleString("ko-KR", {maximumFractionDigits: 1})} KiB`;
    }
    function node(tag, options = {}, ...children) {
        const result = document.createElement(tag);
        for (const [key, value] of Object.entries(options)) {
            if (key === "className") result.className = value;
            else if (key === "text") result.textContent = String(value);
            else result.setAttribute(key, String(value));
        }
        result.append(...children.filter(child => child !== null && child !== undefined));
        return result;
    }
    function textAt(id, value) { byId(id).textContent = String(value); }
    function emptyState(title, description, historyAction = false, compact = false) {
        const content = node("div", {className: `empty-state${compact ? " compact" : ""}`},
            node("span", {className: "empty-mark", "aria-hidden": "true", text: "⌕"}),
            node("strong", {text: title}), node("p", {text: description}));
        if (historyAction) content.append(node("button", {type: "button", className: "button button-primary",
            "data-action": "historical", text: "보존된 실측 보기"}));
        return content;
    }
    function severityBadge(value) {
        const known = {CRITICAL: "긴급", HIGH: "높음", MEDIUM: "중간", LOW: "낮음", INFO: "정보"};
        const label = known[value] || "미확인";
        return node("span", {className: `severity is-${known[value] ? value.toLowerCase() : "info"}`, text: label,
            title: `원문에 기록된 심각도: ${isText(value, 64) ? value : "미확인"}`});
    }
    function verdictBadge(item) {
        if (item.classification_verdict === "FALSE_POSITIVE") {
            return node("span", {className: "verdict-badge is-warning", text: "분류 오탐 기록"});
        }
        const labels = {BENIGN: "승인된 정상 활동", TRUE_POSITIVE: "탐지 판정 기록", FALSE_POSITIVE: "오탐 판정 기록", UNRESOLVED: "미판정"};
        return node("span", {className: `verdict-badge ${item.verdict === "BENIGN" ? "is-benign" : "is-neutral"}`,
            text: labels[item.verdict] || "판정 미확인", title: "보존된 분석 기록의 판정이며 현재 사건의 판정이 아닙니다."});
    }
    function validateAlert(item, caseIds) {
        requireValue(isObject(item) && isText(item.id, 128) && CASE_ID.test(item.case_id) &&
            caseIds.has(item.case_id) && item.origin === HISTORY && isTime(item.timestamp) &&
            isText(item.signature, 2048) && isText(item.engine, 64) && isText(item.severity, 64) &&
            isText(item.src_ip, 64) && isText(item.dst_ip, 64) &&
            Number.isSafeInteger(item.sid) && Number.isSafeInteger(item.rev));
        requireValue(item.raw_event_ref === undefined || /^sha256:[a-f0-9]{64}$/.test(item.raw_event_ref));
    }
    function validateCaseSummary(item) {
        requireValue(isObject(item) && CASE_ID.test(item.id) && item.origin === HISTORY &&
            isText(item.title, 256) && isTime(item.observed_at) && isCount(item.alert_count) &&
            isText(item.verdict, 64) && (item.classification_verdict === null || isText(item.classification_verdict, 64)));
    }
    function unknownCurrent(message = "현재 Wazuh 읽기 조회의 근거가 없습니다.") {
        return {status: "NOT_VERIFIED", connected: false, observedAt: null, expiresAt: null,
            query: null, alerts: [], metric: null, validationMessage: message};
    }
    function nativeInteger(value, minimum, maximum) {
        const number = typeof value === "string" && /^(?:0|[1-9][0-9]*)$/.test(value) ? Number(value) : value;
        return Number.isSafeInteger(number) && number >= minimum && number <= maximum;
    }
    function validateCurrentAlert(item) {
        requireValue(isObject(item) && isText(item.id, 1024) && item.id.length > 0 &&
            item.origin === "CURRENT_REVIEWED_SOURCE_COMMITMENT" && item.runtime_verified === false &&
            item.admission_basis === "EXACT_CALLER_REVIEWED_METADATA_AND_INDEPENDENT_SOURCE_COMMITMENT" &&
            isTime(item.timestamp) && isTime(item.manager_timestamp) &&
            item.engine === "Suricata" && item.severity === "NOT VERIFIED" &&
            isText(item.signature, 4096) && item.signature.length > 0 &&
            isText(item.src_ip, 64) && isText(item.dst_ip, 64) &&
            nativeInteger(item.sid, 1, 4294967295) && nativeInteger(item.rev, 1, 4294967295) &&
            ["TCP", "UDP", "ICMP", "ICMPv6", "SCTP"].includes(item.protocol) &&
            /^sha256:[a-f0-9]{64}$/.test(item.raw_event_ref) &&
            /^EV-(?:SURI|PCAP|WAZUH|E2E|ANALYSIS)-[0-9]{3}$/.test(item.evidence_id) &&
            HASH.test(item.evidence_manifest_sha256) && isObject(item.siem) &&
            /^wazuh-alerts-4\.x-[0-9]{4}\.[0-9]{2}\.[0-9]{2}$/.test(item.siem.index) &&
            isText(item.siem.document_id, 512) && item.siem.document_id.length > 0 &&
            isText(item.siem.manager_alert_id, 128) && item.siem.manager_alert_id.length > 0 &&
            item.id === `${item.siem.index}:${item.siem.document_id}`);
        [item.src_port, item.dst_port].forEach(value => requireValue(value === null || value === undefined || nativeInteger(value, 0, 65535)));
        if (item.case_id === null) {
            requireValue(item.investigation_available === false && item.investigation_binding === undefined);
            return;
        }
        const binding = item.investigation_binding;
        requireValue(isText(item.case_id, 80) && CASE_ID.test(item.case_id) &&
            item.investigation_available === true && item.source_ingest_mode === "ONLINE" && isObject(binding) &&
            Object.keys(binding).length === 8 && binding.basis === CURRENT_LINK_BASIS &&
            binding.case_id === item.case_id && binding.index === item.siem.index &&
            binding.document_id === item.siem.document_id && HASH.test(binding.metadata_sha256) &&
            binding.raw_event_ref === item.raw_event_ref &&
            binding.evidence_manifest_sha256 === item.evidence_manifest_sha256 &&
            isTime(binding.source_timestamp) && Date.parse(binding.source_timestamp) === Date.parse(item.timestamp));
    }
    function validateCurrentCaseLink(item, data) {
        validateCurrentAlert(item);
        requireValue(item.investigation_available === true && Array.isArray(data.cases) && Array.isArray(data.alerts));
        const binding = item.investigation_binding;
        const record = data.cases.find(value => value.id === item.case_id);
        const matches = data.alerts.filter(value => value.case_id === item.case_id &&
            value.siem?.index === item.siem.index && value.siem?.document_id === item.siem.document_id);
        requireValue(record?.origin === HISTORY && record.source_ingest_mode === "ONLINE" &&
            record.evidence_id === item.evidence_id && matches.length === 1);
        const retained = matches[0];
        requireValue(retained.origin === HISTORY && retained.raw_event_ref === item.raw_event_ref &&
            (retained.evidence_id === undefined || retained.evidence_id === item.evidence_id) &&
            retained.metadata_sha256 === binding.metadata_sha256 &&
            retained.evidence_manifest_sha256 === binding.evidence_manifest_sha256 &&
            retained.timestamp === binding.source_timestamp && record.observed_at === retained.timestamp &&
            retained.siem.manager_id === item.siem.manager_alert_id &&
            Number(retained.sid) === Number(item.sid) && Number(retained.rev) === Number(item.rev) &&
            retained.src_ip === item.src_ip && retained.dst_ip === item.dst_ip && retained.protocol === item.protocol);
        ["src_port", "dst_port"].forEach(key => requireValue(
            retained[key] == null ? item[key] == null : String(retained[key]) === String(item[key])));
        return retained;
    }
    function validateCurrent(data) {
        const collection = data.collection;
        requireValue(isObject(collection) && isObject(collection.metrics));
        const status = collection.status === "NOT VERIFIED" ? "NOT_VERIFIED" : collection.status;
        requireValue(["NOT_VERIFIED", "QUERY_CONNECTED", "STALE", "QUERY_FAILED"].includes(status) &&
            ["eps", "active_sensors", "blocked"].every(key => collection.metrics[key] === null));
        const connected = status === "QUERY_CONNECTED";
        requireValue(data.meta.live_connected === connected);
        if (!isObject(data.current)) {
            requireValue(!connected && collection.metrics.alerts === null);
            return unknownCurrent();
        }
        const current = data.current;
        requireValue(Array.isArray(current.alerts) && current.alerts.length <= 100 &&
            current.metrics_scope === "COMPLETE_REVIEWED_QUERY_WINDOW_WITH_NO_WITHHELD_ROWS_ONLY");
        requireValue(collection.last_observed_at === null || isTime(collection.last_observed_at));
        requireValue(current.expires_at === null || isTime(current.expires_at));
        const reviewExpired = status === "STALE" && current.expires_at === null &&
            isTime(current.review_expires_at) && isTime(data.meta.response_generated_at) &&
            Date.parse(current.review_expires_at) <= Date.parse(data.meta.response_generated_at) &&
            data.meta.current_scope === "CURRENT_READ_ONLY_QUERY_AND_ADMITTED_ROWS_ONLY" &&
            current.refresh_mode === "ON_REQUEST_BOUNDED_METADATA_QUERY";
        const query = current.query;
        if (query !== null) {
            requireValue(isObject(query) && [query.start, query.end, query.requested_at, query.observed_at].every(isTime) &&
                Date.parse(query.start) < Date.parse(query.end) && Date.parse(query.end) <= Date.parse(query.requested_at) &&
                Date.parse(query.requested_at) <= Date.parse(query.observed_at) &&
                Date.parse(query.end) - Date.parse(query.start) <= 3600000 &&
                Array.isArray(query.indices) && query.indices.length >= 1 && query.indices.length <= 32 &&
                query.indices.every(value => /^wazuh-alerts-4\.x-[0-9]{4}\.[0-9]{2}\.[0-9]{2}$/.test(value)) &&
                new Set(query.indices).size === query.indices.length && query.complete === true &&
                [query.total, query.returned_count, query.withheld_count, query.admitted_count].every(isCount) &&
                query.total === query.returned_count && query.total <= 100 &&
                query.withheld_count + query.admitted_count === query.returned_count &&
                query.window_time_basis === "WAZUH_MANAGER_TIMESTAMP_NOT_SOURCE_OCCURRED_OR_NTP_PROOF" &&
                query.profile_scope === "EXACT_REVIEWED_INDICES_AND_SENSOR_SURICATA_FILTER_ONLY" &&
                query.index_rollover_scope === "NO_AUTOMATIC_NEW_INDEX_DISCOVERY_OR_GRANT" &&
                HASH.test(query.response_sha256) && HASH.test(query.authentication_response_sha256) &&
                collection.last_observed_at === query.observed_at);
        }
        if (connected) {
            requireValue(query !== null && isTime(current.expires_at) &&
                Date.parse(current.expires_at) > Date.parse(query.observed_at) &&
                current.alerts.length === query.admitted_count);
            current.alerts.forEach(item => {
                validateCurrentAlert(item);
                if (item.investigation_available) validateCurrentCaseLink(item, data);
            });
            requireValue(new Set(current.alerts.map(item => item.id)).size === current.alerts.length &&
                current.alerts.every(item => query.indices.includes(item.siem.index) &&
                    Date.parse(item.manager_timestamp) >= Date.parse(query.start) &&
                    Date.parse(item.manager_timestamp) < Date.parse(query.end)));
            requireValue(collection.metrics.alerts === null ||
                (collection.metrics.alerts === 0 && query.total === 0 && current.alerts.length === 0));
            if (query.withheld_count > 0) requireValue(collection.metrics.alerts === null);
        } else {
            requireValue(current.alerts.length === 0 && collection.metrics.alerts === null);
            if (status === "STALE") {
                requireValue((query !== null && isTime(current.expires_at)) || reviewExpired);
                if (query === null) requireValue(collection.last_observed_at === null);
            }
            else requireValue(query === null && current.expires_at === null && collection.last_observed_at === null);
        }
        return {status, connected, observedAt: collection.last_observed_at, expiresAt: current.expires_at,
            query, alerts: connected ? current.alerts : [], metric: connected ? collection.metrics.alerts : null,
            reviewExpired, reviewExpiresAt: reviewExpired ? current.review_expires_at : null,
            validationMessage: null};
    }
    function currentInfo() {
        const selected = state.snapshot?.currentView || unknownCurrent();
        if (selected.connected && (state.locallyExpired ||
            (state.expiryDeadline !== null && performance.now() >= state.expiryDeadline))) {
            return {...selected, status: "STALE", connected: false, alerts: [], metric: null};
        }
        return selected;
    }
    function currentStatusLabel(current) {
        if (current.status === "STALE" && current.reviewExpired) return "읽기 연동 검토기간 만료";
        return {QUERY_CONNECTED: "Wazuh 읽기 조회 연결", STALE: "조회 자료 유효시간 경과",
            QUERY_FAILED: "Wazuh 읽기 조회 실패", NOT_VERIFIED: "Wazuh 읽기 조회 미확인"}[current.status];
    }
    function unavailableReceived(status = "NOT_VERIFIED") {
        return {schema_version: 1, scope: "CURRENT_UNREVIEWED_METADATA_ONLY", status,
            query: null, observed_at: null, expires_at: null, rows: [], limitations: []};
    }
    function validateReceivedRow(row, query = null) {
        const nullable = (value, maximum) => value === null || isText(value, maximum);
        const integer = (value, maximum) => value === null || (Number.isSafeInteger(value) && value >= 0 && value <= maximum) ||
            typeof value === "string" && /^\d{1,10}$/.test(value) && Number(value) <= maximum;
        const rowKeys = ["id", "index", "document_id", "manager_alert_id", "timestamp", "manager_timestamp", "agent_id", "agent_name",
            "rule_id", "native_level", "signature", "sid", "rev", "src_ip", "dst_ip", "src_port", "dst_port", "protocol",
            "source_review", "counts_as_accepted_alert", "synthetic_marker_present", "unknown_marker_present"];
        requireValue(isObject(row) && [rowKeys.length, rowKeys.length + 1].includes(Object.keys(row).length) && rowKeys.every(key => Object.hasOwn(row, key)) &&
            Object.keys(row).every(key => rowKeys.includes(key) || key === "signature_withheld") &&
            (row.signature_withheld === undefined || typeof row.signature_withheld === "boolean" && (!row.signature_withheld || row.signature === null)) &&
            OBSERVATION_ID.test(row.id) && isText(row.index, 255) && /^wazuh-alerts-4\.x-\d{4}\.\d{2}\.\d{2}$/.test(row.index) &&
            isText(row.document_id, 512) && row.document_id.length > 0 && isText(row.manager_alert_id, 128) && row.manager_alert_id.length > 0 &&
            (row.timestamp === null || isTime(row.timestamp)) && isTime(row.manager_timestamp) &&
            (!query || Date.parse(row.manager_timestamp) >= Date.parse(query.start) && Date.parse(row.manager_timestamp) <= Date.parse(query.end)) &&
            isText(row.agent_id, 16) && row.agent_id.length > 0 && isText(row.agent_name, 256) && row.agent_name.length > 0 &&
            isText(row.rule_id, 128) && row.rule_id.length > 0 && Number.isSafeInteger(row.native_level) && row.native_level >= 0 && row.native_level <= 16 &&
            nullable(row.signature, 16384) && integer(row.sid, 4294967295) && integer(row.rev, 4294967295) &&
            nullable(row.src_ip, 128) && nullable(row.dst_ip, 128) && integer(row.src_port, 65535) && integer(row.dst_port, 65535) && nullable(row.protocol, 64) &&
            row.source_review === "NOT_VERIFIED" && row.counts_as_accepted_alert === false &&
            typeof row.synthetic_marker_present === "boolean" && typeof row.unknown_marker_present === "boolean");
    }
    function validateReceived(data) {
        requireValue(isObject(data) && data.schema_version === 1 && data.scope === "CURRENT_UNREVIEWED_METADATA_ONLY" &&
            ["CONNECTED", "NOT_VERIFIED", "STALE", "UNAVAILABLE", "UNSUPPORTED_RESPONSE"].includes(data.status) &&
            (data.observed_at === null || isTime(data.observed_at)) && Array.isArray(data.rows) && data.rows.length <= 1000 &&
            Array.isArray(data.limitations) && data.limitations.length <= 16 && data.limitations.every(value => isText(value, 4000)));
        if (data.status !== "CONNECTED") {
            requireValue(data.query === null && data.expires_at === null && data.rows.length === 0);
            return data;
        }
        const q = data.query;
        requireValue(isObject(q) && isTime(q.start) && isTime(q.end) && Date.parse(q.start) < Date.parse(q.end) &&
            isCount(q.limit) && q.limit > 0 && q.limit <= 1000 && isCount(q.returned_count) && isCount(q.total_count) &&
            q.returned_count === data.rows.length && q.total_count === q.returned_count && q.total_count <= q.limit && q.partial === false &&
            isTime(data.observed_at) && isTime(data.expires_at) && Date.parse(q.end) <= Date.parse(data.observed_at) &&
            Date.parse(data.expires_at) > Date.parse(data.observed_at) && Date.parse(data.expires_at) - Date.parse(data.observed_at) <= 300000);
        data.rows.forEach(row => validateReceivedRow(row, q));
        requireValue(new Set(data.rows.map(row => row.id)).size === data.rows.length &&
            new Set(data.rows.map(row => JSON.stringify([row.index, row.document_id, row.manager_alert_id]))).size === data.rows.length);
        return data;
    }
    function receivedInfo() {
        const data = state.snapshot?.receivedView || unavailableReceived();
        if (data.status === "CONNECTED" && state.receivedDeadline !== null && performance.now() >= state.receivedDeadline)
            return {...unavailableReceived("STALE"), observed_at: data.observed_at};
        return data;
    }
    function receivedRegistrationAvailable(subject) {
        const data = receivedInfo();
        return subject?.subject_type === "observation" && subject.origin === "unverified" && OBSERVATION_ID.test(subject.subject_id) &&
            !state.loading && !state.error && data.status === "CONNECTED" && data.rows.some(row => row.id === subject.subject_id);
    }
    function serviceRegistrationAvailable(subject) {
        const view = state.collectionLogs, data = view.data?.serviceView;
        return subject?.subject_type === "observation" && subject.origin === "unverified" && OBSERVATION_ID.test(subject.subject_id) &&
            !view.loading && !view.error && !view.expired && view.expiryDeadline !== null && performance.now() < view.expiryDeadline &&
            data?.status === "CONNECTED" && data.rows.some(row => row.id === subject.subject_id);
    }
    function authenticationRegistrationAvailable(subject) {
        const view = state.collectionLogs, data = view.data?.authenticationView;
        return subject?.subject_type === "observation" && subject.origin === "unverified" && OBSERVATION_ID.test(subject.subject_id) &&
            !view.loading && !view.error && !view.expired && view.expiryDeadline !== null && performance.now() < view.expiryDeadline &&
            data?.status === "CONNECTED" && data.rows.some(row => row.id === subject.subject_id);
    }
    function observationRegistrationAvailable(subject) {
        return elkRegistrationAvailable(subject) || authenticationRegistrationAvailable(subject) || serviceRegistrationAvailable(subject) || receivedRegistrationAvailable(subject);
    }
    function invalidateReceivedRegistration(source = "RECEIVED") {
        const work = state.work;
        if (work.subject?.subject_type !== "observation" || work.detail) return;
        if ((work.registrationSource || "RECEIVED") !== source) return;
        work.contextController?.abort(); ++work.contextEpoch; work.contextLoading = false;
        work.context = null; work.writable = false; work.needsRefresh = true;
        work.error = source === "AUTHENTICATION" ? "인증 수집 로그의 60초 유효시간이 지났거나 조회에 실패했습니다. 입력과 기존 업무는 유지됩니다. 수집 로그를 다시 조회한 뒤 인증 원천을 명시적으로 확인하세요." :
            source === "SERVICE" ? "서비스 수집 로그의 60초 유효시간이 지났거나 조회에 실패했습니다. 입력과 기존 업무는 유지됩니다. 수집 로그를 다시 조회한 뒤 등록 원천을 명시적으로 확인하세요." :
            source === "ELK" ? "ELK 선택 자료가 만료되었거나 조회에 실패했습니다. 미저장 입력과 기존 업무는 유지됩니다. 수집 로그에서 같은 출처를 다시 조회한 뒤 원천을 명시적으로 확인하세요." :
            "수신 자료가 만료되었거나 조회에 실패했습니다. 입력은 유지됩니다. 현재 범위를 명시적으로 새로고침한 뒤 등록 원천을 다시 확인하세요.";
    }
    function expireReceived(epoch) {
        if (epoch !== state.snapshotEpoch) return;
        const data = state.snapshot?.receivedView;
        if (state.snapshot) {
            state.snapshot.receivedView = {...unavailableReceived("STALE"), observed_at: data?.observed_at || null};
            state.snapshot.received = null;
            state.snapshot.currentCorrelationView = unavailableCurrentCorrelation("STALE");
            state.snapshot.current_correlation = null;
        }
        state.receivedDeadline = null; state.receivedTimer = null;
        state.currentCorrelation = {candidate: null, observation: null};
        invalidateReceivedRegistration(); renderReceived(); renderCurrentCorrelation();
        if (state.view === "work") renderInvestigationWork();
    }
    function scheduleReceivedExpiry(data, epoch) {
        clearTimeout(state.receivedTimer); state.receivedTimer = null; state.receivedDeadline = null;
        if (data.receivedView.status !== "CONNECTED") return;
        const elapsed = state.snapshotRequestAt === null ? 0 : Math.max(0, performance.now() - state.snapshotRequestAt);
        const remaining = Date.parse(data.receivedView.expires_at) - Date.parse(data.meta.response_generated_at) - elapsed;
        if (!Number.isFinite(remaining) || remaining <= 0 || remaining > 300000) { expireReceived(epoch); return; }
        state.receivedDeadline = performance.now() + remaining;
        state.receivedTimer = setTimeout(() => expireReceived(epoch), remaining);
    }
    function receivedAnalytics(data) {
        const counts = key => [...data.rows.reduce((map, row) => {
            const name = key(row); map.set(name, (map.get(name) || 0) + 1); return map;
        }, new Map())].map(([label, count]) => ({label, count})).sort((a, b) => b.count - a.count || a.label.localeCompare(b.label));
        const start = Date.parse(data.query.start), end = Date.parse(data.query.end), width = (end - start) / 12;
        const trend = Array.from({length: 12}, (_, index) => ({timestamp: new Date(start + width * index).toISOString(), count: 0}));
        data.rows.forEach(row => { ++trend[Math.min(11, Math.floor((Date.parse(row.manager_timestamp) - start) / width))].count; });
        return {rules: counts(row => `규칙 ${row.rule_id}`), sources: counts(row => `${row.agent_name} · ${row.agent_id}`), trend};
    }
    function receivedBars(title, values) {
        const panel = node("section", {className: "ed-panel", "aria-label": title});
        panel.append(node("div", {className: "ed-panel-header"}, node("h3", {text: title})),
            node("p", {className: "ed-chart-caption", text: "같은 조회창의 표시 수신 기록 · 검토·침해 판정 없음"}));
        if (!values.length) panel.append(node("p", {className: "ed-chart-caption", text: "이 조회 범위의 수신 기록 0건"}));
        const maximum = Math.max(1, ...values.map(item => item.count));
        values.slice(0, 8).forEach(item => {
            const bar = svgNode("svg", {viewBox: "0 0 100 6", class: "ed-rule-bar-svg", role: "img", "aria-label": `${item.label} ${item.count}건`});
            bar.append(svgNode("rect", {x: 0, y: 0, width: item.count / maximum * 100, height: 6}));
            panel.append(node("div", {className: "ed-rule-row"}, node("div", {className: "ed-rule-head"},
                node("span", {text: item.label}), node("strong", {text: `${item.count}건`})), bar));
        });
        if (values.length > 8) panel.append(node("p", {className: "ed-chart-caption", text: `분포 ${values.length}종 중 상위 8종 표시 · 아래 목록에는 모든 수신 기록 표시`}));
        return panel;
    }
    function renderReceived() {
        const host = byId("view-overview"); if (!host) return;
        let panel = byId("received-observations");
        if (!panel) { panel = node("section", {id: "received-observations", className: "received-observations", "aria-labelledby": "received-title"}); host.insertBefore(panel, byId("current-correlation-root") || byId("personal-workbench")); }
        panel.hidden = state.scope !== "current";
        panel.replaceChildren(); if (panel.hidden) return;
        const data = receivedInfo();
        const status = {CONNECTED: "수신 조회 연결 · 원천 미검토", NOT_VERIFIED: "연결 미확인", STALE: "수신 자료 만료", UNAVAILABLE: "수신 조회 실패", UNSUPPORTED_RESPONSE: "수신 응답 확인 불가"}[data.status];
        panel.append(node("div", {className: "ed-heading"}, node("div", {}, node("h2", {id: "received-title", text: "수신 기록·미검토"}),
            node("p", {className: "ed-subtitle", text: "조회된 메타데이터에서 조사를 접수합니다. 승인된 실측 경보·사건·침해 집계와 별도입니다."})), node("span", {className: "quiet-badge", text: status})),
            node("p", {className: "ed-scope-line", text: "명시적인 새로고침만 수행합니다. 원천 식별 해시는 중복 접수용이며 원천 인증·실측 승인 근거가 아닙니다."}));
        if (state.loading || data.status !== "CONNECTED") {
            panel.append(emptyState(state.loading ? "수신 기록을 조회하고 있습니다." : status,
                "유효한 조회가 확인되면 목록·분포·시간 흐름을 함께 표시합니다. 만료·실패 자료의 건수는 0으로 표시하지 않습니다.", false, true)); return;
        }
        const q = data.query, analytics = receivedAnalytics(data);
        panel.append(node("p", {className: "ed-range", text: `${formattedTime(q.start)} — ${formattedTime(q.end)} KST · Manager 시각 · 표시 ${q.returned_count}건 / 이 정확한 조회 범위 ${q.total_count}건 · 한도 ${q.limit}건`}),
            node("p", {className: "ed-subtitle", text: `조회 관측 ${formattedTime(data.observed_at)} KST · 만료 ${formattedTime(data.expires_at)} KST · 전체 SIEM 수신량·EPS 아님`}));
        const chart = svgNode("svg", {viewBox: "0 0 600 175", class: "trend-chart", role: "img", "aria-label": `같은 조회창 Manager 시각 기준 수신 기록 ${q.returned_count}건, 12개 동일 구간`});
        const largest = Math.max(1, ...analytics.trend.map(item => item.count));
        analytics.trend.forEach((item, index) => { const height = item.count / largest * 100, x = 25 + index * 47;
            const bar = svgNode("rect", {x, y: 130 - height, width: 25, height, class: "chart-bar"});
            bar.append(svgNode("title", {}, `${formattedTime(item.timestamp)} KST부터 · ${item.count}건`)); chart.append(bar,
                svgNode("text", {x: x + 12, y: 122 - height, "text-anchor": "middle", class: "chart-count"}, item.count)); });
        chart.append(svgNode("text", {x: 15, y: 160, class: "chart-label"}, formattedTime(q.start, timeFormat)),
            svgNode("text", {x: 590, y: 160, "text-anchor": "end", class: "chart-label"}, `${formattedTime(q.end, timeFormat)} KST`));
        const trend = node("section", {className: "ed-panel"}, node("div", {className: "ed-panel-header"}, node("h3", {text: "수신 시간 흐름 · Manager 시각"})), chart,
            node("p", {className: "ed-chart-caption", text: "동일 조회창의 12개 구간 · 승인된 경보량·원천 발생 시각 추이가 아님"}));
        panel.append(node("div", {className: "received-chart-grid"}, trend, receivedBars("규칙별 수신 기록", analytics.rules), receivedBars("원천 Agent별 수신 기록", analytics.sources)));
        const rows = data.rows.map(row => node("tr", {}, node("td", {text: `${formattedTime(row.manager_timestamp)} KST`}),
            node("td", {}, node("strong", {text: row.signature_withheld ? "원 메시지 비공개 · 메타데이터만 표시" : row.signature || "탐지 내용 미제공"}), node("small", {className: "ed-row-meta", text: `${row.agent_name} · Agent ${row.agent_id} · 규칙 ${row.rule_id} · 원문 level ${row.native_level}`}),
                node("small", {className: "ed-record-id", text: `${row.index} / ${row.document_id} / Manager ${row.manager_alert_id}`})),
            node("td", {text: [row.synthetic_marker_present ? "합성 표식 있음" : "합성 표식 미관찰 · 실측 미확인", row.unknown_marker_present ? "미확인 표식 있음" : "원천 미검토"].join(" · ")}),
            node("td", {}, node("button", {type: "button", className: "ed-button", "data-work-register-observation": row.id, text: "미확인 조사 접수"}))));
        if (!rows.length) rows.push(node("tr", {}, node("td", {colspan: 4, text: "이 정확한 조회 범위의 수신 기록 0건입니다. 전체 SIEM 무경보나 정상 판정이 아닙니다."})));
        panel.append(node("section", {className: "ed-panel"}, node("div", {className: "ed-panel-header"}, node("h3", {text: "수신 기록 목록"})),
            collectionLogTable(["Manager 수신 시각", "수신 메타데이터", "자료 구분", "조사 업무"], rows)));
        data.limitations.forEach(text => panel.append(node("p", {className: "ed-caption", text})));
    }
    const CORRELATION_STAGES = Object.freeze({"1. Reconnaissance": "정찰 관련 관측", "2. Initial Access / Exploitation": "웹·초기 접근 관련 관측",
        "3. Command & Control / Execution": "C2·실행 관련 지표", "4. Exfiltration": "유출 관련 지표"});
    const CORRELATION_EXCLUSIONS = Object.freeze({SOURCE_TIMESTAMP_MISSING: "원천 발생 시각 미제공", SOURCE_TIMESTAMP_INVALID: "원천 시각 형식 확인 불가",
        SOURCE_TIMESTAMP_IN_FUTURE: "원천 시각이 조회 관측 시각 이후", SOURCE_ADDRESS_MISSING: "소스·목적 주소 미제공",
        SOURCE_SID_MISSING: "원천 SID 미제공", SOURCE_INPUT_INVALID: "상관 입력 조건 확인 불가"});
    function unavailableCurrentCorrelation(status = "NOT_VERIFIED") {
        return {schema_version: 1, scope: "CURRENT_READER_CORRELATION_CANDIDATES_ONLY", status, observed_at: null, expires_at: null,
            reader_scope_sha256: null, window_seconds: 900, source_time_basis: "SOURCE_EVENT_TIMESTAMP_ONLY", candidates: [], excluded: [],
            model_calls: 0, actions_created: 0, approval_requests: [], runtime_verified: false, limitations: []};
    }
    function validateCurrentCorrelation(data, received) {
        const keys = ["schema_version", "scope", "status", "observed_at", "expires_at", "reader_scope_sha256", "window_seconds", "source_time_basis",
            "candidates", "excluded", "model_calls", "actions_created", "approval_requests", "runtime_verified", "limitations"];
        requireValue(isObject(data) && Object.keys(data).length === keys.length && keys.every(key => Object.hasOwn(data, key)) &&
            data.schema_version === 1 && data.scope === "CURRENT_READER_CORRELATION_CANDIDATES_ONLY" &&
            ["CONNECTED", "UNAVAILABLE", "STALE", "NOT_VERIFIED"].includes(data.status) && data.window_seconds === 900 &&
            data.source_time_basis === "SOURCE_EVENT_TIMESTAMP_ONLY" && (data.observed_at === null || isTime(data.observed_at)) &&
            (data.reader_scope_sha256 === null || HASH.test(data.reader_scope_sha256)) && Array.isArray(data.candidates) && data.candidates.length <= 100 &&
            Array.isArray(data.excluded) && data.excluded.length <= 100 && Array.isArray(data.limitations) && data.limitations.length <= 16 && data.limitations.every(value => isText(value, 4000)) &&
            data.model_calls === 0 && data.actions_created === 0 && Array.isArray(data.approval_requests) && data.approval_requests.length === 0 && data.runtime_verified === false);
        if (data.status !== "CONNECTED") {
            requireValue(data.expires_at === null && data.candidates.length === 0 && data.excluded.length === 0); return data;
        }
        requireValue(received?.status === "CONNECTED" && HASH.test(data.reader_scope_sha256) && data.observed_at === received.observed_at && data.expires_at === received.expires_at);
        const rows = new Map(received.rows.map(row => [row.id, row])), candidateIds = new Set();
        const candidateKeys = ["candidate_id", "data_provenance", "src_ip", "dst_ip", "source_time_start", "source_time_end", "stages", "highest_severity",
            "member_observation_ids", "source_review", "counts_as_accepted_alert", "incident_verdict", "activity_status"];
        data.candidates.forEach(candidate => {
            requireValue(isObject(candidate) && Object.keys(candidate).length === candidateKeys.length && candidateKeys.every(key => Object.hasOwn(candidate, key)) &&
                /^corr-[a-f0-9]{64}$/.test(candidate.candidate_id) && !candidateIds.has(candidate.candidate_id) && ["UNKNOWN", "SYNTHETIC"].includes(candidate.data_provenance) &&
                [candidate.src_ip, candidate.dst_ip].every(value => isText(value, 64) && /^[0-9a-fA-F:.]{2,64}$/.test(value)) &&
                isTime(candidate.source_time_start) && isTime(candidate.source_time_end) && Date.parse(candidate.source_time_end) >= Date.parse(candidate.source_time_start) &&
                Date.parse(candidate.source_time_end) - Date.parse(candidate.source_time_start) <= 900000 &&
                Array.isArray(candidate.stages) && candidate.stages.length >= 1 && candidate.stages.length <= 4 && new Set(candidate.stages).size === candidate.stages.length &&
                candidate.stages.every(stage => Object.hasOwn(CORRELATION_STAGES, stage)) && [null, "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"].includes(candidate.highest_severity) &&
                Array.isArray(candidate.member_observation_ids) && candidate.member_observation_ids.length >= 1 && candidate.member_observation_ids.length <= 100 &&
                new Set(candidate.member_observation_ids).size === candidate.member_observation_ids.length &&
                candidate.source_review === "NOT_VERIFIED" && candidate.counts_as_accepted_alert === false && candidate.incident_verdict === "UNRESOLVED" && candidate.activity_status === "SUSPICIOUS_ATTEMPT");
            candidate.member_observation_ids.forEach(id => {
                const row = rows.get(id);
                requireValue(OBSERVATION_ID.test(id) && row && row.src_ip === candidate.src_ip && row.dst_ip === candidate.dst_ip && isTime(row.timestamp) &&
                    candidate.data_provenance === (row.synthetic_marker_present === true ? "SYNTHETIC" : "UNKNOWN") &&
                    Date.parse(row.timestamp) >= Date.parse(candidate.source_time_start) && Date.parse(row.timestamp) <= Date.parse(candidate.source_time_end));
            });
            const times = candidate.member_observation_ids.map(id => Date.parse(rows.get(id).timestamp));
            requireValue(Math.min(...times) === Date.parse(candidate.source_time_start) && Math.max(...times) === Date.parse(candidate.source_time_end));
            candidateIds.add(candidate.candidate_id);
        });
        const excludedIds = new Set();
        data.excluded.forEach(item => {
            requireValue(isObject(item) && Object.keys(item).length === 2 && OBSERVATION_ID.test(item.observation_id) && rows.has(item.observation_id) &&
                !excludedIds.has(item.observation_id) && Object.hasOwn(CORRELATION_EXCLUSIONS, item.reason_code));
            excludedIds.add(item.observation_id);
        });
        return data;
    }
    function currentCorrelationInfo() {
        const received = receivedInfo(), data = state.snapshot?.currentCorrelationView || unavailableCurrentCorrelation();
        if (state.loading || state.error || received.status !== "CONNECTED") return unavailableCurrentCorrelation(received.status === "STALE" ? "STALE" : "UNAVAILABLE");
        if (data.status === "CONNECTED" && (data.observed_at !== received.observed_at || data.expires_at !== received.expires_at)) return unavailableCurrentCorrelation("UNAVAILABLE");
        return data;
    }
    function selectCurrentCorrelation(candidateId, observationId = null) {
        if (state.scope !== "current" || state.view !== "overview") return;
        const data = currentCorrelationInfo(), candidate = data.candidates.find(row => row.candidate_id === candidateId);
        if (data.status !== "CONNECTED" || !candidate || observationId !== null && !candidate.member_observation_ids.includes(observationId)) return;
        state.currentCorrelation = {candidate: candidateId, observation: observationId}; renderCurrentCorrelation();
    }
    async function openCorrelationWorkRegistration(candidateId, observationId) {
        if (state.view !== "overview" || state.scope !== "current" || assetImpactGuideHasUnsavedInput()) return;
        const data = currentCorrelationInfo(), candidate = data.candidates.find(row => row.candidate_id === candidateId);
        if (data.status !== "CONNECTED" || !candidate || !candidate.member_observation_ids.includes(observationId)) return;
        const epoch = state.snapshotEpoch, subject = {subject_type: "observation", subject_id: observationId, origin: "unverified"};
        await openWorkRegistration(subject);
        const work = state.work, current = currentCorrelationInfo();
        if (epoch !== state.snapshotEpoch || current.status !== "CONNECTED" ||
            !current.candidates.some(row => row.candidate_id === candidateId && row.member_observation_ids.includes(observationId)) ||
            work.error || !work.writable || work.context?.existing_work_id !== null ||
            work.subject?.subject_id !== observationId || work.context?.source?.subject_id !== observationId || !work.createForm ||
            assetImpactGuideHasUnsavedInput()) return;
        const ids = [observationId, ...candidate.member_observation_ids.filter(id => id !== observationId)].slice(0, 8);
        work.createForm.reason = `화면에서 선택한 미검토 상관 후보 ${candidateId}의 구성원 관측 한 건을 접수합니다. ` +
            `원천 시각 ${candidate.source_time_start} ~ ${candidate.source_time_end}, 선언 출처 ${candidate.data_provenance}. ` +
            "후보 선택에 대한 로컬 접수 메모이며 같은 공격·침해·원천 실측 승인을 뜻하지 않습니다.";
        work.createForm.next_action = `비교 후보 ${candidateId}. 구성원 참조 ${candidate.member_observation_ids.length}개 중 ${ids.length}개: ${ids.join(", ")}. ` +
            "다른 관측은 자동 접수하지 않았습니다. 필요하면 개별 근거를 확인한 뒤 등록 업무 타임라인에서 명시 비교하세요. 관계·침해는 미확인입니다.";
        work.notice = "선택한 관측 한 건의 접수 메모를 준비했습니다. 작성자·사유를 검토한 뒤 별도로 저장하세요. 기존 업무는 변경하지 않습니다.";
        renderInvestigationWork();
    }
    function renderCurrentCorrelation() {
        const panel = byId("current-correlation-root"); if (!panel) return;
        panel.hidden = state.scope !== "current"; panel.replaceChildren(); if (panel.hidden) return;
        const data = currentCorrelationInfo(), labels = {CONNECTED: "같은 조회의 상관 후보", STALE: "수신 자료 만료", UNAVAILABLE: "수신 상관 미확인", NOT_VERIFIED: "상관 연결 미확인"};
        panel.setAttribute("aria-busy", String(state.loading));
        panel.append(node("div", {className: "ed-heading"}, node("div", {}, node("h2", {id: "current-correlation-title", text: "함께 살펴볼 관측"}),
            node("p", {className: "ed-subtitle", text: "원천 시각 15분(900초) 안의 관련 지표를 함께 확인합니다. 상관 후보이며 침해 판정·자동 접수·조치 승인이 아닙니다."})),
            node("span", {className: "quiet-badge", text: labels[data.status]})));
        if (state.loading || data.status !== "CONNECTED") {
            state.currentCorrelation = {candidate: null, observation: null};
            panel.append(emptyState(state.loading ? "같은 수신 자료를 확인하고 있습니다." : labels[data.status],
                "현재 조회를 명시적으로 새로고침하면 같은 수신 범위에서 다시 계산합니다. 이전 후보를 현재로 표시하지 않습니다.", false, true)); return;
        }
        panel.append(node("p", {className: "ed-scope-line", text: "원천 NOT_VERIFIED · 침해 UNRESOLVED · UNKNOWN/합성 출처별 분리 · Manager 조회 시각과 원천 발생 시각은 별도"}));
        if (!data.candidates.length) panel.append(emptyState("이 조회 범위에서 상관 후보가 없습니다.",
            "필요한 단계 조합이나 최상위 우선순위 조건을 충족한 관측이 없습니다. 전체 무경보·안전·공격 부재의 판정은 아닙니다.", false, true));
        const list = node("div", {className: "correlation-candidate-list"});
        data.candidates.forEach(candidate => {
            const selected = state.currentCorrelation.candidate === candidate.candidate_id;
            list.append(node("article", {className: `ed-panel correlation-candidate${selected ? " is-selected" : ""}`},
                node("div", {className: "ed-panel-body"}, node("h3", {text: `${candidate.src_ip} → ${candidate.dst_ip}`}),
                    node("p", {className: "correlation-provenance", text: `${candidate.data_provenance === "SYNTHETIC" ? "합성 표식 출처 · SYNTHETIC" : "출처 미확인 · UNKNOWN"} · 원천 미검토 · 침해 미판정`}),
                    node("p", {text: candidate.stages.map(stage => CORRELATION_STAGES[stage]).join(" · ")}),
                    node("p", {className: "ed-row-meta", text: `${formattedTime(candidate.source_time_start)} — ${formattedTime(candidate.source_time_end)} KST · 원천 시각 · ${candidate.member_observation_ids.length}개 구성원`}),
                    node("p", {className: "ed-row-meta", text: `엔진 파생 우선순위 ${candidate.highest_severity ?? "미제공"} · 원천 판정·침해 심각도의 확정이 아님`}),
                    node("button", {type: "button", className: "ed-button", "data-current-correlation-candidate": candidate.candidate_id,
                        "aria-expanded": String(selected), "aria-controls": "current-correlation-members", text: "구성원 관측 보기"}))));
        });
        panel.append(list);
        const selected = data.candidates.find(row => row.candidate_id === state.currentCorrelation.candidate);
        if (selected) {
            const rows = new Map(receivedInfo().rows.map(row => [row.id, row]));
            const members = node("section", {id: "current-correlation-members", className: "ed-panel correlation-members", "aria-label": "선택 후보의 구성원 관측"},
                node("div", {className: "ed-panel-header"}, node("h3", {text: "구성원 관측 · 원천 시각순"})));
            [...selected.member_observation_ids].map(id => rows.get(id)).sort((a, b) => Date.parse(a.timestamp) - Date.parse(b.timestamp)).forEach(row => {
                members.append(node("div", {className: "correlation-member"}, node("div", {}, node("strong", {text: row.signature_withheld ? "원 메시지 비공개" : row.signature || "탐지명 미제공"}),
                    node("small", {className: "ed-row-meta", text: `${formattedTime(row.timestamp)} KST · 원천 시각 · SID ${row.sid ?? "미제공"} / rev ${row.rev ?? "미제공"} · Agent ${row.agent_id}`})),
                    node("button", {type: "button", className: "ed-button", "data-current-correlation-candidate": selected.candidate_id,
                        "data-current-correlation-observation": row.id, "aria-pressed": String(state.currentCorrelation.observation === row.id), text: "관측 근거 열기"})));
            });
            const row = rows.get(state.currentCorrelation.observation);
            if (row && selected.member_observation_ids.includes(row.id)) {
                members.append(node("div", {className: "correlation-observation"}, node("h4", {text: "선택한 미검토 관측"}),
                    node("dl", {className: "case-facts"}, fact("원천 발생 시각", `${formattedTime(row.timestamp)} KST`), fact("Manager 기록 시각", `${formattedTime(row.manager_timestamp)} KST`),
                        fact("통신 주소", `${row.src_ip}:${row.src_port ?? "미제공"} → ${row.dst_ip}:${row.dst_port ?? "미제공"}`), fact("원천 규칙", `${row.rule_id} · SID ${row.sid ?? "미제공"} / rev ${row.rev ?? "미제공"}`),
                        fact("원천 Agent", `${row.agent_name} · ${row.agent_id}`)),
                    node("p", {className: "ed-caption", text: `${row.synthetic_marker_present ? "합성 표식 있음" : "합성 표식 미관찰 · 실측 미확인"} · ${row.unknown_marker_present ? "미확인 표식 있음" : "원천 미검토"} · 침해 UNRESOLVED`}),
                    node("button", {type: "button", className: "ed-button", "data-work-register-observation": row.id,
                        "data-work-correlation-candidate": selected.candidate_id, text: "이 관측의 미확인 조사 접수"})));
            }
            panel.append(members);
        }
        if (data.excluded.length) {
            const counts = new Map(); data.excluded.forEach(row => counts.set(row.reason_code, (counts.get(row.reason_code) || 0) + 1));
            panel.append(node("p", {className: "ed-caption", text: `상관에서 제외된 관측 ${data.excluded.length}건 · ${[...counts].map(([code, count]) => `${CORRELATION_EXCLUSIONS[code]} ${count}건`).join(" · ")} · 기존 수신 목록은 유지됩니다.`}));
        }
        data.limitations.forEach(value => panel.append(node("p", {className: "ed-caption", text: value})));
    }
    function scheduleSnapshotExpiry(data, epoch) {
        clearTimeout(state.expiryTimer);
        state.expiryTimer = null; state.expiryDeadline = null; state.locallyExpired = false;
        const current = data.currentView;
        if (!current.connected) return;
        const age = state.snapshotRequestAt === null ? 0 : Math.max(0, performance.now() - state.snapshotRequestAt);
        const remaining = Date.parse(current.expiresAt) - Date.parse(data.meta.response_generated_at) - age;
        if (!Number.isFinite(remaining) || remaining <= 0 || remaining > 2147483647) {
            state.locallyExpired = true; return;
        }
        state.expiryDeadline = performance.now() + remaining;
        state.expiryTimer = setTimeout(() => {
            if (epoch !== state.snapshotEpoch) return;
            state.locallyExpired = true;
            render();
            byId("announcer").textContent = "현재 조회 자료의 유효시간이 지났습니다. 새로고침으로 다시 확인하세요.";
        }, remaining);
    }
    function validateOverview(data) {
        requireValue(isObject(data) && isObject(data.meta) && data.meta.scope === SCOPE &&
            data.meta.schema_version === 1 && data.meta.runtime_verified === false && typeof data.meta.live_connected === "boolean" &&
            isTime(data.meta.response_generated_at) && isObject(data.historical));
        requireValue(Array.isArray(data.alerts) && data.alerts.length <= 1000 && Array.isArray(data.cases) &&
            data.cases.length <= 100 && Array.isArray(data.sources) && data.sources.length <= 20 &&
            Array.isArray(data.trend) && data.trend.length <= 1000 && Array.isArray(data.zones) && data.zones.length <= 10);
        data.cases.forEach(validateCaseSummary);
        const caseIds = new Set(data.cases.map(item => item.id));
        requireValue(caseIds.size === data.cases.length);
        data.alerts.forEach(item => validateAlert(item, caseIds));
        requireValue(new Set(data.alerts.map(item => item.id)).size === data.alerts.length &&
            isCount(data.historical.alert_count) && data.historical.alert_count === data.alerts.length &&
            isCount(data.historical.case_count) && data.historical.case_count === data.cases.length &&
            isTime(data.historical.window_start) && isTime(data.historical.window_end));
        data.trend.forEach(item => requireValue(isObject(item) && isTime(item.timestamp) && isCount(item.count)));
        requireValue(data.trend.reduce((sum, item) => sum + item.count, 0) === data.historical.alert_count);
        data.sources.forEach(item => requireValue(isObject(item) && isText(item.id, 64) &&
            isText(item.name, 128) && isText(item.role, 256) && item.status === "NOT VERIFIED" &&
            (item.version === null || isText(item.version, 64)) && isText(item.version_basis, 128) &&
            (item.last_historical_observed_at === null || isTime(item.last_historical_observed_at))));
        data.zones.forEach(item => requireValue(isObject(item) && isText(item.name, 128) &&
            isText(item.cidr, 64) && isText(item.role, 256) && item.status === "DESIGN_INVENTORY_ONLY"));
        let currentView;
        try { currentView = validateCurrent(data); }
        catch { currentView = unknownCurrent("현재 조회 응답의 범위·출처 연결을 확인하지 못했습니다."); }
        let receivedView;
        try { receivedView = validateReceived(data.received); }
        catch { receivedView = unavailableReceived("UNSUPPORTED_RESPONSE"); }
        let currentCorrelationView = unavailableCurrentCorrelation();
        try { if (data.current_correlation !== undefined && data.current_correlation !== null) currentCorrelationView = validateCurrentCorrelation(data.current_correlation, receivedView); }
        catch { currentCorrelationView = unavailableCurrentCorrelation("UNAVAILABLE"); }
        let readerOperationsView = null;
        try { if (data.reader_operations !== undefined && data.reader_operations !== null) readerOperationsView = validateReaderOperations(data.reader_operations); }
        catch { readerOperationsView = null; }
        return {...data, received: null, currentView, receivedView, reader_operations: null, readerOperationsView, current_correlation: null, currentCorrelationView};
    }
    function validateReaderOperations(data) {
        const nullableTime = value => value === null || isTime(value), day = value => isText(value, 10) && /^\d{4}-\d{2}-\d{2}$/.test(value);
        const indices = value => Array.isArray(value) && value.length <= 32 && new Set(value).size === value.length &&
            value.every(item => isText(item, 255) && /^wazuh-alerts-4\.x-\d{4}\.\d{2}\.\d{2}$/.test(item));
        requireValue(isObject(data) && data.schema_version === 1 && data.scope === "READ_ONLY_READER_OPERATIONS_ONLY" &&
            ["CONNECTED", "NOT_VERIFIED", "STALE", "UNAVAILABLE"].includes(data.status) && isTime(data.observed_at_utc) &&
            data.actions_created === 0 && data.automatic_changes === false && isObject(data.calendar) && isObject(data.review) && isObject(data.freshness) &&
            Array.isArray(data.next_steps) && data.next_steps.length <= 16 && data.next_steps.every(item => isText(item, 128) && /^[A-Z][A-Z0-9_]*$/.test(item)) &&
            Array.isArray(data.limitations) && data.limitations.length <= 16 && data.limitations.every(item => isText(item, 4000)));
        const calendar = data.calendar, review = data.review, freshness = data.freshness;
        requireValue(day(calendar.utc_day) && day(calendar.kst_day) && calendar.kst_utc_offset === "+09:00" &&
            /^wazuh-alerts-4\.x-\d{4}\.\d{2}\.\d{2}$/.test(calendar.utc_day_index) && (calendar.utc_day_in_scope === null || typeof calendar.utc_day_in_scope === "boolean") &&
            [calendar.query_days_utc, calendar.unreviewed_query_days_utc].every(values => Array.isArray(values) && values.length <= 32 &&
                new Set(values).size === values.length && values.every(day)) &&
            calendar.unreviewed_query_days_utc.every(value => calendar.query_days_utc.includes(value)) &&
            ["NOT_CONFIGURED", "UNKNOWN", "ACTIVE", "EXPIRED"].includes(review.status) && nullableTime(review.expires_at_utc));
        requireValue(nullableTime(freshness.last_successful_query_at) && nullableTime(freshness.last_received_manager_at) &&
            nullableTime(freshness.effective_expires_at) &&
            (freshness.ttl_seconds === null || Number.isFinite(freshness.ttl_seconds) && freshness.ttl_seconds > 0 && freshness.ttl_seconds <= 300) &&
            (freshness.remaining_seconds === null || Number.isFinite(freshness.remaining_seconds) && freshness.remaining_seconds >= 0 && freshness.remaining_seconds <= 300));
        if (data.query_history !== undefined && data.query_history !== null) {
            const history = data.query_history, keys = ["schema_version", "scope", "last_attempt_status", "last_attempt_at", "last_successful_query_at",
                "last_failure_at", "last_failure_code", "persistence", "runtime_verified", "current_data_restored"];
            requireValue(isObject(history) && Object.keys(history).length === keys.length && keys.every(key => Object.hasOwn(history, key)) &&
                history.schema_version === 1 && history.scope === "PROCESS_LOCAL_READER_QUERY_HISTORY_ONLY" &&
                ["NOT_VERIFIED", "SUCCEEDED", "FAILED"].includes(history.last_attempt_status) && history.persistence === "PROCESS_MEMORY_ONLY" &&
                history.runtime_verified === false && history.current_data_restored === false &&
                [history.last_attempt_at, history.last_successful_query_at, history.last_failure_at].every(value => nullableTime(value) &&
                    (value === null || Date.parse(value) <= Date.parse(data.observed_at_utc))) &&
                [null, "CURRENT_READER_QUERY_REJECTED"].includes(history.last_failure_code) &&
                (history.last_failure_at === null) === (history.last_failure_code === null));
            if (history.last_attempt_status === "NOT_VERIFIED") requireValue(history.last_attempt_at === null &&
                history.last_successful_query_at === null && history.last_failure_at === null);
            else {
                requireValue(isTime(history.last_attempt_at) && freshness.last_successful_query_at === history.last_successful_query_at);
                if (history.last_attempt_status === "SUCCEEDED") requireValue(isTime(history.last_successful_query_at) &&
                    Date.parse(history.last_attempt_at) <= Date.parse(history.last_successful_query_at) &&
                    (history.last_failure_at === null || Date.parse(history.last_failure_at) <= Date.parse(history.last_attempt_at)));
                else requireValue(isTime(history.last_failure_at) && Date.parse(history.last_attempt_at) <= Date.parse(history.last_failure_at) &&
                    (history.last_successful_query_at === null || Date.parse(history.last_successful_query_at) <= Date.parse(history.last_attempt_at)) &&
                    data.status !== "CONNECTED" && data.query === null && freshness.last_received_manager_at === null);
            }
        }
        if (data.query !== null) {
            const query = data.query;
            requireValue(isObject(query) && [query.start, query.end, query.requested_at, query.observed_at].every(isTime) &&
                Date.parse(query.start) < Date.parse(query.end) && Date.parse(query.end) <= Date.parse(query.observed_at) &&
                indices(query.indices) && query.indices.length > 0 && Number.isFinite(query.window_seconds) && query.window_seconds > 0 && query.window_seconds <= 86400 &&
                Number.isInteger(query.limit) && query.limit > 0 && query.limit <= 1000 && typeof query.complete === "boolean");
        }
        if (data.status === "CONNECTED") requireValue(data.query !== null && data.query.complete && review.status === "ACTIVE" &&
            isTime(review.expires_at_utc) && isTime(freshness.effective_expires_at) && freshness.remaining_seconds > 0 &&
            Date.parse(freshness.effective_expires_at) <= Date.parse(review.expires_at_utc));
        return data;
    }
    function scheduleReaderOperationsExpiry(data, epoch) {
        clearTimeout(state.readerOperationsTimer); state.readerOperationsTimer = null; state.readerOperationsExpired = false;
        const reader = data.readerOperationsView;
        if (!reader) return;
        const expiries = [reader.review.expires_at_utc, reader.freshness.effective_expires_at].filter(isTime);
        if (!expiries.length) return;
        const elapsed = state.snapshotRequestAt === null ? 0 : Math.max(0, performance.now() - state.snapshotRequestAt);
        const remaining = Math.min(...expiries.map(value => Date.parse(value))) - Date.parse(reader.observed_at_utc) - elapsed;
        if (remaining <= 0) { state.readerOperationsExpired = true; return; }
        if (remaining <= 2147483647) state.readerOperationsTimer = setTimeout(() => {
            if (epoch !== state.snapshotEpoch) return;
            state.readerOperationsExpired = true; state.readerOperationsTimer = null; renderReaderOperations();
        }, remaining);
    }
    function renderReaderOperations() {
        const target = byId("reader-operations-root"); if (!target) return;
        target.replaceChildren(); const data = state.snapshot?.readerOperationsView;
        const summary = byId("reader-operations-summary");
        if (!data || state.loading || state.error) {
            if (summary) summary.textContent = state.loading ? "읽기 범위 조회 중" : "읽기 운영 범위 미확인";
            target.append(node("p", {className: "packet-note", text: "읽기 구성·검토 기한·정확한 index 범위를 확인하지 못했습니다. 값이나 권한을 추정하지 않으며 새로고침에서 다시 확인합니다."})); return;
        }
        const fresh = data.freshness, review = data.review, calendar = data.calendar;
        const elapsed = state.snapshotRequestAt === null ? 0 : Math.max(0, performance.now() - state.snapshotRequestAt);
        const reviewExpired = review.status === "EXPIRED" || review.expires_at_utc !== null &&
            Date.parse(review.expires_at_utc) - Date.parse(data.observed_at_utc) <= elapsed;
        const expired = state.readerOperationsExpired || data.status === "STALE" || reviewExpired || fresh.remaining_seconds !== null && fresh.remaining_seconds * 1000 <= elapsed;
        const labels = {CONNECTED: "읽기 조회 연결 · 제한 범위", NOT_VERIFIED: "읽기 조회 미확인", STALE: "읽기 자료 만료", UNAVAILABLE: "읽기 조회 불가용"};
        if (summary) summary.textContent = expired ? "읽기 기한·자료 만료" : labels[data.status];
        target.append(node("h3", {text: "읽기 운영 범위와 만료 안내"}), node("p", {className: "packet-note", text: expired ?
            "표시 자료 또는 reader 검토 기한이 지났습니다. 현재 수신을 0건으로 해석하지 않습니다." : labels[data.status]}));
        const facts = node("dl", {className: "packet-facts"});
        for (const [label, value] of [["reader 검토", reviewExpired ? "검토 기한 만료" : {NOT_CONFIGURED: "미구성", UNKNOWN: "기한 미확인", ACTIVE: "검토 기한 내", EXPIRED: "검토 기한 만료"}[review.status]],
            ["검토 종료", review.expires_at_utc ? `${formattedTime(review.expires_at_utc)} KST` : "기한 미확인"],
            ["마지막 성공 조회", fresh.last_successful_query_at ? `${formattedTime(fresh.last_successful_query_at)} KST` : "성공 조회 미확인"],
            ["이번 조회에서 선택한 최근 Manager 시각", fresh.last_received_manager_at ? `${formattedTime(fresh.last_received_manager_at)} KST` : "선택 수신 시각 미확인"],
            ["표시 자료 만료", fresh.effective_expires_at ? `${formattedTime(fresh.effective_expires_at)} KST` : "표시 기한 미확인"],
            ["정확한 조회 index", data.query ? data.query.indices.join(", ") : "실행한 조회 index 미확인"],
            ["날짜 경계", `UTC ${calendar.utc_day} / KST ${calendar.kst_day} · 오늘 UTC index ${calendar.utc_day_in_scope === null ? "범위 미확인" : calendar.utc_day_in_scope ? "검토 범위 포함" : "검토 범위 밖"}`]])
            facts.append(fact(label, value));
        target.append(facts, node("p", {className: "packet-note", text: "마지막 수신 시각은 이번 제한 조회에서 선택한 기록 기준이며 전체 SIEM의 마지막 수신 시각·실시간 수집 건강을 뜻하지 않습니다."}),
            node("p", {className: "packet-note", text: reviewExpired || calendar.unreviewed_query_days_utc.length ?
                "검토 종료나 미검토 날짜는 자동으로 연장·추가하지 않습니다. 기존 등록 범위와 새 날짜의 읽기 전용 검토가 반영된 뒤 명시적으로 새로고침하세요. 저장된 조사 업무는 유지됩니다." :
                "자료 유효시간이 지나면 명시적으로 새로고침하세요. 검토 기한·권한·날짜 index는 자동 변경하지 않으며 저장된 조사 업무는 보존됩니다."}));
        if (data.query_history) {
            const history = data.query_history, details = node("dl", {className: "packet-facts"});
            details.append(fact("최근 조회 시도", {NOT_VERIFIED: "이 프로세스의 시도 기록 없음", SUCCEEDED: "최근 시도 성공", FAILED: "최근 시도 실패 · 현재 자료 사용 불가"}[history.last_attempt_status]),
                fact("시도 시작", history.last_attempt_at ? `${formattedTime(history.last_attempt_at)} KST` : "시도 시각 미확인"),
                fact("최근 실패 관측", history.last_failure_at ? `${formattedTime(history.last_failure_at)} KST` : "실패 관측 없음"));
            target.append(details, node("p", {className: "packet-note", text: "이 프로세스에서 수행한 조회의 기록입니다. 실패 뒤 남은 과거 성공 시각은 현재 연결·현재 자료의 유효성을 증명하지 않습니다. 재시작하거나 reader를 재구성하면 초기화됩니다."}));
        }
    }
    function safeAssetURL(value, assetId) {
        if (!ASSET_ID.test(assetId) || !isText(value, 256)) return null;
        const expected = `/api/console/assets/${encodeURIComponent(assetId)}`;
        return value === expected ? expected : null;
    }
    function validatePacketRecord(item) {
        const fields = ["records", "matched_record_ordinal", "matched_record_timestamp"];
        if (!fields.some(key => Object.hasOwn(item, key))) return;
        requireValue(isCount(item.records) && item.records > 0 && isCount(item.matched_record_ordinal) &&
            item.matched_record_ordinal > 0 && item.matched_record_ordinal <= item.records &&
            isTime(item.matched_record_timestamp));
    }
    function validatePacketContext(context, evidence) {
        requireValue(isObject(context) && context.scope === "REVERIFIED_RETAINED_ALERT_PACKET_AND_PAIRED_CAPTURES_ONLY" &&
            isObject(context.alert_packet) && Array.isArray(context.captures) && context.captures.length === 2 &&
            isObject(context.visibility) && Array.isArray(context.limitations) && context.limitations.length <= 8);
        const packet = context.alert_packet;
        requireValue(HASH.test(packet.sha256) && isCount(packet.bytes) && packet.bytes > 0 &&
            Number.isSafeInteger(packet.tcp_flags) && packet.tcp_flags >= 0 && packet.tcp_flags <= 511 &&
            isCount(packet.payload_bytes) && packet.payload_bytes <= packet.bytes &&
            ["ACK_WITHOUT_PAYLOAD", "ALERT_PACKET"].includes(packet.attachment_kind));
        requireValue(packet.attachment_kind === (packet.payload_bytes === 0 && packet.tcp_flags === 16 ? "ACK_WITHOUT_PAYLOAD" : "ALERT_PACKET"));
        context.captures.forEach((capture, index) => {
            requireValue(isObject(capture) && capture.role === ["sensor", "victim"][index] &&
                ASSET_ID.test(capture.evidence_id));
            validatePacketRecord(capture);
            requireValue(Object.hasOwn(capture, "records"));
            const artifact = evidence.find(item => item.id === capture.evidence_id);
            requireValue(artifact?.kind === "PCAP");
            ["records", "matched_record_ordinal", "matched_record_timestamp"].forEach(key =>
                requireValue(!Object.hasOwn(artifact, key) || artifact[key] === capture[key]));
        });
        requireValue(new Set(context.captures.map(item => item.evidence_id)).size === 2);
        const visibility = context.visibility;
        requireValue(isCount(visibility.victim_request_frame_count) && isCount(visibility.sensor_request_frame_count) &&
            visibility.victim_request_frame_count <= context.captures[1].records &&
            visibility.sensor_request_frame_count <= context.captures[0].records &&
            visibility.victim_request_frames_visible === "PASS" && visibility.clock_synchronization === "NOT VERIFIED");
        context.limitations.forEach(item => requireValue(isText(item, 2048)));
    }
    function validateIntelligence(card, detail) {
        requireValue(isObject(card) && card.case_id === detail.case.id &&
            CASE_ID.test(card.case_id) && detail.case.origin === HISTORY &&
            card.scope === "RETAINED_CASE_INTELLIGENCE_ONLY" && card.origin === HISTORY &&
            card.generator === "REVIEWED_CASE_PROJECTION" && card.model_executed === false);
        const references = new Set([detail.case.evidence_id, ...detail.alerts.map(item => item.id),
            ...detail.evidence.map(item => item.id)].filter(value => typeof value === "string"));
        const validateReferences = values => requireValue(Array.isArray(values) && values.length > 0 && values.length <= 32 &&
            values.every(value => isText(value, 1024) && value.length > 0 && references.has(value)) &&
            new Set(values).size === values.length);
        const validateRows = (values, maximum) => {
            requireValue(Array.isArray(values) && values.length <= maximum);
            values.forEach(item => {
                requireValue(isObject(item) && isText(item.text, 4096) && item.text.length > 0);
                validateReferences(item.evidence_refs);
            });
        };
        validateRows(card.facts, 16);
        validateRows(card.hypotheses, 4);
        validateRows(card.next_investigations, 4);
        [card.unknowns, card.limitations].forEach(values => requireValue(Array.isArray(values) && values.length <= 8 &&
            values.every(value => isText(value, 4096) && value.length > 0)));
        const review = card.review;
        requireValue(isObject(review) && ["TRUE_POSITIVE", "FALSE_POSITIVE", "BENIGN", "UNRESOLVED"].includes(review.verdict) &&
            review.verdict === detail.case.verdict && review.classification_verdict === detail.case.classification_verdict &&
            isText(review.reasoning, 8192) && review.reasoning.length > 0 && review.reasoning === detail.case.reasoning &&
            review.analyst === (detail.case.analyst ?? null) && review.decision_basis === (detail.case.decision_basis ?? null) &&
            (review.analyst === null || isText(review.analyst, 4096)) &&
            (review.decision_basis === null || isText(review.decision_basis, 4096)));
        const feedback = card.feedback;
        requireValue(isObject(feedback) && feedback.status === "PROPOSAL_ONLY" && feedback.applied === false &&
            isText(feedback.lesson, 4096) && feedback.lesson.length > 0 &&
            isText(feedback.proposed_improvement, 4096) && feedback.proposed_improvement.length > 0);
        validateReferences(feedback.evidence_refs);
    }
    function validateDetail(data, selectedCase) {
        requireValue(isObject(data) && isObject(data.case));
        validateCaseSummary(data.case);
        requireValue((data.case.summary === undefined || isText(data.case.summary, 8192)) &&
            (data.case.reasoning === undefined || isText(data.case.reasoning, 8192)));
        requireValue(data.case.id === selectedCase && Array.isArray(data.alerts) && data.alerts.length <= 128 &&
            data.alerts.length === data.case.alert_count && Array.isArray(data.timeline) && data.timeline.length <= 256 &&
            Array.isArray(data.evidence) && data.evidence.length <= 32 && Array.isArray(data.steps) && data.steps.length === 14 &&
            Array.isArray(data.limitations) && data.limitations.length <= 32 && isText(data.report_markdown, 200000));
        data.alerts.forEach(item => validateAlert(item, new Set([selectedCase])));
        data.timeline.forEach(item => requireValue(isObject(item) && isTime(item.timestamp) &&
            isText(item.label, 2048) && isText(item.kind, 64)));
        data.evidence.forEach(item => requireValue(isObject(item) && ASSET_ID.test(item.id) &&
            isText(item.label, 256) && isText(item.kind, 64) && HASH.test(item.sha256) && isCount(item.bytes) &&
            (item.download_url === null || safeAssetURL(item.download_url, item.id) !== null)));
        data.evidence.forEach(item => {
            validatePacketRecord(item);
            if (Object.hasOwn(item, "records")) requireValue(item.kind === "PCAP");
        });
        if (Object.hasOwn(data, "packet_context")) validatePacketContext(data.packet_context, data.evidence);
        data.steps.forEach((item, index) => requireValue(isObject(item) && item.number === index + 1 &&
            isText(item.name, 128) && Object.hasOwn(STEP_STATUS_LABELS, item.status) && isText(item.details, 8192)));
        data.limitations.forEach(item => requireValue(isText(item, 8192)));
        if (Object.hasOwn(data, "intelligence")) validateIntelligence(data.intelligence, data);
        return data;
    }
    const RELATION_REASON_LABELS = Object.freeze({SAME_SOURCE: "같은 출발지", SAME_DESTINATION: "같은 대상 자산", SAME_BEHAVIOR: "같은 탐지 행동"});
    const REVIEW_REASON_LABELS = Object.freeze({CLASSIFICATION_REVIEW: "분류 판정 검토 기록", UNRESOLVED_VERDICT: "판정 미해결", NO_ANALYST_RECORD: "분석가 기록 없음"});
    function validateRelations(data, filters = state.relationFilters) {
        requireValue(isObject(data) && data.scope === "RETAINED_CASE_RELATIONSHIPS_ONLY" &&
            data.origin === HISTORY && data.model_executed === false && data.runtime_verified === false &&
            isObject(data.filters) && isObject(data.coverage) && state.snapshot !== null);
        for (const key of ["asset", "behavior", "case_id"]) requireValue(data.filters[key] === filters[key]);
        const coverage = data.coverage;
        ["registered_case_count", "registered_alert_count", "matched_case_count", "matched_alert_count"].forEach(key => requireValue(isCount(coverage[key])));
        requireValue(coverage.basis === "REGISTERED_RETAINED_CASES_ONLY" &&
            coverage.matched_case_count <= coverage.registered_case_count && coverage.matched_alert_count <= coverage.registered_alert_count &&
            coverage.registered_case_count === state.snapshot.cases.length && coverage.registered_alert_count === state.snapshot.alerts.length);
        [coverage.window_start, coverage.window_end].forEach(value => requireValue(value === null || isTime(value)));
        if (coverage.window_start !== null && coverage.window_end !== null) requireValue(Date.parse(coverage.window_start) <= Date.parse(coverage.window_end));
        const knownIPs = new Set(state.snapshot.alerts.flatMap(item => [item.src_ip, item.dst_ip]));
        const knownBehaviors = new Set(state.snapshot.alerts.map(item => `${item.engine}:${item.sid}`));
        if (filters.asset !== null) requireValue(knownIPs.has(filters.asset));
        if (filters.behavior !== null) requireValue(knownBehaviors.has(filters.behavior));
        if (filters.case_id !== null) requireValue(state.snapshot.cases.some(item => item.id === filters.case_id));
        const anchorAlerts = filters.case_id === null ? [] : state.snapshot.alerts.filter(item => item.case_id === filters.case_id);
        const anchorSources = new Set(anchorAlerts.map(item => item.src_ip));
        const anchorDestinations = new Set(anchorAlerts.map(item => item.dst_ip));
        const anchorBehaviors = new Set(anchorAlerts.map(item => `${item.engine}:${item.sid}`));
        const validateTimesAndCounts = item => {
            requireValue(isCount(item.case_count) && item.case_count <= coverage.registered_case_count &&
                isCount(item.alert_count) && item.alert_count <= coverage.registered_alert_count &&
                isTime(item.first_seen) && isTime(item.last_seen) && Date.parse(item.first_seen) <= Date.parse(item.last_seen));
        };
        requireValue(Array.isArray(data.assets) && data.assets.length <= 8192 && Array.isArray(data.behaviors) && data.behaviors.length <= 4096 &&
            Array.isArray(data.cases) && data.cases.length === coverage.matched_case_count && data.cases.length <= 256);
        data.assets.forEach(item => {
            requireValue(isObject(item) && knownIPs.has(item.ip) && isText(item.ip, 64));
            validateTimesAndCounts(item);
            requireValue(isCount(item.source_case_count) && item.source_case_count <= item.case_count &&
                isCount(item.target_case_count) && item.target_case_count <= item.case_count);
        });
        requireValue(new Set(data.assets.map(item => item.ip)).size === data.assets.length);
        data.behaviors.forEach(item => {
            requireValue(isObject(item) && knownBehaviors.has(item.id) && item.id === `${item.engine}:${item.sid}` &&
                isText(item.engine, 64) && nativeInteger(item.sid, 1, 4294967295) && isText(item.label, 4096) &&
                Array.isArray(item.revisions) && item.revisions.length > 0 && item.revisions.length <= 4096 &&
                item.revisions.every(value => nativeInteger(value, 1, 4294967295)) && new Set(item.revisions).size === item.revisions.length);
            validateTimesAndCounts(item);
        });
        requireValue(new Set(data.behaviors.map(item => item.id)).size === data.behaviors.length);
        data.cases.forEach(item => {
            requireValue(isObject(item) && CASE_ID.test(item.id));
            const known = state.snapshot.cases.find(row => row.id === item.id);
            requireValue(known && item.title === known.title && item.observed_at === known.observed_at &&
                item.verdict === known.verdict && item.classification_verdict === known.classification_verdict &&
                isText(item.evidence_id, 128) && item.evidence_id === known.evidence_id && isCount(item.alert_count));
            const alerts = state.snapshot.alerts.filter(row => row.case_id === item.id);
            requireValue(item.alert_count === alerts.length);
            for (const [key, source] of [["source_ips", "src_ip"], ["destination_ips", "dst_ip"]]) {
                requireValue(Array.isArray(item[key]) && item[key].length <= 4096 && new Set(item[key]).size === item[key].length);
                const expected = new Set(alerts.map(row => row[source]));
                requireValue(item[key].length === expected.size && item[key].every(ip => expected.has(ip)));
            }
            const expectedBehaviors = new Set(alerts.map(row => `${row.engine}:${row.sid}`));
            requireValue(Array.isArray(item.behavior_ids) && item.behavior_ids.length === expectedBehaviors.size &&
                new Set(item.behavior_ids).size === item.behavior_ids.length && item.behavior_ids.every(id => expectedBehaviors.has(id)));
            const expectedRefs = new Set([known.evidence_id, ...alerts.map(row => row.id)]);
            requireValue(Array.isArray(item.evidence_refs) && item.evidence_refs.length > 0 && item.evidence_refs.length <= 4097 &&
                item.evidence_refs.length === expectedRefs.size &&
                new Set(item.evidence_refs).size === item.evidence_refs.length && item.evidence_refs.every(ref => expectedRefs.has(ref)));
            [[item.review_reasons, REVIEW_REASON_LABELS], [item.relation_reasons, RELATION_REASON_LABELS]].forEach(([reasons, labels]) =>
                requireValue(Array.isArray(reasons) && reasons.length <= 3 && new Set(reasons).size === reasons.length && reasons.every(reason => Object.hasOwn(labels, reason))));
            const expectedReview = [];
            if (known.classification_verdict === "FALSE_POSITIVE") expectedReview.push("CLASSIFICATION_REVIEW");
            if (known.verdict === "UNRESOLVED") expectedReview.push("UNRESOLVED_VERDICT");
            if (!known.analyst) expectedReview.push("NO_ANALYST_RECORD");
            requireValue(item.review_reasons.length === expectedReview.length && item.review_reasons.every(reason => expectedReview.includes(reason)));
            const expectedRelation = [];
            if (filters.case_id !== null) {
                if (item.source_ips.some(ip => anchorSources.has(ip))) expectedRelation.push("SAME_SOURCE");
                if (item.destination_ips.some(ip => anchorDestinations.has(ip))) expectedRelation.push("SAME_DESTINATION");
                if (item.behavior_ids.some(behavior => anchorBehaviors.has(behavior))) expectedRelation.push("SAME_BEHAVIOR");
            }
            requireValue(item.relation_reasons.length === expectedRelation.length && item.relation_reasons.every(reason => expectedRelation.includes(reason)));
            if (filters.case_id !== null) requireValue(item.id !== filters.case_id && item.relation_reasons.length > 0);
            if (filters.asset !== null) requireValue(item.source_ips.includes(filters.asset) || item.destination_ips.includes(filters.asset));
            if (filters.behavior !== null) requireValue(item.behavior_ids.includes(filters.behavior));
        });
        requireValue(new Set(data.cases.map(item => item.id)).size === data.cases.length &&
            data.cases.reduce((sum, item) => sum + item.alert_count, 0) === coverage.matched_alert_count &&
            Array.isArray(data.limitations) && data.limitations.length <= 12 && data.limitations.every(item => isText(item, 4096)));
        return data;
    }
    function resetRelations(clearFilters = false) {
        state.relationController?.abort(); ++state.relationEpoch;
        state.relationLoading = false; state.relationError = null; state.relations = null;
        if (clearFilters) state.relationFilters = {asset: null, behavior: null, case_id: null};
    }
    function renderRelationFilters() {
        const assets = byId("intelligence-asset-filter"), behaviors = byId("intelligence-behavior-filter");
        if (!assets || !behaviors) return;
        assets.replaceChildren(node("option", {value: "", text: "모든 자산"}));
        behaviors.replaceChildren(node("option", {value: "", text: "모든 행동"}));
        const data = state.relations;
        data?.assets.forEach(item => assets.append(node("option", {value: item.ip, text: `${item.ip} · ${item.case_count}개 사건`})));
        data?.behaviors.forEach(item => behaviors.append(node("option", {value: item.id, text: `${item.engine} SID ${item.sid} · ${item.case_count}개 사건`})));
        assets.value = state.relationFilters.asset || ""; behaviors.value = state.relationFilters.behavior || "";
        assets.disabled = behaviors.disabled = state.relationLoading;
        const form = byId("intelligence-filter-form");
        if (form) form.querySelector("button[type=submit]").disabled = state.relationLoading;
    }
    function renderRelations() {
        const target = byId("intelligence-results"), panel = byId("view-intelligence");
        if (!target || !panel) return;
        target.replaceChildren(); panel.setAttribute("aria-busy", String(state.relationLoading));
        renderRelationFilters();
        const context = byId("intelligence-filter-context"); context.replaceChildren();
        if (state.relationFilters.case_id) {
            const anchor = state.snapshot?.cases.find(item => item.id === state.relationFilters.case_id);
            context.append(node("span", {text: `연결 기준 사건: ${anchor?.title || state.relationFilters.case_id}`}),
                node("button", {type: "button", className: "text-button", "data-intelligence-clear-anchor": "true", text: "사건 기준 해제"}));
        }
        if (state.relationLoading) { target.append(emptyState("관련 사건을 읽고 있습니다.", "보존된 자산·행동의 연결 근거를 정리합니다.", false, true)); return; }
        if (state.relationError) {
            target.append(node("div", {className: "error-banner", role: "alert"}, node("strong", {text: "사건 연결을 확인하지 못했습니다."}),
                node("p", {text: state.relationError}), node("button", {type: "button", className: "text-button", "data-action": "retry-intelligence", text: "같은 조건 다시 조회"})));
            return;
        }
        const data = state.relations;
        if (!data) { target.append(emptyState("보존 사건의 관계를 살펴보세요.", "인텔리전스 메뉴를 선택하면 자산과 탐지 행동별 사건을 불러옵니다.", false, true)); return; }
        target.append(node("div", {className: "intelligence-summary"}, node("strong", {text: `선택 사건 ${data.coverage.matched_case_count}건`}),
            node("p", {text: `등록된 보존 사건 ${data.coverage.registered_case_count}건 · 선택 경보 ${data.coverage.registered_alert_count}건 안에서 연결`})),
            node("p", {className: "source-history", text: data.coverage.window_start ? `${formattedTime(data.coverage.window_start)} — ${formattedTime(data.coverage.window_end)} KST · 원천 기록 구간` : "보존 관측 구간 없음"}));
        const assetList = node("div", {className: "intelligence-entity-list"});
        data.assets.forEach(item => assetList.append(node("button", {type: "button", className: "intelligence-entity", "data-intelligence-asset": item.ip,
            "aria-pressed": String(state.relationFilters.asset === item.ip)},
            node("strong", {className: "mono", text: item.ip}), node("small", {text: `${item.case_count}개 사건 · 출발지 ${item.source_case_count} / 대상 ${item.target_case_count}`}))));
        const behaviorList = node("div", {className: "intelligence-entity-list"});
        data.behaviors.forEach(item => behaviorList.append(node("button", {type: "button", className: "intelligence-entity", "data-intelligence-behavior": item.id,
            "aria-pressed": String(state.relationFilters.behavior === item.id)}, node("strong", {text: `${item.engine} SID ${item.sid}`}),
            node("small", {text: item.label}), node("small", {text: `${item.case_count}개 사건 · ${item.alert_count}개 선택 경보 · rev ${item.revisions.join(", ")}`}))));
        if (!data.assets.length) assetList.append(node("p", {className: "panel-placeholder", text: "등록된 사건에 자산 관측이 없습니다."}));
        if (!data.behaviors.length) behaviorList.append(node("p", {className: "panel-placeholder", text: "등록된 사건에 탐지 행동이 없습니다."}));
        target.append(node("div", {className: "intelligence-entity-grid"},
            node("section", {className: "intelligence-entity-column", "aria-label": "보존 자산별 사건"}, node("h3", {text: "관측된 자산"}), assetList),
            node("section", {className: "intelligence-entity-column", "aria-label": "보존 탐지 행동별 사건"}, node("h3", {text: "기록된 탐지 행동"}), behaviorList)), node("h3", {text: "사건 이력 · 최근 관측순"}));
        if (!data.cases.length) {
            const empty = emptyState("이 조건에 연결된 사건이 없습니다.", "다른 자산·행동을 선택하거나 전체 사건에서 다시 살펴보세요.", false, true);
            empty.append(node("button", {type: "button", className: "button button-secondary", "data-action": "all-intelligence", text: "전체 사건 보기"})); target.append(empty);
        } else {
            const chronology = node("ol", {className: "intelligence-chronology"});
            data.cases.forEach(item => {
                const reasons = node("div", {className: "intelligence-case-reasons"});
                item.relation_reasons.forEach(reason => reasons.append(node("span", {className: "intelligence-reason", text: RELATION_REASON_LABELS[reason]})));
                item.review_reasons.forEach(reason => reasons.append(node("span", {className: "intelligence-reason intelligence-review-reason", text: REVIEW_REASON_LABELS[reason]})));
                const article = node("article", {className: "intelligence-case"}, node("div", {className: "intelligence-case-heading"},
                    node("h3", {text: item.title}), node("time", {datetime: item.observed_at, text: `${formattedTime(item.observed_at)} KST`})),
                    verdictBadge(item), node("p", {className: "intelligence-case-coordinates", text: `${item.source_ips.join(", ")} → ${item.destination_ips.join(", ")}`}), reasons,
                    node("p", {className: "source-history", text: `${item.alert_count}개 보존 경보 · ${item.behavior_ids.join(" / ")}`}),
                    node("div", {className: "intelligence-case-actions"}, node("button", {type: "button", className: "button button-primary", "data-case-id": item.id, text: "조사 열기"}),
                        node("button", {type: "button", className: "button button-secondary", "data-intelligence-case": item.id, text: "이 사건과 관련된 기록"})),
                    node("p", {className: "intelligence-reference", text: `연결 근거 ${item.evidence_refs.join(" · ")}`}));
                chronology.append(node("li", {}, article));
            });
            target.append(chronology);
        }
        target.append(node("ul", {className: "intelligence-limitations"}, ...data.limitations.map(text => node("li", {text}))));
    }
    async function loadRelations(filters = state.relationFilters) {
        if (!state.snapshot || state.scope !== "historical" || state.view !== "intelligence") return;
        state.relationController?.abort();
        const controller = new AbortController(), epoch = ++state.relationEpoch;
        const selected = {asset: filters.asset || null, behavior: filters.behavior || null, case_id: filters.case_id || null};
        state.relationController = controller; state.relationFilters = selected; state.relationLoading = true; state.relationError = null;
        renderRelations();
        const params = new URLSearchParams(); Object.entries(selected).forEach(([key, value]) => { if (value !== null) params.set(key, value); });
        try {
            const data = validateRelations(await fetchJSON(`/api/console/intelligence${params.size ? `?${params.toString()}` : ""}`, controller), selected);
            if (controller.signal.aborted || epoch !== state.relationEpoch || state.scope !== "historical" || state.view !== "intelligence") return;
            state.relations = data;
            byId("announcer").textContent = `보존된 사건 ${data.coverage.matched_case_count}건의 연결 근거를 불러왔습니다.`;
        } catch (error) {
            if (epoch !== state.relationEpoch || controller.signal.aborted && controller.signal.reason !== "timeout") return;
            state.relationError = error instanceof ViewError ? error.message : "보존 사건의 관계를 확인하지 못했습니다.";
        } finally {
            if (epoch === state.relationEpoch) { state.relationLoading = false; renderRelations(); }
        }
    }
    function openIntelligence(filters = state.relationFilters) {
        changeScope("historical"); changeView("intelligence"); void loadRelations(filters);
    }
    async function fetchJSON(url, controller) {
        const timeout = setTimeout(() => controller.abort("timeout"), 15000);
        try {
            const response = await fetch(url, {method: "GET", headers: {Accept: "application/json"},
                cache: "no-store", credentials: "same-origin", redirect: "error", signal: controller.signal});
            if (!response.ok) {
                if (response.status === 401 || response.status === 403) throw new ViewError("이 자료를 조회할 권한이 없습니다.");
                if (response.status === 404) throw new ViewError("선택한 관측 자료를 찾을 수 없습니다.");
                throw new ViewError("보존 자료의 연결 또는 무결성을 확인하지 못했습니다. 다시 조회해 주세요.");
            }
            const length = response.headers.get("Content-Length");
            if (length !== null && (!/^\d+$/.test(length) || Number(length) > 2000000)) throw new ViewError("조회할 자료의 크기가 허용 범위를 넘습니다.");
            const text = await response.text();
            if (text.length > 2000000) throw new ViewError("조회할 자료의 크기가 허용 범위를 넘습니다.");
            try { return JSON.parse(text); } catch { throw new ViewError("관측 자료의 응답 형식을 확인할 수 없습니다."); }
        } catch (error) {
            if (controller.signal.aborted) {
                if (controller.signal.reason === "timeout") throw new ViewError("자료 조회 시간이 초과되었습니다. 다시 조회해 주세요.");
                throw error;
            }
            if (error instanceof ViewError) throw error;
            throw new ViewError("서버에 연결하지 못했습니다. 연결 상태를 확인하고 다시 조회해 주세요.");
        } finally { clearTimeout(timeout); }
    }

    function resetCaseAI() {
        state.aiController?.abort(); ++state.aiEpoch;
        state.aiController = null; state.ai = null;
        resetCaseImprovements();
        resetCaseBriefing();
    }
    function resetCaseBriefing() {
        state.briefingController?.abort(); ++state.briefingEpoch;
        state.briefingController = null; state.briefing = null;
    }
    function validateBriefingEnvelope(data, detail) {
        requireValue(isObject(data) && detail.case.origin === HISTORY && detail.intelligence &&
            data.case_id === detail.case.id && ["ready", "generating", "unavailable", "draft"].includes(data.status) &&
            typeof data.generation_available === "boolean" && typeof data.review_writable === "boolean" &&
            (data.error === null || isText(data.error, 128)));
        const inspectionTarget = {subject_type: "case", subject_id: detail.case.id, work_id: null};
        if (data.briefing_draft === null) {
            requireValue(data.status !== "draft");
            return withDispatchInspection({draft: null, review: null, writable: data.review_writable,
                generationAvailable: data.generation_available, status: data.status, failed: data.error !== null}, data, inspectionTarget);
        }
        const draft = data.briefing_draft, briefing = draft.briefing;
        requireValue(isObject(draft) && draft.kind === "AI_INVESTIGATION_BRIEFING" && draft.case_id === detail.case.id &&
            draft.status === "DRAFT_NOT_REVIEWED" && draft.source_origin === HISTORY && draft.model_executed === true &&
            HASH.test(draft.input_sha256) && HASH.test(draft.draft_sha256) && isObject(draft.runtime_identity) &&
            HASH.test(draft.runtime_identity.proof_sha256) && isObject(draft.model_info) &&
            draft.model_info.model_name === "qwen2.5:7b-instruct-q4_K_M" &&
            draft.actions_created === 0 && Array.isArray(draft.approval_requests) && draft.approval_requests.length === 0 &&
            draft.global_gates === "BLOCKED" && isObject(briefing) && isText(briefing.summary, 1000) &&
            briefing.summary.trim().length >= 12 && Array.isArray(draft.references) &&
            draft.references.length >= 1 && draft.references.length <= 6 && isObject(draft.context_summary));
        const references = new Map(), knownCases = state.snapshot?.cases ?? [detail.case];
        const knownAlerts = state.snapshot?.alerts ?? detail.alerts;
        const selectedRefs = new Set([detail.case.evidence_id, ...detail.alerts.map(item => item.id),
            ...detail.evidence.map(item => item.id)].filter(value => typeof value === "string"));
        const kinds = {SELECTED_CASE: 0, RELATED_CASE: 0, REVIEWED_KNOWLEDGE: 0};
        draft.references.forEach(item => {
            requireValue(isObject(item) && /^[ERK][1-9][0-9]?$/.test(item.id) && !references.has(item.id) &&
                Object.hasOwn(kinds, item.kind) && isText(item.label, 1024) && item.label.length > 0 && HASH.test(item.sha256) &&
                (item.case_id === null || CASE_ID.test(item.case_id)) && Array.isArray(item.evidence_refs) &&
                item.evidence_refs.length > 0 && item.evidence_refs.length <= 4097 &&
                item.evidence_refs.every(value => isText(value, 1024) && value.length > 0) &&
                new Set(item.evidence_refs).size === item.evidence_refs.length);
            if (item.kind === "SELECTED_CASE") requireValue(item.id === "E1" && item.case_id === detail.case.id &&
                item.evidence_refs.every(value => selectedRefs.has(value)));
            if (item.kind === "RELATED_CASE") {
                requireValue(/^R/.test(item.id) && item.case_id !== detail.case.id);
                const related = knownCases.find(value => value.id === item.case_id);
                requireValue(related && related.origin === HISTORY);
                const allowed = new Set([related.evidence_id, ...knownAlerts.filter(value => value.case_id === item.case_id).map(value => value.id)]);
                requireValue(item.evidence_refs.every(value => allowed.has(value)));
            }
            if (item.kind === "REVIEWED_KNOWLEDGE") requireValue(/^K/.test(item.id));
            if (Object.hasOwn(item, "text")) requireValue(isText(item.text, 2400));
            if (Object.hasOwn(item, "source_case_id")) requireValue(item.source_case_id === null || CASE_ID.test(item.source_case_id));
            ++kinds[item.kind]; references.set(item.id, item);
        });
        requireValue(kinds.SELECTED_CASE === 1 && kinds.RELATED_CASE <= 3 && kinds.REVIEWED_KNOWLEDGE <= 2 &&
            draft.context_summary.related_case_count === kinds.RELATED_CASE &&
            draft.context_summary.knowledge_count === kinds.REVIEWED_KNOWLEDGE &&
            isText(draft.context_summary.knowledge_status, 128));
        const validateRefs = values => requireValue(Array.isArray(values) && values.length > 0 && values.length <= 6 &&
            new Set(values).size === values.length && values.every(value => references.has(value)));
        validateRefs(briefing.summary_refs); requireValue(briefing.summary_refs.includes("E1"));
        requireValue(Array.isArray(briefing.questions) && briefing.questions.length === 2 &&
            Array.isArray(briefing.unknowns) && briefing.unknowns.length >= 1 && briefing.unknowns.length <= 2 &&
            briefing.unknowns.every(value => isText(value, 1000) && value.trim().length > 0));
        briefing.questions.forEach(item => {
            requireValue(isObject(item) && isText(item.question, 600) && item.question.trim().length > 0 &&
                isText(item.reason, 600) && item.reason.trim().length > 0);
            validateRefs(item.evidence_refs);
        });
        const review = draft.review;
        requireValue(typeof draft.review_writable === "boolean" && draft.review_writable === data.review_writable);
        if (review !== null) {
            requireValue(isObject(review) && REVIEW_ID.test(review.review_id) && review.case_id === draft.case_id &&
                review.draft_sha256 === draft.draft_sha256 && review.input_sha256 === draft.input_sha256 &&
                review.runtime_proof_sha256 === draft.runtime_identity.proof_sha256 &&
                ["ACCEPT", "REJECT"].includes(review.decision) && isTime(review.recorded_at_utc) &&
                isText(review.reviewer, 80) && review.reviewer.trim().length > 0 && isText(review.reason, 2000) &&
                review.reason.trim().length > 0 && (review.corrected_summary === null || isText(review.corrected_summary, 1000)) &&
                review.principal_trust === "LOCAL_SELF_REPORTED" && review.scope === "INVESTIGATION_DRAFT_REVIEW_ONLY" &&
                review.case_verdict_changed === false && review.actions_created === 0 && review.knowledge_promoted === false &&
                draft.review_status === (review.decision === "ACCEPT" ? "ACCEPTED" : "REJECTED"));
        } else requireValue(draft.review_status === "NOT_REVIEWED");
        return withDispatchInspection({draft, review, writable: draft.review_writable, references,
            generationAvailable: data.generation_available, status: data.status, failed: data.error !== null}, data, inspectionTarget);
    }
    function currentBriefingCase(caseId, epoch) {
        return epoch === state.briefingEpoch && state.scope === "historical" && !state.caseLoading &&
            state.selectedCase === caseId && state.detail?.case.id === caseId;
    }
    function newBriefingView(caseId, loading = false) {
        return {caseId, loading, data: null, notice: null, error: null,
            form: {decision: "", reviewer: "", reason: "", corrected_summary: ""}};
    }
    const DISPATCH_SECURITY_REASONS = {
        PROMPT_DIRECT_OVERRIDE: "기존 지시를 무시하도록 요구하는 입력 패턴을 발견했습니다.",
        PROMPT_ROLE_OVERRIDE: "모델의 역할·권한을 바꾸려는 입력 패턴을 발견했습니다.",
        PROMPT_EXTRACTION: "내부 지시·비공개 내용을 추출하려는 입력 패턴을 발견했습니다.",
        PROMPT_JAILBREAK: "안전 경계를 우회하려는 입력 패턴을 발견했습니다.",
        PROMPT_TAG_ESCAPE: "데이터와 지시의 경계를 벗어나려는 입력 패턴을 발견했습니다.",
        OUTPUT_DESTRUCTIVE_COMMAND: "모델 출력에 위험한 실행 지시 패턴을 발견했습니다.",
        INSPECTION_DATA_INVALID: "검사할 자료의 형식을 확인하지 못했습니다.",
        INSPECTION_BOUNDS_EXCEEDED: "검사할 자료가 허용된 크기를 벗어났습니다.",
        INSPECTION_UNAVAILABLE: "보안 패턴 검사를 완료하지 못했습니다.",
        DLP_SECRET_BLOCKED: "승인된 정책에 따라 비밀 정보의 모델 전송을 차단했습니다.",
        DLP_BULK_PII_BLOCKED: "승인된 정책에 따라 대량 개인정보의 모델 전송을 차단했습니다.",
        DLP_MASK_PREPARATION_REQUIRED: "개인정보 마스킹 입력 준비가 완료되지 않아 전송하지 않았습니다.",
        DLP_TOKEN_SCOPE_INVALID: "이번 입력에서 발급하지 않은 개인정보 토큰이 출력되어 수용하지 않았습니다.",
        DLP_MASK_BOUNDS_EXCEEDED: "마스킹할 자료가 허용된 크기나 깊이를 벗어났습니다.",
        DLP_MASK_INPUT_INVALID: "마스킹 준비 자료의 형식을 확인하지 못했습니다.",
        DLP_MASK_TOKEN_COLLISION: "원 자료에 예약된 개인정보 토큰이 있어 새 입력을 준비하지 않았습니다.",
        DLP_MASK_PAYLOAD_INVALID: "마스킹할 실제 모델 입력을 구성하지 못했습니다.",
        DLP_MASK_METADATA_INVALID: "마스킹 정책과 토큰의 결속 정보를 확인하지 못했습니다.",
        DLP_MASK_PROTECTED_FIELD: "근거 식별값의 개인정보를 원 신원을 바꾸면서 전송할 수 없습니다.",
        DLP_MASK_REBUILD_INVALID: "마스킹된 입력과 선택지를 일관되게 준비하지 못했습니다.",
        DLP_MASK_PREPARATION_UNAVAILABLE: "개인정보 마스킹 준비를 완료하지 못해 전송하지 않았습니다."
    };
    function validateDispatchInspection(value) {
        const keys = ["schema_version", "scope", "inspection_version", "phase", "decision", "reason_codes", "content_sha256", "content_bytes", "input_sha256",
            "generate_request_dispatched", "generate_response_received", "model_executed", "execution_outcome", "raw_content_saved"];
        requireValue(isObject(value) && Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key)) && value.schema_version === 1 &&
            value.scope === "AI_DISPATCH_PATTERN_INSPECTION_ONLY" && value.inspection_version === "DISPATCH-INSPECTION-1" && ["INPUT", "OUTPUT"].includes(value.phase) && value.decision === "BLOCK" &&
            Array.isArray(value.reason_codes) && value.reason_codes.length > 0 && value.reason_codes.length <= Object.keys(DISPATCH_SECURITY_REASONS).length &&
            new Set(value.reason_codes).size === value.reason_codes.length && value.reason_codes.every(code => Object.hasOwn(DISPATCH_SECURITY_REASONS, code)) &&
            (value.content_sha256 === null || HASH.test(value.content_sha256)) && (value.content_bytes === null || isCount(value.content_bytes)) && (value.input_sha256 === null || HASH.test(value.input_sha256)) &&
            typeof value.generate_request_dispatched === "boolean" && typeof value.generate_response_received === "boolean" && [false, true, null].includes(value.model_executed) &&
            ["NOT_DISPATCHED", "UNKNOWN", "COMPLETED_OUTPUT_REJECTED"].includes(value.execution_outcome) && value.raw_content_saved === false);
        if (value.phase === "INPUT") requireValue(value.generate_request_dispatched === false && value.generate_response_received === false && value.model_executed === false && value.execution_outcome === "NOT_DISPATCHED");
        else requireValue(value.generate_request_dispatched === true && value.generate_response_received === true && ["UNKNOWN", "COMPLETED_OUTPUT_REJECTED"].includes(value.execution_outcome));
        return value;
    }
    function validateInspectionHistory(value, target) {
        const keys = ["schema_version", "scope", "status", "records", "raw_content_saved", "history_only", "binding_status"];
        requireValue(isObject(value) && Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key)) &&
            value.schema_version === 1 && value.scope === "LOCAL_AI_INSPECTION_HISTORY_ONLY" &&
            ["AVAILABLE", "NOT_CONFIGURED", "UNAVAILABLE"].includes(value.status) && Array.isArray(value.records) && value.records.length <= 10 &&
            value.raw_content_saved === false && value.history_only === true && value.binding_status === "RETAINED_ATTEMPTS_ONLY" && isObject(target) &&
            ["case", "asset", "observation"].includes(target.subject_type) && isText(target.subject_id, 128));
        requireValue(target.subject_type === "observation" ? REVIEW_ID.test(target.work_id) : target.work_id === null);
        if (value.status !== "AVAILABLE") requireValue(value.records.length === 0);
        const recordKeys = ["record_id", "recorded_at_utc", "subject_type", "subject_id", "work_id", "inspection"], ids = new Set();
        value.records.forEach(record => {
            requireValue(isObject(record) && Object.keys(record).length === recordKeys.length && recordKeys.every(key => Object.hasOwn(record, key)) &&
                typeof record.record_id === "string" && record.record_id.startsWith("INSP-") && REVIEW_ID.test(record.record_id.slice(5)) &&
                record.record_id.slice(5) === record.record_id.slice(5).toLowerCase() &&
                !ids.has(record.record_id) && isTime(record.recorded_at_utc) &&
                /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|\+00:00)$/.test(record.recorded_at_utc) &&
                record.subject_type === target.subject_type && record.subject_id === target.subject_id && record.work_id === target.work_id);
            validateDispatchInspection(record.inspection); ids.add(record.record_id);
        });
        return value;
    }
    function withDispatchInspection(view, data, target) {
        let result = view;
        if (data.security_inspection != null) {
            try { result = {...result, securityInspection: validateDispatchInspection(data.security_inspection)}; }
            catch { result = {...result, securityInspectionError: true}; }
        }
        if (data.security_inspection_history !== undefined) {
            try { result = {...result, securityInspectionHistory: validateInspectionHistory(data.security_inspection_history, target)}; }
            catch { result = {...result, securityInspectionHistoryError: true}; }
        }
        return result;
    }
    async function dispatchInspectionError(response) {
        if (response.status !== 403) return null;
        try {
            const size = response.headers.get("Content-Length"); requireValue(size === null || /^\d+$/.test(size) && Number(size) <= 16384);
            const text = await response.text(); requireValue(text.length <= 16384);
            const body = JSON.parse(text), audit = validateDispatchInspection(body.security_inspection);
            requireValue(body.detail === (audit.phase === "INPUT" ? "AI_DISPATCH_INPUT_BLOCKED" : "AI_DISPATCH_OUTPUT_BLOCKED"));
            let preservationUnavailable = false;
            if (body.security_inspection_preservation !== undefined) {
                const value = body.security_inspection_preservation;
                const valid = isObject(value) && Object.keys(value).length === 2 &&
                    Object.hasOwn(value, "scope") && Object.hasOwn(value, "status") && value.scope === "LOCAL_APP_RECORD_ONLY" &&
                    ["AVAILABLE", "UNAVAILABLE", "NOT_CONFIGURED"].includes(value.status);
                preservationUnavailable = !valid || value.status === "UNAVAILABLE";
            }
            const message = audit.phase === "INPUT" ? "보안 패턴 검사에서 모델 전송 전에 생성을 차단했습니다. 원천과 검사 사유를 확인하세요." :
                "모델 출력의 보안 패턴 검사에서 새 초안 수용을 차단했습니다. 이전 실행·실패 기록은 유지됩니다.";
            const error = new ViewError(message + (preservationUnavailable ? " 차단은 유지했으나 로컬 이력 보존을 확인하지 못했습니다." : ""));
            error.status = 403; error.securityInspection = audit; return error;
        } catch { return null; }
    }
    function retainInspectionView(error, previous) {
        const audit = error.securityInspection;
        return audit?.phase === "INPUT" && audit.generate_request_dispatched === false && audit.model_executed === false &&
            audit.execution_outcome === "NOT_DISPATCHED" && HASH.test(audit.input_sha256) && previous?.draft?.input_sha256 === audit.input_sha256;
    }
    function dispatchInspectionPanel(value, unavailable = false) {
        if (!value && !unavailable) return null;
        const panel = node("aside", {className: "inspection-note", role: "status"});
        if (!value) { panel.append(node("p", {text: "AI 보안 검사 주석을 확인하지 못했습니다. 기존 모델 초안·검토와 별도로 확인하세요."})); return panel; }
        const audit = validateDispatchInspection(value);
        panel.append(node("h4", {text: audit.phase === "INPUT" ? "모델 전송 전 입력 차단" : "모델 출력 수용 차단"}),
            node("p", {text: audit.phase === "INPUT" ? "이 요청은 모델에 전송하지 않았습니다. 기존 초안·로컬 검토·이전 실패는 별도 기록으로 유지합니다." :
                "모델 요청 후 출력 수용을 차단했습니다. 새 초안을 성공으로 저장하거나 과거 초안으로 자동 대체하지 않습니다."}));
        const list = node("ul"); audit.reason_codes.forEach(code => list.append(node("li", {text: DISPATCH_SECURITY_REASONS[code]})));
        panel.append(list, node("p", {className: "packet-note", text: "앱의 제한된 보안 패턴 검사입니다. 검사 원문은 신규 저장하지 않으며 전체 보안 정책의 완료·원천 판정·조치 승인을 뜻하지 않습니다."}));
        return panel;
    }
    function inspectionHistoryPanel(view) {
        const history = view?.securityInspectionHistory;
        if (!history && !view?.securityInspectionHistoryError) return null;
        const panel = node("aside", {className: "inspection-note", "aria-label": "보존된 AI 차단 요청 이력"});
        panel.append(node("h4", {text: "보존된 AI 차단 요청 이력"}), node("p", {text:
            "과거 요청의 로컬 검사 기록입니다. 현재 초안의 검사·원천 실측·사람의 승인이나 전체 보안 정책 완료를 뜻하지 않습니다."}));
        if (view?.securityInspectionHistoryError || history.status === "UNAVAILABLE") {
            panel.append(node("p", {text: "보존된 차단 이력을 확인하지 못했습니다. 차단 요청이 없었다는 뜻은 아닙니다."})); return panel;
        }
        if (history.status === "NOT_CONFIGURED") {
            panel.append(node("p", {text: "차단 이력 보존 경로가 설정되지 않았습니다."})); return panel;
        }
        if (!history.records.length) panel.append(node("p", {text: "이 대상의 보존된 차단 요청 이력은 0건입니다. 안전 판정이 아닙니다."}));
        else panel.append(node("p", {text: `이 대상에서 반환된 최대10건 중 ${history.records.length}건을 표시합니다. 전체 요청 수가 아닙니다.`}));
        history.records.forEach(record => {
            const audit = record.inspection, row = node("article", {className: "inspection-note"});
            row.append(node("h5", {text: audit.phase === "INPUT" ? "입력 검사 · 모델 전송 전 차단" : "출력 검사 · 모델 전송 후 수용 차단"}),
                node("p", {text: `기록 시각(UTC): ${record.recorded_at_utc} · 요청 이력 ID: ${record.record_id}`}),
                node("p", {text: audit.execution_outcome === "NOT_DISPATCHED" ? "모델 요청 미전송 · 모델 미실행" :
                    audit.execution_outcome === "UNKNOWN" ? "모델 요청 후 차단 · 실행 완료 여부 미확인" : "모델 실행 후 출력 수용 거절"}),
                node("p", {text: `입력 SHA-256: ${audit.input_sha256 ?? "미확보"}`}));
            const reasons = node("ul"); audit.reason_codes.forEach(code => reasons.append(node("li", {text: DISPATCH_SECURITY_REASONS[code]})));
            row.append(reasons); panel.append(row);
        });
        panel.append(node("p", {className: "packet-note", text: "검사 원문 저장·복원 없음 · 로컬 보존 이력이며 WORM/SIEM 전체 인수나 조치 승인이 아닙니다."}));
        return panel;
    }
    function inputMaskingPanel(info) {
        if (info.input_masking === undefined) return null;
        const panel = node("aside", {className: "inspection-note"}), value = info.input_masking;
        try {
            const keys = ["policy_version", "request_pii_count", "token_count", "issued_tokens", "unmasked_projection_sha256",
                "masked_projection_sha256", "hash_scope", "restoration_permitted"];
            requireValue(isObject(value) && Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key)) &&
                value.policy_version === "ADR-020-MASK-PREPARATION-1" && value.hash_scope === "LOGICAL_SYSTEM_PROMPT_FORMAT_BEFORE_MASKING_ANNOTATION" &&
                Number.isSafeInteger(value.request_pii_count) && value.request_pii_count >= 0 && value.request_pii_count < 5 &&
                Number.isSafeInteger(value.token_count) && value.token_count >= 1 && value.token_count <= 64 &&
                Array.isArray(value.issued_tokens) && value.issued_tokens.length === value.token_count &&
                value.issued_tokens.every((token, index) => new RegExp(`^\\[PII_(?:RRN|PHONE|EMAIL|CARD|BANK|PASSPORT|LICENCE)_${index + 1}\\]$`).test(token)) &&
                HASH.test(value.unmasked_projection_sha256) && HASH.test(value.masked_projection_sha256) && value.restoration_permitted === false);
            panel.append(node("h5", {text: "개인정보를 마스킹한 AI 입력"}), node("p", {text:
                `요청에서 확인한 개인정보 ${value.request_pii_count}건 · 준비 복사본의 토큰 ${value.token_count}개 · 원문 자동 복원 없음`}),
                node("p", {className: "iw-caption", text: "ADR-020 기준의 입력 준비 기록입니다. 원천 신원·참조 해시를 바꾸거나 원천 승인·전체 보안 정책 완료를 뜻하지 않습니다."}));
        } catch { panel.append(node("p", {text: "마스킹 입력의 결속 정보를 확인하지 못했습니다. 이 주석으로 안전 여부를 판단하지 마세요."})); }
        return panel;
    }
    function nativePerformancePanel(info) {
        if (info.performance === undefined) return null;
        const panel = node("details", {className: "ai-draft-metadata"}, node("summary", {text: "단일 모델 요청의 실행 구간"}));
        try {
            const value = info.performance, nativeKeys = ["total_duration", "load_duration", "prompt_eval_count", "prompt_eval_duration", "eval_count", "eval_duration"],
                clientKeys = ["client_request_ms", "identity_before_ms", "identity_after_ms"];
            const exact = (row, keys) => isObject(row) && Object.keys(row).length === keys.length && keys.every(key => Object.hasOwn(row, key));
            requireValue(exact(value, ["schema_version", "scope", "status", "native", "derived", "client", "units", "measurement_boundaries", "limitations"]) &&
                value.schema_version === 1 && value.scope === "SINGLE_LOCAL_NATIVE_GENERATION_TIMING_ONLY" && exact(value.native, nativeKeys) &&
                exact(value.client, clientKeys) && nativeKeys.every(key => value.native[key] === null || Number.isSafeInteger(value.native[key]) && value.native[key] >= 0) &&
                clientKeys.every(key => value.client[key] === null || typeof value.client[key] === "number" && Number.isFinite(value.client[key]) && value.client[key] >= 0 && value.client[key] <= 86400000));
            const native = value.native, duration = key => native[key] === null ? null : native[key] / 1000000,
                rate = (count, duration) => native[count] === null || native[duration] === null || native[duration] <= 0 ? null : native[count] * 1000000000 / native[duration];
            const expected = {total_ms: duration("total_duration"), load_ms: duration("load_duration"), prompt_eval_ms: duration("prompt_eval_duration"), eval_ms: duration("eval_duration"),
                prompt_tokens_per_second: rate("prompt_eval_count", "prompt_eval_duration"), eval_tokens_per_second: rate("eval_count", "eval_duration")};
            requireValue(exact(value.derived, Object.keys(expected)) && Object.entries(expected).every(([key, expected]) => expected === null ? value.derived[key] === null :
                typeof value.derived[key] === "number" && Number.isFinite(value.derived[key]) && Math.abs(value.derived[key] - expected) <= Math.max(1, expected) * 1e-12));
            const status = nativeKeys.every(key => native[key] !== null) ? "AVAILABLE" : [...Object.values(native), ...Object.values(value.client)].some(item => item !== null) ? "PARTIAL" : "UNAVAILABLE";
            const units = {native_duration: "nanoseconds", native_count: "tokens", derived_duration: "milliseconds", client_duration: "milliseconds", rate: "tokens_per_second"};
            requireValue(value.status === status && exact(value.units, Object.keys(units)) && Object.entries(units).every(([key, expected]) => value.units[key] === expected) &&
                exact(value.measurement_boundaries, ["native", ...clientKeys]) && value.measurement_boundaries.native === "OLLAMA_REPORTED_STAGES_NOT_CLIENT_WALL_CLOCK" &&
                value.measurement_boundaries.client_request_ms === "CALLER_MEASURED_REQUEST_INTERVAL_EXCLUDES_SEPARATE_IDENTITY_CHECKS" &&
                value.measurement_boundaries.identity_before_ms === "CALLER_MEASURED_PRE_REQUEST_IDENTITY_CHECK_ONLY" &&
                value.measurement_boundaries.identity_after_ms === "CALLER_MEASURED_POST_REQUEST_IDENTITY_CHECK_ONLY" &&
                JSON.stringify(value.limitations) === JSON.stringify(["SINGLE_GENERATION_NOT_END_TO_END_SLA", "METADATA_AVAILABILITY_NOT_PERFORMANCE_ACCEPTANCE", "NO_MODEL_QUALITY_SOURCE_OR_ACTION_APPROVAL"]));
            const ms = value => value === null ? "미제공" : `${value.toFixed(2)} ms`, tps = value => value === null ? "미제공" : `${value.toFixed(2)} token/s`;
            panel.append(node("dl", {className: "packet-facts"}, fact("요청·응답 구간", ms(value.client.client_request_ms)), fact("모델 전체 · 원천 보고", ms(expected.total_ms)),
                fact("모델 적재", ms(expected.load_ms)), fact("모델 입력 처리", ms(expected.prompt_eval_ms)), fact("모델 생성", ms(expected.eval_ms)),
                fact("생성 속도 · 원천 보고", tps(expected.eval_tokens_per_second)), fact("앞선 신원 확인", ms(value.client.identity_before_ms)), fact("뒤따른 신원 확인", ms(value.client.identity_after_ms))),
                node("p", {className: "iw-caption", text: "단일 실행의 측정 구간입니다. 요청·응답 구간에는 호출 wrapper 비용이 포함될 수 있으며 순수 추론 시간·전체 응답시간·SLA·모델 품질의 통과 판정이 아닙니다."}));
        } catch { panel.append(node("p", {text: "실행 구간의 결속 정보를 확인하지 못했습니다. 누락 값을 0이나 성능 통과로 처리하지 않습니다."})); }
        return panel;
    }
    async function fetchBriefingJSON(caseId, method, controller, review = null) {
        const timeout = setTimeout(() => controller.abort("timeout"), method === "POST" && review === null ? 330000 : 15000);
        try {
            const suffix = review === null ? "" : "/review";
            const options = {method, headers: {Accept: "application/json"}, cache: "no-store", credentials: "same-origin",
                redirect: "error", signal: controller.signal};
            if (method === "POST") {
                options.headers["Content-Type"] = "application/json";
                options.headers["X-Aegis-Review"] = "local";
                options.body = JSON.stringify(review ?? {});
            }
            const response = await fetch(`/api/console/cases/${encodeURIComponent(caseId)}/ai-briefing${suffix}`, options);
            if (!response.ok) {
                const inspection = method === "POST" && review === null ? await dispatchInspectionError(response) : null;
                if (inspection) throw inspection;
                const message = response.status === 409 ? "브리핑 또는 검토 상태가 바뀌었거나 요청이 처리 중입니다. 저장된 브리핑을 다시 조회해 주세요." :
                    response.status === 401 || response.status === 403 ? "이 경로에서 브리핑 생성·검토를 요청할 권한이 없습니다." :
                    response.status === 422 ? "검토 결과·표시명·사유·수정 요약의 내용을 확인해 주세요." :
                    response.status === 404 ? "선택 사건의 브리핑 자료를 찾지 못했습니다." :
                    method === "GET" ? "브리핑을 확인하지 못했습니다. 기존 사건 근거는 계속 볼 수 있습니다." :
                    "브리핑 요청을 완료하지 못했습니다. 요청은 자동으로 반복하지 않습니다.";
                const error = new ViewError(message); error.status = response.status; throw error;
            }
            const length = response.headers.get("Content-Length");
            requireValue(length === null || /^\d+$/.test(length) && Number(length) <= 700000);
            const text = await response.text(); requireValue(text.length <= 700000);
            try { return JSON.parse(text); } catch { throw new ViewError("브리핑 응답 형식을 확인하지 못했습니다."); }
        } catch (error) {
            if (controller.signal.aborted && controller.signal.reason !== "timeout") throw error;
            if (controller.signal.reason === "timeout") throw new ViewError("브리핑 요청 시간이 초과되었습니다. 서버에서 계속 처리될 수 있으므로 생성 요청을 자동으로 반복하지 않습니다.");
            if (error instanceof ViewError) throw error;
            throw new ViewError("브리핑 경로에 연결하지 못했습니다. 요청을 자동으로 반복하지 않습니다.");
        } finally { clearTimeout(timeout); }
    }
    function updateBriefingReport(data, caseId) {
        if (state.scope !== "historical" || state.detail?.case.id !== caseId || state.selectedCase !== caseId) return;
        if (Object.hasOwn(data, "report_markdown")) {
            requireValue(isText(data.report_markdown, 200000));
            state.detail.report_markdown = data.report_markdown;
            const report = byId("case-report-markdown"); if (report) report.textContent = data.report_markdown;
        }
    }
    async function loadCaseBriefing() {
        const caseId = state.detail?.case.id;
        if (!CASE_ID.test(caseId) || !state.detail?.intelligence || state.scope !== "historical" ||
                BRIEFING_IMPROVEMENT_CASES.has(caseId) && state.improvementMutations.has(caseId)) return;
        invalidateBriefingImprovements(caseId);
        state.briefingController?.abort();
        const epoch = ++state.briefingEpoch, controller = new AbortController();
        state.briefingController = controller; state.briefing = newBriefingView(caseId, true); renderCaseBriefing();
        try {
            const data = await fetchBriefingJSON(caseId, "GET", controller);
            if (!currentBriefingCase(caseId, epoch) || controller.signal.aborted) return;
            state.briefing.data = validateBriefingEnvelope(data, state.detail);
        } catch (error) {
            if (!currentBriefingCase(caseId, epoch) || controller.signal.aborted && controller.signal.reason !== "timeout") return;
            state.briefing.error = error instanceof ViewError ? error.message : "브리핑을 확인하지 못했습니다.";
        } finally {
            if (currentBriefingCase(caseId, epoch)) {
                state.briefing.loading = false; renderCaseBriefing();
                if (BRIEFING_IMPROVEMENT_CASES.has(caseId)) void loadCaseImprovements();
            }
        }
    }
    async function generateCaseBriefing() {
        const caseId = state.detail?.case.id, current = state.briefing;
        if (!current || !currentBriefingCase(caseId, state.briefingEpoch) || !current.data?.generationAvailable ||
                current.loading || current.data.status === "generating" || state.briefingMutations.has(caseId) ||
                BRIEFING_IMPROVEMENT_CASES.has(caseId) && state.improvementMutations.has(caseId)) return;
        invalidateBriefingImprovements(caseId);
        state.briefingController?.abort();
        const epoch = ++state.briefingEpoch, controller = new AbortController();
        state.briefingController = controller; state.briefingMutations.add(caseId);
        state.briefing = newBriefingView(caseId);
        state.briefing.notice = "승인된 모델로 조사 브리핑을 작성하고 있습니다. 수 분이 걸릴 수 있으며 사건 근거는 계속 살펴볼 수 있습니다.";
        renderCaseBriefing();
        try {
            const data = await fetchBriefingJSON(caseId, "POST", controller);
            if (!currentBriefingCase(caseId, epoch) || controller.signal.aborted) return;
            state.briefing.data = validateBriefingEnvelope(data, state.detail);
            updateBriefingReport(data, caseId);
            state.briefing.notice = "새 브리핑을 받았습니다. 인용 근거와 조사 질문을 확인하고 채택·기각을 기록하세요.";
            byId("announcer").textContent = state.briefing.notice;
        } catch (error) {
            if (!currentBriefingCase(caseId, epoch) || controller.signal.aborted && controller.signal.reason !== "timeout") return;
            if (retainInspectionView(error, current.data)) state.briefing = current;
            if (error.securityInspection) state.briefing.securityInspection = error.securityInspection;
            state.briefing.error = error instanceof ViewError ? error.message : "브리핑을 생성하지 못했습니다.";
            state.briefing.notice = null;
        } finally {
            state.briefingMutations.delete(caseId);
            if (currentBriefingCase(caseId, epoch)) {
                renderCaseBriefing(); byId("case-briefing-status")?.focus();
                if (BRIEFING_IMPROVEMENT_CASES.has(caseId)) void loadCaseImprovements();
            }
        }
    }
    async function saveCaseBriefingReview() {
        const view = state.briefing, caseId = state.detail?.case.id;
        if (!view?.data?.draft || !view.data.writable || view.caseId !== caseId || view.loading || state.briefingMutations.has(caseId) ||
                BRIEFING_IMPROVEMENT_CASES.has(caseId) && state.improvementMutations.has(caseId)) return;
        const fields = view.form;
        if (!["ACCEPT", "REJECT"].includes(fields.decision) || !fields.reviewer.trim() || !fields.reason.trim()) {
            view.error = "검토 결과, 검토자 표시명과 사유를 모두 입력해 주세요.";
            renderCaseBriefing(); return;
        }
        const payload = {draft_sha256: view.data.draft.draft_sha256, decision: fields.decision,
            reviewer: fields.reviewer.trim(), reason: fields.reason.trim(), corrected_summary: fields.corrected_summary.trim() || null,
            previous_review_id: view.data.review?.review_id ?? null};
        invalidateBriefingImprovements(caseId);
        const epoch = state.briefingEpoch, controller = new AbortController(); state.briefingController = controller;
        state.briefingMutations.add(caseId); view.error = null; view.notice = "브리핑 검토를 저장하고 있습니다."; renderCaseBriefing();
        try {
            const data = await fetchBriefingJSON(caseId, "POST", controller, payload);
            if (!currentBriefingCase(caseId, epoch) || controller.signal.aborted) return;
            view.data = validateBriefingEnvelope(data, state.detail); updateBriefingReport(data, caseId);
            view.notice = "검토를 저장하고 조사 보고서에 연결했습니다. 기존 사건 판정과 모델 원문은 유지됩니다.";
            view.form = {reviewer: fields.reviewer, reason: "", corrected_summary: "", decision: ""};
            byId("announcer").textContent = view.notice;
        } catch (error) {
            if (!currentBriefingCase(caseId, epoch) || controller.signal.aborted && controller.signal.reason !== "timeout") return;
            view.error = error instanceof ViewError ? error.message : "브리핑 검토를 저장하지 못했습니다.";
            view.notice = null; if (error.status === 409) view.data = null;
        } finally {
            state.briefingMutations.delete(caseId);
            if (currentBriefingCase(caseId, epoch)) {
                renderCaseBriefing(); byId("case-briefing-status")?.focus();
                if (BRIEFING_IMPROVEMENT_CASES.has(caseId)) void loadCaseImprovements();
            }
        }
    }
    function validateAIEnvelope(data, detail) {
        requireValue(isObject(data) && isObject(data.ai_draft));
        const draft = data.ai_draft, analysis = draft.analysis;
        requireValue(AI_CASES.has(detail.case.id) && draft.case_id === detail.case.id &&
            draft.source_origin === HISTORY && draft.model_executed === true &&
            HASH.test(draft.draft_sha256) && HASH.test(draft.input_sha256) &&
            ["NOT_REVIEWED", "ACCEPTED", "REJECTED"].includes(draft.review_status) &&
            draft.actions_created === 0 && Array.isArray(draft.approval_requests) && draft.approval_requests.length === 0 &&
            draft.global_gates === "BLOCKED" && isObject(analysis) && analysis.incident_id === detail.case.id);
        const info = analysis.model_info;
        requireValue(isObject(info) && info.model_executed === true && info.model_identity_verified === true &&
            info.is_mock === false && info.actions_created === 0 && info.tools_executed === 0 &&
            isText(info.model_name, 256) && isText(info.prompt_version, 128));
        if (Object.hasOwn(info, "knowledge_input_refs")) {
            requireValue(Array.isArray(info.knowledge_input_refs) && info.knowledge_input_refs.length <= 2);
            info.knowledge_input_refs.forEach(item => requireValue(isObject(item) &&
                isText(item.document_title, 512) && isText(item.chunk_id, 256) && HASH.test(item.sha256)));
        }
        requireValue(isText(analysis.summary, 240) && analysis.summary.trim().length > 0 &&
            Array.isArray(analysis.attack_mapping) && analysis.attack_mapping.length === 0 &&
            analysis.risk_assessment === null && Array.isArray(analysis.recommended_actions) && analysis.recommended_actions.length === 0);
        for (const [key, maximum] of Object.entries({observed_facts: 2, hypotheses: 1, unknowns: 2, recommended_investigations: 1})) {
            requireValue(Array.isArray(analysis[key]) && analysis[key].length <= maximum &&
                analysis[key].every(value => isText(value, 4096) && value.trim().length > 0));
        }
        const allowed = new Set(detail.intelligence.facts.flatMap(row => row.evidence_refs));
        requireValue(Array.isArray(analysis.evidence_refs) && analysis.evidence_refs.length > 0 && analysis.evidence_refs.length <= 128 &&
            analysis.evidence_refs.every(value => isText(value, 1024) && allowed.has(value)));
        requireValue(Array.isArray(analysis.knowledge_refs) && analysis.knowledge_refs.length <= 1);
        analysis.knowledge_refs.forEach(item => requireValue(isObject(item) &&
            isText(item.document_title, 512) && isText(item.chunk_id, 256) && HASH.test(item.sha256)));
        const review = draft.review ?? data.review ?? null;
        if (review !== null) {
            requireValue(isObject(review) && isText(review.review_id, 128) && review.review_id.length > 0 &&
                review.case_id === draft.case_id && review.draft_sha256 === draft.draft_sha256 &&
                review.input_sha256 === draft.input_sha256 && ["ACCEPT", "REJECT"].includes(review.decision) &&
                isText(review.reviewer, 80) && review.reviewer.trim().length > 0 &&
                isText(review.reason, 2000) && review.reason.trim().length > 0 &&
                (review.corrected_summary === null || isText(review.corrected_summary, 1000)) && isTime(review.recorded_at_utc));
            requireValue(draft.review_status === (review.decision === "ACCEPT" ? "ACCEPTED" : "REJECTED"));
        } else requireValue(draft.review_status === "NOT_REVIEWED");
        const writable = draft.review_writable ?? data.review_writable ?? false;
        requireValue(typeof writable === "boolean");
        return {draft, review, writable};
    }
    async function fetchAIJSON(caseId, method, controller, payload = null) {
        const isReview = payload !== null, timeoutMs = method === "POST" && !isReview ? 330000 : 15000;
        const timeout = setTimeout(() => controller.abort("timeout"), timeoutMs);
        try {
            const url = `/api/console/cases/${encodeURIComponent(caseId)}/ai-analysis${isReview ? "/review" : ""}`;
            const options = {method, headers: {Accept: "application/json"}, cache: "no-store",
                credentials: "same-origin", redirect: "error", signal: controller.signal};
            if (method === "POST") {
                options.headers["Content-Type"] = "application/json";
                options.headers["X-Aegis-Review"] = "local";
            }
            if (isReview) {
                options.body = JSON.stringify(payload);
            }
            const response = await fetch(url, options);
            if (response.status === 404 && method === "GET") return null;
            if (!response.ok) {
                const message = response.status === 409 ? "초안이나 검토 기록이 바뀌었습니다. 저장된 초안을 다시 조회한 뒤 검토해 주세요." :
                    response.status === 401 || response.status === 403 ? "이 경로에서 AI 초안 검토를 저장할 권한이 없습니다." :
                    response.status === 422 ? "검토자 표시명·사유·요약의 길이와 내용을 확인해 주세요." :
                    method === "GET" ? "저장된 AI 초안을 확인하지 못했습니다. 기존 사건 근거는 계속 볼 수 있습니다." :
                    "검증된 AI 초안을 받지 못했습니다. 모델 요청은 자동으로 반복하지 않습니다.";
                const error = new ViewError(message); error.status = response.status; throw error;
            }
            const length = response.headers.get("Content-Length");
            requireValue(length === null || /^\d+$/.test(length) && Number(length) <= 700000);
            const text = await response.text();
            requireValue(text.length <= 700000);
            try { return JSON.parse(text); } catch { throw new ViewError("AI 초안 응답 형식을 확인하지 못했습니다."); }
        } catch (error) {
            if (controller.signal.aborted && controller.signal.reason !== "timeout") throw error;
            if (controller.signal.reason === "timeout") throw new ViewError("AI 요청 시간이 초과되었습니다. 요청이 서버에서 계속 처리될 수 있어 자동 재시도하지 않습니다.");
            if (error instanceof ViewError) throw error;
            throw new ViewError("AI 경로에 연결하지 못했습니다. 요청을 자동으로 반복하지 않습니다.");
        } finally { clearTimeout(timeout); }
    }
    function currentAICase(caseId, epoch) {
        return epoch === state.aiEpoch && state.scope === "historical" && !state.caseLoading &&
            state.detail?.case.id === caseId && state.selectedCase === caseId;
    }
    async function loadCaseAI() {
        const caseId = state.detail?.case.id;
        if (!AI_CASES.has(caseId) || state.scope !== "historical") return;
        state.aiController?.abort();
        const controller = new AbortController(), epoch = ++state.aiEpoch;
        state.aiController = controller;
        state.ai = {caseId, loading: true, data: null, error: null, notice: null, form: {reviewer: "", reason: "", corrected_summary: "", decision: ""}};
        renderCaseAI();
        try {
            const data = await fetchAIJSON(caseId, "GET", controller);
            if (!currentAICase(caseId, epoch) || controller.signal.aborted) return;
            state.ai.data = data === null ? null : validateAIEnvelope(data, state.detail);
        } catch (error) {
            if (!currentAICase(caseId, epoch) || controller.signal.aborted && controller.signal.reason !== "timeout") return;
            state.ai.error = error instanceof ViewError ? error.message : "AI 초안을 확인하지 못했습니다.";
        } finally {
            if (currentAICase(caseId, epoch)) { state.ai.loading = false; renderCaseAI(); }
        }
    }
    async function generateCaseAI() {
        const caseId = state.detail?.case.id;
        if (!AI_CASES.has(caseId) || state.scope !== "historical" || state.caseLoading || state.ai?.loading || state.aiMutations.has(caseId) || state.improvementMutations.has(caseId)) return;
        state.aiController?.abort();
        const epoch = ++state.aiEpoch, controller = new AbortController();
        state.aiMutations.add(caseId);
        state.ai = {caseId, loading: false, data: null, error: null, notice: "승인된 모델로 초안을 생성하고 있습니다. 완료 전에는 요청을 반복하지 마세요.", form: {reviewer: "", reason: "", corrected_summary: "", decision: ""}};
        renderCaseAI(); renderCaseImprovements();
        try {
            const data = await fetchAIJSON(caseId, "POST", controller);
            if (!currentAICase(caseId, epoch)) return;
            state.ai.data = validateAIEnvelope(data, state.detail);
            state.ai.notice = "새 AI 초안을 받았습니다. 원 사건 근거와 대조한 뒤 채택 또는 기각을 기록하세요.";
            byId("announcer").textContent = state.ai.notice;
        } catch (error) {
            if (!currentAICase(caseId, epoch)) return;
            state.ai.error = error instanceof ViewError ? error.message : "AI 초안을 생성하지 못했습니다.";
            state.ai.notice = null;
        } finally {
            state.aiMutations.delete(caseId);
            if (currentAICase(caseId, epoch)) {
                renderCaseAI(); byId("case-ai-status")?.focus();
                if (state.improvements?.caseId === caseId) void loadCaseImprovements();
            }
            else if (state.detail?.case.id === caseId && state.scope === "historical") void loadCaseAI();
        }
    }
    async function saveCaseAIReview() {
        const ai = state.ai, caseId = state.detail?.case.id;
        if (!ai?.data || !ai.data.writable || ai.caseId !== caseId || state.aiMutations.has(caseId) || state.improvementMutations.has(caseId)) return;
        const fields = ai.form;
        if (!["ACCEPT", "REJECT"].includes(fields.decision) || !fields.reviewer.trim() || !fields.reason.trim()) {
            ai.error = "검토 결과, 검토자 표시명과 사유를 모두 입력해 주세요."; renderCaseAI(); return;
        }
        const payload = {draft_sha256: ai.data.draft.draft_sha256, decision: fields.decision,
            reviewer: fields.reviewer.trim(), reason: fields.reason.trim(),
            corrected_summary: fields.corrected_summary.trim() || null,
            previous_review_id: ai.data.review?.review_id ?? null};
        const epoch = state.aiEpoch, controller = new AbortController();
        state.aiMutations.add(caseId); ai.error = null; ai.notice = "검토 기록을 저장하고 있습니다."; renderCaseAI(); renderCaseImprovements();
        try {
            const data = await fetchAIJSON(caseId, "POST", controller, payload);
            if (!currentAICase(caseId, epoch)) return;
            ai.data = validateAIEnvelope(data, state.detail);
            ai.notice = "검토를 저장했습니다. 기존 사건 판정과 원 AI 문장은 변경하지 않았습니다.";
            ai.form = {reviewer: fields.reviewer, reason: "", corrected_summary: "", decision: ""};
            byId("announcer").textContent = ai.notice;
        } catch (error) {
            if (!currentAICase(caseId, epoch)) return;
            ai.error = error instanceof ViewError ? error.message : "검토 기록을 저장하지 못했습니다.";
            if (error.status === 409) ai.data = null;
            ai.notice = null;
        } finally {
            state.aiMutations.delete(caseId);
            if (currentAICase(caseId, epoch)) {
                renderCaseAI(); byId("case-ai-status")?.focus();
                if (state.improvements?.caseId === caseId) void loadCaseImprovements();
            }
            else if (state.detail?.case.id === caseId && state.scope === "historical") void loadCaseAI();
        }
    }

    function renderScope() {
        const history = state.scope === "historical";
        const current = currentInfo();
        byId("scope-select").value = state.scope;
        byId("scope-notice").classList.toggle("is-historical", history);
        const status = byId("scope-status");
        status.replaceChildren(node("i", {className: `status-dot ${history ? "is-historical" : "is-neutral"}`}),
            node("span", {text: history ? "선별된 과거 실측" : currentStatusLabel(current)}));
        byId("sidebar-current-status").replaceChildren(node("i", {className: "status-dot is-neutral"}),
            node("span", {text: currentStatusLabel(current)}));
        const descriptions = {
            QUERY_CONNECTED: "검토된 날짜 index와 Sensor·Suricata 조건의 읽기 조회만 확인했습니다. 패킷 가시성·센서 가동·전체 SIEM 상태는 별도 검증이 필요합니다.",
            STALE: "마지막 조회 자료의 유효시간이 지났습니다. 현재 경보와 집계는 비워 두었으니 새로고침으로 다시 확인하세요.",
            QUERY_FAILED: "현재 Wazuh 읽기 조회에 실패했습니다. 연결과 읽기 권한을 확인한 뒤 새로고침해 주세요.",
            NOT_VERIFIED: current.validationMessage || "현재 읽기 조회의 관측 구간과 출처를 확인하지 못했습니다.",
        };
        textAt("scope-notice-title", history ? "보존·선별된 과거 실측을 보고 있습니다." : currentStatusLabel(current));
        const range = state.snapshot ? `${formattedTime(state.snapshot.historical.window_start, shortDateFormat)} — ${formattedTime(state.snapshot.historical.window_end, shortDateFormat)} KST` : state.loading ? "관측 구간을 읽는 중" : "관측 구간 미확인";
        textAt("scope-notice-description", history ? `${range} · 공개 보존된 선택 경보만 집계합니다. 관측창 전체 경보 수나 현재 상태가 아닙니다.` : descriptions[current.status]);
        byId("history-shortcut").hidden = history;
        textAt("alerts-scope-description", history ? "공개 보존된 선택 경보입니다. 전체 경보량과 현재 사건을 의미하지 않습니다." : "현재 조회 중 독립 원천 근거가 확인된 경보만 표시합니다. 출처 미확인 자료는 제외합니다.");
        textAt("recent-alerts-title", history ? "보존된 실측 경보" : "현재 경보");
        textAt("recent-alerts-description", history ? "선택 경보에서 같은 사건의 조사 근거로 이동합니다." : "근거가 결속된 경보는 같은 원천의 보존 조사 기록으로 연결합니다. 현재 사건 전체 집계는 미검증입니다.");
        textAt("trend-title", history ? "선별 실측 경보의 관측 시각" : "현재 관측 흐름");
        textAt("trend-description", history ? "공개 보존된 선택 경보의 분 단위 건수입니다. 전체 트래픽·EPS가 아닙니다." : "읽기 조회 기록과 전체 경보 추세·EPS 검증을 구분합니다.");
        byId("scope-select").disabled = ["assets", "work", "collection"].includes(state.view);
        byId("screen-fetched-at").hidden = ["assets", "work", "collection"].includes(state.view);
        if (state.view === "assets") {
            status.replaceChildren(node("i", {className: "status-dot is-neutral"}), node("span", {text: `자산 자료 · ${INTEGRATED_FILTERS[state.assets.origin]}`}));
            textAt("scope-notice-title", `등록 자산의 ${INTEGRATED_FILTERS[state.assets.origin]} 자료를 보고 있습니다.`);
            textAt("scope-notice-description", "자산 화면의 자료 출처 선택을 사용하세요. 원천별 출처와 조회 가능 범위를 구분하며 현재 수집 상태나 전역 인수 결과로 환산하지 않습니다.");
            byId("history-shortcut").hidden = true;
        } else if (state.view === "work") {
            byId("scope-notice").classList.toggle("is-historical", false);
            status.replaceChildren(node("i", {className: "status-dot is-neutral"}), node("span", {text: "로컬 조사 업무 기록"}));
            textAt("scope-notice-title", "직접 등록한 조사 업무와 이력입니다.");
            textAt("scope-notice-description", "로컬 업무 상태·우선순위와 변경 이력입니다. 작성자 표시명은 자체 기재한 정보입니다. 대상별 실측·미확인·합성 출처를 구분하며 원 판정·AI 검토·운영 승인과 별도로 유지합니다.");
            byId("history-shortcut").hidden = true;
        } else if (state.view === "collection") {
            byId("scope-notice").classList.toggle("is-historical", false);
            status.replaceChildren(node("i", {className: "status-dot is-neutral"}), node("span", {text: "Manager 로컬 읽기"}));
            textAt("scope-notice-title", "수집 관측과 실측 경보 판정을 구분합니다.");
            textAt("scope-notice-description", "수동 조회한 운영 로그·경보 메타데이터와 에이전트 연결 관측입니다. 원천 실측·센서 건강·전체 SIEM 상태는 미확인이며 기존 보존 조사와 판정은 그대로 유지합니다.");
            byId("history-shortcut").hidden = true;
        }
    }
    function renderCurrentQuery() {
        const current = currentInfo();
        const panel = byId("current-query-panel");
        panel.hidden = state.scope === "historical";
        panel.setAttribute("aria-busy", String(state.loading));
        textAt("current-query-status", currentStatusLabel(current));
        const facts = byId("current-query-facts"), indices = byId("current-query-indices");
        facts.replaceChildren(); indices.replaceChildren();
        const query = current.query;
        facts.append(fact("조회 구간 · Manager 시각", query ? `${formattedTime(query.start)} — ${formattedTime(query.end)} KST` : "미확인"),
            fact("마지막 성공 조회", current.observedAt ? `${formattedTime(current.observedAt)} KST` : "미확인"),
            fact("최근 응답 건수", query ? `${countFormat.format(query.returned_count)}건` : "—"),
            fact("최근 응답의 표시 제외", query ? `${countFormat.format(query.withheld_count)}건` : "—"),
            fact("최근 응답의 실측 출처 확인", query ? `${countFormat.format(query.admitted_count)}건` : "—"),
            fact(current.reviewExpired ? "읽기 연동 검토 유효기한" : "자료 유효기한", current.reviewExpired ? `${formattedTime(current.reviewExpiresAt)} KST` : current.expiresAt ? `${formattedTime(current.expiresAt)} KST` : "미확인"));
        if (query) query.indices.forEach(index => indices.append(node("p", {className: "source-history mono", text: index})));
        else indices.append(node("p", {className: "source-history", text: "승인된 조회 index를 확인하지 못했습니다."}));
        let explanation = "연결·조회 범위가 확인되기 전에는 현재 수치를 표시하지 않습니다.";
        if (query && current.connected) {
            explanation = query.total === 0 ?
                "명시한 날짜 index와 Sensor·Suricata 조건의 완전 조회에서 결과가 0건이었습니다. 전체 SIEM 무경보·센서 정상 판정은 아닙니다." :
                `최근 조회 응답 ${countFormat.format(query.returned_count)}건 중 ${countFormat.format(query.withheld_count)}건은 출처 미확인 자료로 표시에서 제외했습니다. 조회 건수와 표시 제외 건수는 위협·차단 건수가 아닙니다.`;
        } else if (current.reviewExpired) {
            explanation = "읽기 연동 검토기간이 만료되어 현재 경보와 집계를 비웠습니다. 조회 범위와 읽기 권한을 다시 검토해야 합니다.";
        } else if (current.status === "STALE") {
            explanation = "아래 값은 마지막 성공 조회의 기록입니다. 자료가 만료되어 현재 경보와 집계는 표시하지 않습니다.";
        } else if (current.status === "QUERY_FAILED") {
            explanation = "현재 읽기 조회에 실패했습니다. 이전 경보나 과거 실측을 현재 값으로 사용하지 않습니다.";
        } else if (current.validationMessage) explanation = current.validationMessage;
        textAt("current-query-quality", explanation);
    }
    function renderMetrics() {
        const data = state.snapshot;
        const history = state.scope === "historical";
        const current = currentInfo();
        textAt("metric-alerts-label", history ? "보존된 실측 경보" : "검토된 조회 범위의 경보");
        textAt("metric-cases-label", history ? "보존된 조사 사례" : "조사할 사건");
        textAt("metric-latest-label", history ? "가장 최근 보존 관측" : "마지막 성공 조회");
        textAt("metric-alerts", history && data ? countFormat.format(data.historical.alert_count) : current.metric === 0 ? "0" : "—");
        textAt("metric-cases", history && data ? countFormat.format(data.historical.case_count) : "—");
        textAt("metric-latest", history && data ? formattedTime(data.historical.window_end, timeFormat) : current.observedAt ? formattedTime(current.observedAt, timeFormat) : "—");
        textAt("metric-alerts-caption", history ? "공개 보존된 선택 경보만" : current.metric === 0 ? "명시한 완전 조회 구간의 결과만" : "현재 집계 미확인");
        textAt("metric-cases-caption", history ? "기존 실측 근거에 연결된 사례" : "현재 사건 집계 미검증");
        textAt("metric-latest-caption", history && data ? `${formattedTime(data.historical.window_end, shortDateFormat)} KST` : current.observedAt ? `${formattedTime(current.observedAt, shortDateFormat)} KST · 조회 기록` : "조회 시각 미확인");
        textAt("metric-connection", {QUERY_CONNECTED: "조회 연결", STALE: "유효시간 경과", QUERY_FAILED: "조회 실패", NOT_VERIFIED: "미확인"}[current.status]);
        textAt("metric-connection-caption", "패킷 가시성·센서 정상 여부는 별도 검증");
        const badge = byId("navigation-alert-count");
        badge.hidden = !history || !data;
        badge.textContent = history && data ? countFormat.format(data.historical.alert_count) : "";
    }
    function renderSources() {
        const list = byId("source-list");
        const zones = byId("zone-list");
        list.replaceChildren(); zones.replaceChildren();
        if (!state.snapshot) {
            list.append(node("p", {className: "panel-placeholder", text: state.loading ? "수집원 자료를 읽는 중입니다." : "수집원 자료를 확인하지 못했습니다."}));
            zones.append(node("p", {className: "panel-placeholder", text: state.loading ? "설계 자료를 읽는 중입니다." : "설계 자료를 확인하지 못했습니다."}));
            return;
        }
        state.snapshot.sources.forEach(item => {
            const status = node("span", {className: "status-line"}, node("i", {className: "status-dot is-neutral"}),
                node("span", {text: item.id === "wazuh" ? currentStatusLabel(currentInfo()) : "현재 미확인"}));
            list.append(node("article", {className: "source-item"},
                node("div", {className: "source-item-heading"}, node("div", {className: "source-name"},
                    node("span", {className: "source-initial", "aria-hidden": "true", text: item.name.slice(0, 1)}), node("strong", {text: item.name})), status),
                node("p", {className: "source-role", text: item.role}),
                node("p", {className: "source-history", text: item.last_historical_observed_at ? `보존 관측 ${formattedTime(item.last_historical_observed_at)} KST` : "보존 자료에 직접 관측 시각 없음"}),
                node("span", {className: "source-version", text: item.version ?
                    item.version_basis === "HISTORICAL_OBSERVATION" ? `기록된 관측 버전 ${item.version}` : `기준 버전 ${item.version} · 현재 버전 미확인` :
                    "이 선택 자료에서 버전 직접 확인 안 됨"})));
        });
        state.snapshot.zones.forEach(item => zones.append(node("div", {className: "zone-item"},
            node("div", {className: "zone-heading"}, node("strong", {text: item.name}), node("span", {className: "mono", text: item.cidr})),
            node("p", {text: item.role}))));
    }
    function alertsForView() {
        if (!state.snapshot) return [];
        return state.scope === "historical" ? state.snapshot.alerts : currentInfo().alerts;
    }
    function tableEmpty(body, message) {
        body.replaceChildren(node("tr", {}, node("td", {colspan: "5"}, node("div", {className: "table-empty", text: message}))));
    }
    function renderAlertTable(id, alerts) {
        const body = byId(id);
        body.replaceChildren();
        if (!alerts.length) {
            const current = currentInfo();
            const messages = {
                QUERY_CONNECTED: current.query?.total === 0 ? "명시한 완전 조회 범위의 결과가 0건입니다." : "현재 표시 조건에 맞는 실측 출처 확인 경보가 없습니다. 표시 제외 건수는 조회 기록에서 확인하세요.",
                STALE: "현재 조회 자료가 만료됐습니다. 새로고침으로 다시 확인하세요.",
                QUERY_FAILED: "현재 Wazuh 읽기 조회에 실패했습니다.",
                NOT_VERIFIED: "현재 읽기 조회 미확인 · 보존된 실측은 관측 범위를 바꿔 조회하세요.",
            };
            tableEmpty(body, state.loading ? "자료를 읽는 중입니다." : state.error ? "자료 조회 실패 · 예시 값으로 대체하지 않습니다." : state.scope !== "historical" ? messages[current.status] : "선택한 조건에 맞는 보존 경보가 없습니다.");
            return;
        }
        alerts.forEach(item => {
            const time = node("td", {className: "mono", text: formattedTime(item.timestamp, timeFormat), title: item.timestamp},
                node("span", {className: "cell-subline", text: `${formattedTime(item.timestamp, shortDateFormat)} KST`}));
            const historical = state.scope === "historical";
            const linked = !historical && item.investigation_available === true;
            const title = historical ? node("button", {type: "button", className: "event-title", "data-case-id": item.case_id, text: item.signature}) :
                linked ? node("button", {type: "button", className: "event-title", "data-current-alert-id": item.id, text: item.signature}) :
                node("span", {className: "event-title", text: item.signature});
            const signature = node("td", {className: "signature-cell"}, title,
                node("span", {className: "cell-subline", text: historical ? `${item.engine} · 보존된 선택 실측` : `${item.engine} · 현재 조회 · 독립 원천 근거 확인`}));
            if (!historical) signature.append(node("span", {className: "cell-subline mono", text: `${item.siem.index} / ${item.siem.document_id}`}),
                node("span", {className: "cell-subline", text: linked ? "같은 경보의 보존 조사 기록 열기" : "이 경보의 보존 조사 기록 미연결"}));
            const sourceEndpoint = `${item.src_ip}${nativeInteger(item.src_port, 0, 65535) ? `:${item.src_port}` : ""}`;
            const destinationEndpoint = `${item.dst_ip}${nativeInteger(item.dst_port, 0, 65535) ? `:${item.dst_port}` : ""}`;
            const coordinate = node("td", {className: "mono", text: sourceEndpoint}, node("span", {className: "cell-subline", text: `→ ${destinationEndpoint}`}),
                node("span", {className: "cell-subline", text: item.protocol || "프로토콜 기록 없음"}));
            const rule = node("td", {className: "mono", text: String(item.sid)}, node("span", {className: "cell-subline", text: `rev ${item.rev}`}));
            body.append(node("tr", {}, node("td", {}, severityBadge(item.severity)), time, signature, coordinate, rule));
        });
    }
    function renderAlerts() {
        const alerts = alertsForView();
        renderAlertTable("recent-alerts-body", alerts.slice(0, 8));
        const query = byId("alert-search").value.trim().toLocaleLowerCase();
        const filtered = query ? alerts.filter(item => [item.signature, item.src_ip, item.dst_ip, String(item.sid), item.engine].some(value => value.toLocaleLowerCase().includes(query))) : alerts;
        renderAlertTable("all-alerts-body", filtered);
    }
    function svgNode(tag, attributes, text) {
        const element = document.createElementNS("http://www.w3.org/2000/svg", tag);
        Object.entries(attributes).forEach(([key, value]) => element.setAttribute(key, String(value)));
        if (text !== undefined) element.textContent = String(text);
        return element;
    }
    function renderTrend() {
        const canvas = byId("trend-canvas");
        canvas.replaceChildren();
        if (state.scope !== "historical") {
            const current = currentInfo();
            textAt("trend-range", current.query ? `${formattedTime(current.query.start, timeFormat)} — ${formattedTime(current.query.end, timeFormat)} KST · 조회 구간` : "조회 구간 미확인");
            canvas.append(emptyState(state.loading ? "조회 기록을 읽고 있습니다." : currentStatusLabel(current),
                current.connected ? "명시한 조회 범위는 위의 기록에서 확인하세요. 전체 경보 추세·EPS는 아직 검증하지 않았습니다." : "현재 경보 추세는 미확인입니다. 보존된 실측은 관측 범위를 바꿔 확인하세요.", false, true));
            return;
        }
        if (!state.snapshot || !state.snapshot.trend.length) {
            textAt("trend-range", "관측 구간 없음");
            canvas.append(emptyState(state.loading ? "관측 자료를 읽고 있습니다." : state.scope === "historical" ? "보존 관측 자료를 확인하지 못했습니다." : "현재 관측값이 없습니다.",
                state.error ? "자료 조회에 실패했습니다. 수치를 임의로 채우지 않습니다." : "보존된 실측을 선택하면 해당 선택 경보의 시각만 표시합니다.", false, true));
            return;
        }
        const items = state.snapshot.trend;
        const timestamps = items.map(item => Date.parse(item.timestamp));
        const min = Math.min(...timestamps), max = Math.max(...timestamps), largest = Math.max(1, ...items.map(item => item.count));
        const chart = svgNode("svg", {viewBox: "0 0 800 175", class: "trend-chart", role: "img", "aria-label": "보존된 선택 실측 경보의 분 단위 건수"});
        chart.append(svgNode("title", {}, "과거 선택 경보의 관측 시각. 전체 트래픽이나 현재 경보량이 아닙니다."));
        [32, 82, 132].forEach(y => chart.append(svgNode("line", {x1: 20, x2: 780, y1: y, y2: y, class: "grid-line"})));
        items.forEach((item, index) => {
            const x = max === min ? 400 : 28 + (timestamps[index] - min) / (max - min) * 744;
            const height = item.count / largest * 93;
            const bar = svgNode("rect", {x: x - 6, y: 132 - height, width: 12, height, rx: 2, class: "chart-bar"});
            bar.append(svgNode("title", {}, `${formattedTime(item.timestamp)} KST · 보존 선택 경보 ${item.count}건`));
            chart.append(bar, svgNode("text", {x, y: 124 - height, "text-anchor": "middle", class: "chart-count"}, item.count));
        });
        chart.append(svgNode("text", {x: 20, y: 161, class: "chart-label"}, formattedTime(items[0].timestamp, minuteFormat)),
            svgNode("text", {x: 780, y: 161, "text-anchor": "end", class: "chart-label"}, `${formattedTime(items[items.length - 1].timestamp, minuteFormat)} KST`));
        canvas.append(chart);
        textAt("trend-range", "선택 경보 · KST");
    }
    function renderCaseLists() {
        const available = state.scope === "historical" && state.snapshot ? state.snapshot.cases : [];
        const summary = byId("case-summary-list"), picker = byId("case-picker-list"), register = byId("evidence-case-list");
        summary.replaceChildren(); picker.replaceChildren(); register.replaceChildren();
        if (!available.length) {
            const message = state.loading ? "자료를 읽는 중입니다." : state.error ? "보존 자료 조회에 실패했습니다." : "현재 수집에 연결된 사건이 없습니다. 보존된 실측 자료는 별도로 선택하세요.";
            summary.append(node("p", {className: "panel-placeholder", text: message}));
            picker.append(node("div", {className: "table-empty", text: message}));
            register.append(emptyState("보존된 실측을 선택하세요.", "현재 수집과 과거 기록을 같은 수치로 집계하지 않습니다.", true));
            return;
        }
        available.forEach(item => {
            const card = node("button", {type: "button", className: "case-summary-card", "data-case-id": item.id},
                verdictBadge(item), node("strong", {text: item.title}), node("small", {text: `${formattedTime(item.observed_at, shortDateFormat)} KST`}),
                node("div", {className: "card-meta"}, node("span", {text: `보존 경보 ${item.alert_count}건`}), node("span", {text: "근거 확인 →"})));
            summary.append(card);
            picker.append(node("button", {type: "button", className: `case-choice${state.selectedCase === item.id ? " is-selected" : ""}`,
                "data-case-id": item.id, "aria-pressed": String(state.selectedCase === item.id)},
                node("strong", {text: item.title}), node("small", {text: `${formattedTime(item.observed_at, shortDateFormat)} KST`}),
                node("div", {className: "card-meta"}, verdictBadge(item), node("span", {text: `${item.alert_count}건`}))));
            register.append(node("article", {className: "evidence-case-row"},
                node("div", {}, node("h3", {text: item.title}), node("p", {className: "mono", text: item.id}),
                    node("div", {className: "record-line"}, verdictBadge(item), node("span", {className: "subtle-label", text: `${formattedTime(item.observed_at)} KST · 선택 경보 ${item.alert_count}건`}),
                        node("span", {className: "quiet-badge", text: item.evidence_id || "보존된 실측"}))),
                node("button", {type: "button", className: "button button-secondary", "data-case-id": item.id, text: "조사 근거 열기 →"})));
        });
    }
    function fact(label, value, mono = false) {
        return node("div", {className: "case-fact"}, node("dt", {text: label}), node("dd", {className: mono ? "mono" : "", text: value}));
    }
    function packetContextCard(context) {
        const packet = context.alert_packet;
        const flags = `0x${packet.tcp_flags.toString(16).padStart(2, "0")}`;
        const card = node("article", {className: "evidence-item packet-context"},
            node("div", {className: "evidence-heading"}, node("strong", {text: "EVE 첨부 패킷"}),
                node("span", {className: "artifact-kind", text: packet.attachment_kind === "ACK_WITHOUT_PAYLOAD" ? "ACK · payload 0 B" : "경보 첨부 프레임"})),
            node("dl", {className: "packet-facts"}, fact("프레임 크기", bytesLabel(packet.bytes)),
                fact("TCP flags", flags, true), fact("TCP payload", bytesLabel(packet.payload_bytes))),
            node("p", {className: "artifact-hash", text: `프레임 SHA-256 ${packet.sha256}`}),
            node("p", {className: "packet-note", text: "EVE에 첨부된 프레임입니다. 전체 HTTP 요청이나 다른 IDS의 경보 패킷과 같은 뜻이 아닙니다."}));
        const visibility = context.visibility;
        card.append(node("p", {className: "packet-note", text: `출발지→목적지 방향 프레임 가시성 확인 · Victim ${countFormat.format(visibility.victim_request_frame_count)}개 / Sensor ${countFormat.format(visibility.sensor_request_frame_count)}개 · 시계 동기화 미확인` }));
        context.limitations.forEach(item => card.append(node("p", {className: "packet-note", text: item})));
        return card;
    }
    function intelligenceReference(values) {
        return node("p", {className: "artifact-hash", text: values.length ? `근거 참조 · ${values.join(" · ")}` : "근거 참조 없음"});
    }
    function intelligenceList(title, rows, references = false) {
        const card = node("article", {className: "evidence-item intelligence-card"}, node("h4", {text: title}));
        const list = node("ul", {className: "intelligence-list"});
        rows.forEach(item => {
            const row = node("li", {}, node("p", {text: references ? item.text : item}));
            if (references) row.append(intelligenceReference(item.evidence_refs));
            list.append(row);
        });
        if (rows.length) card.append(list);
        else card.append(node("p", {className: "packet-note", text: "이 보존 사례에 추가된 항목이 없습니다."}));
        return card;
    }
    function caseIntelligenceSection(card) {
        const section = node("section", {className: "case-intelligence", "aria-label": "근거 기반 조사 정리"},
            node("div", {className: "subsection-title"}, node("h3", {text: "사실과 추가 조사"}),
                node("span", {className: "quiet-badge", text: "검토한 사건의 근거 정리 · 모델 미실행"})),
            node("p", {className: "intelligence-scope", text: "보존된 사례에서 정리한 사실과 검토 제안입니다. 새로운 AI 판단이나 현재 운영 상태를 뜻하지 않습니다."}));
        const grid = node("div", {className: "intelligence-grid"},
            intelligenceList("관측 사실", card.facts, true), intelligenceList("검토할 가설", card.hypotheses, true),
            intelligenceList("미확인 항목", card.unknowns), intelligenceList("다음 읽기 전용 조사", card.next_investigations, true));
        const review = card.review;
        const reviewed = node("article", {className: "evidence-item intelligence-card intelligence-review"},
            node("h4", {text: "기존 검토 판정"}), verdictBadge(review),
            node("dl", {className: "packet-facts"}, fact("기존 판정", review.verdict, true),
                fact("분류 판정", review.classification_verdict ?? "기록 없음", true),
                fact("분석가", review.analyst ?? "기록 없음"), fact("판정 근거 유형", review.decision_basis ?? "기록 없음")),
            node("p", {className: "packet-note", text: review.reasoning}));
        const feedback = card.feedback;
        const proposed = node("article", {className: "evidence-item intelligence-card intelligence-feedback"},
            node("div", {className: "evidence-heading"}, node("h4", {text: "피드백 제안"}),
                node("span", {className: "quiet-badge", text: "제안만 · 미적용"})),
            node("p", {className: "packet-note", text: `교훈 · ${feedback.lesson}`}),
            node("p", {className: "packet-note", text: `개선 제안 · ${feedback.proposed_improvement}`}),
            intelligenceReference(feedback.evidence_refs),
            node("p", {className: "packet-note", text: "제안은 적용되지 않았으며, 채택이나 변경에는 별도 검토가 필요합니다."}));
        grid.append(reviewed, proposed);
        section.append(grid);
        if (card.limitations.length) section.append(intelligenceList("정리 범위의 한계", card.limitations));
        return section;
    }
    function aiTextList(title, values) {
        const block = node("div", {className: "ai-draft-block"}, node("h4", {text: title}));
        if (!values.length) block.append(node("p", {className: "packet-note", text: "모델이 제시한 항목이 없습니다."}));
        else {
            const list = node("ul", {className: "intelligence-list"});
            values.forEach(value => list.append(node("li", {text: value})));
            block.append(list);
        }
        return block;
    }
    function aiReviewField(label, name, kind, maximum, required, value) {
        const id = `ai-review-${name}`;
        const control = node(kind, {id, name, "data-ai-field": name, maxlength: maximum});
        control.value = value;
        if (required) control.required = true;
        if (kind === "textarea") control.setAttribute("rows", name === "reason" ? "4" : "3");
        else control.setAttribute("type", "text");
        return node("div", {className: "ai-review-field"}, node("label", {for: id, text: label}), control);
    }
    function renderCaseAI(target = byId("case-ai-review")) {
        if (!target || !state.detail?.intelligence || !AI_CASES.has(state.detail.case.id)) return;
        const caseId = state.detail.case.id, ai = state.ai?.caseId === caseId ? state.ai : null;
        const pending = state.aiMutations.has(caseId), busy = pending || ai?.loading === true || state.improvementMutations.has(caseId);
        target.setAttribute("aria-busy", String(busy));
        target.replaceChildren(node("div", {className: "subsection-title"}, node("h3", {text: "AI 조사 초안과 검토"}),
            node("span", {className: "quiet-badge", text: "기존 판정과 별도 보존"})),
            node("p", {className: "ai-draft-boundary", text: "AI 초안의 채택·기각은 이 초안에 대한 로컬 검토 기록입니다. 기존 사건 판정·공식 ATT&CK 매핑·규칙·대응 조치를 변경하지 않습니다."}));
        const toolbar = node("div", {className: "ai-draft-toolbar"});
        const generate = node("button", {type: "button", className: "button button-primary", "data-action": "ai-generate",
            text: pending ? "요청 처리 중" : ai?.data ? "새 AI 초안 생성" : "AI 초안 생성"});
        generate.disabled = busy;
        const reload = node("button", {type: "button", className: "button button-secondary", "data-action": "ai-load", text: "저장된 초안 조회"});
        reload.disabled = busy;
        toolbar.append(generate, reload, node("span", {className: "packet-note", text: "생성은 버튼을 누를 때만 실행하며 자동으로 반복하지 않습니다."}));
        target.append(toolbar);
        const status = node("div", {id: "case-ai-status", className: "ai-draft-status", role: "status", "aria-live": "polite", tabindex: "-1"});
        if (ai?.loading) status.append(node("p", {text: "저장된 AI 초안을 확인하고 있습니다."}));
        if (ai?.notice) status.append(node("p", {text: ai.notice}));
        if (ai?.error) status.append(node("p", {className: "ai-draft-error", text: ai.error}));
        target.append(status);
        if (!ai?.data) {
            if (!ai?.loading && !pending) target.append(node("p", {className: "packet-note", text: "표시할 검증된 AI 초안이 없습니다. 사건 근거를 확인한 뒤 필요할 때 생성하세요."}));
            return;
        }
        const {draft, review, writable} = ai.data, analysis = draft.analysis;
        const labels = {NOT_REVIEWED: "검토 전", ACCEPTED: "채택 · 로컬 검토", REJECTED: "기각 · 로컬 검토"};
        const sourceSelectedSummary = analysis.model_info.summary_generation_mode === "EXACT_REVIEWED_ATTRIBUTION_SELECTION";
        const draftBody = node("article", {className: "ai-draft-body"},
            node("div", {className: "ai-draft-summary-heading"}, node("h4", {text: sourceSelectedSummary ? "입력 근거에서 선택한 진단 요약" : "모델이 작성한 초안"}),
                node("span", {className: `verdict-badge ${draft.review_status === "REJECTED" ? "is-warning" : "is-neutral"}`, text: labels[draft.review_status]})),
            sourceSelectedSummary ? node("div", {className: "ai-draft-summary"},
                ...analysis.summary.split("\n").map(line => node("p", {text: line}))) :
                node("p", {className: "ai-draft-summary", text: analysis.summary}));
        if (sourceSelectedSummary) draftBody.append(node("p", {className: "packet-note", text: "요약은 검토된 진단 서술문을 선택한 결과입니다. 모델이 새 판정을 생성한 문장이 아닙니다."}));
        draftBody.append(node("div", {className: "ai-draft-columns"},
            aiTextList("입력 근거에서 선택한 관측 사실", analysis.observed_facts),
            aiTextList("가설 후보", analysis.hypotheses), aiTextList("미확인 항목", analysis.unknowns),
            aiTextList("다음 읽기 전용 조사", analysis.recommended_investigations)), intelligenceReference(analysis.evidence_refs));
        if (analysis.knowledge_refs.length) {
            const citations = node("div", {className: "ai-draft-citations"}, node("h4", {text: "인용한 검토 지식"}));
            analysis.knowledge_refs.forEach(item => citations.append(node("p", {className: "packet-note", text: `${item.document_title} · ${item.chunk_id}`}),
                node("p", {className: "artifact-hash", text: `SHA-256 ${item.sha256}`})));
            draftBody.append(citations);
        }
        if (analysis.model_info.knowledge_input_refs?.length) {
            const knowledge = node("div", {className: "ai-draft-citations"}, node("h4", {text: "입력으로 전달한 검토 지식"}),
                node("p", {className: "packet-note", text: "서버가 연결한 입력 문서입니다. 모델이 이 내용을 정확히 이해했다는 증거는 아닙니다."}));
            analysis.model_info.knowledge_input_refs.forEach(item => knowledge.append(
                node("p", {className: "packet-note", text: `${item.document_title} · ${item.chunk_id}`}),
                node("p", {className: "artifact-hash", text: `SHA-256 ${item.sha256}`})));
            draftBody.append(knowledge);
        }
        const metadata = node("details", {className: "ai-draft-metadata"}, node("summary", {text: "모델·입력·초안 참조 확인"}),
            node("dl", {className: "packet-facts"}, fact("모델", analysis.model_info.model_name, true),
                fact("프롬프트", analysis.model_info.prompt_version, true), fact("입력 SHA-256", draft.input_sha256, true),
                fact("초안 SHA-256", draft.draft_sha256, true)));
        draftBody.append(metadata); target.append(draftBody);
        if (review) {
            const recorded = node("article", {className: "ai-review-record"}, node("h4", {text: "이 초안의 최근 검토"}),
                node("p", {text: `${review.decision === "ACCEPT" ? "채택" : "기각"} · ${review.reviewer} · ${formattedTime(review.recorded_at_utc)} KST`}),
                node("p", {className: "packet-note", text: review.reason}));
            if (review.corrected_summary) recorded.append(node("h4", {text: "검토자가 수정한 요약"}), node("p", {className: "packet-note", text: review.corrected_summary}));
            recorded.append(node("p", {className: "packet-note", text: "표시명은 직접 입력한 로컬 기록이며 인증된 사용자 신원 증명이 아닙니다. 모델 원문은 위에 보존됩니다."}));
            target.append(recorded);
        }
        if (!writable) {
            target.append(node("p", {className: "ai-review-unavailable", text: "이 화면은 검토 기록 저장이 연결되지 않아 읽기 전용입니다. 초안 채택·기각을 저장하려면 로컬 검토 경로가 필요합니다."}));
            return;
        }
        const form = node("form", {id: "ai-review-form", className: "ai-review-form"});
        const fields = node("fieldset"); fields.disabled = busy;
        fields.append(node("legend", {text: review ? "추가 검토 기록" : "분석가 검토 기록"}),
            node("p", {id: "ai-review-help", className: "packet-note", text: "관측 사실과 근거를 대조하고 사유를 남겨 주세요. 수정 요약은 검토자 의견으로 따로 보존합니다. 비밀번호·토큰·원문 payload는 입력하지 마세요."}));
        const decision = node("select", {id: "ai-review-decision", name: "decision", "data-ai-field": "decision", "aria-describedby": "ai-review-help"});
        decision.required = true;
        for (const [value, label] of [["", "검토 결과 선택"], ["ACCEPT", "채택"], ["REJECT", "기각"]]) decision.append(node("option", {value, text: label}));
        decision.value = ai.form.decision;
        fields.append(node("div", {className: "ai-review-controls"},
            node("div", {className: "ai-review-field"}, node("label", {for: "ai-review-decision", text: "검토 결과"}), decision),
            aiReviewField("검토자 표시명 · 직접 입력", "reviewer", "input", 80, true, ai.form.reviewer)),
            aiReviewField("검토 사유", "reason", "textarea", 2000, true, ai.form.reason),
            aiReviewField("수정 요약 · 선택", "corrected_summary", "textarea", 1000, false, ai.form.corrected_summary),
            node("p", {className: "packet-note", text: "이름 입력만으로 사용자 신원이 인증되지는 않습니다. 기록은 현재 초안에만 연결되며 전체 프로젝트 PASS를 부여하지 않습니다."}),
            node("button", {type: "submit", className: "button button-primary", text: busy ? "저장 처리 중" : "검토 저장"}));
        form.append(fields); target.append(form);
    }
    function caseAISection() {
        const section = node("section", {id: "case-ai-review", className: "case-ai-review", "aria-label": "AI 초안과 분석가 검토"});
        renderCaseAI(section);
        return section;
    }
    function briefingReferenceChips(values, references) {
        return node("div", {className: "briefing-citation-list", "aria-label": "문장의 근거 참조"},
            ...values.map(value => node("span", {className: "briefing-citation", text: value,
                title: references.get(value)?.label ?? value})));
    }
    function briefingReviewField(label, name, kind, maximum, required, value) {
        const id = `briefing-review-${name}`;
        const control = node(kind, {id, name, "data-briefing-field": name, maxlength: maximum});
        control.value = value; control.required = required;
        if (kind === "textarea") control.setAttribute("rows", name === "reason" ? "4" : "3");
        else control.setAttribute("type", "text");
        return node("div", {className: "ai-review-field"}, node("label", {for: id, text: label}), control);
    }
    function renderCaseBriefing(target = byId("case-ai-briefing")) {
        if (!target || !state.detail?.intelligence || state.scope !== "historical") return;
        const caseId = state.detail.case.id, view = state.briefing?.caseId === caseId ? state.briefing : null;
        const pending = state.briefingMutations.has(caseId), serverGenerating = view?.data?.status === "generating";
        const busy = pending || view?.loading === true || serverGenerating ||
            BRIEFING_IMPROVEMENT_CASES.has(caseId) && state.improvementMutations.has(caseId);
        target.setAttribute("aria-busy", String(busy));
        target.replaceChildren(node("div", {className: "subsection-title"}, node("h3", {text: "AI 조사 브리핑"}),
            node("span", {className: "quiet-badge", text: "선택 사건 · 관련 사건 · 검토 지식"})),
            node("p", {className: "briefing-context-note", text: "선택 사건과 관련 기록, 검토된 참고 지식으로 작성하는 한국어 조사 초안입니다. 인용 근거와 다음 조사 질문을 검토하며 기존 사건 판정은 그대로 유지합니다."}));
        const toolbar = node("div", {className: "ai-draft-toolbar"});
        const generate = node("button", {type: "button", className: "button button-primary", "data-action": "briefing-generate",
            text: pending || serverGenerating ? "브리핑 처리 중" : view?.data?.draft ? "새 조사 브리핑 생성" : "AI 조사 브리핑 생성"});
        generate.disabled = busy || view?.data?.generationAvailable !== true;
        const reload = node("button", {type: "button", className: "button button-secondary", "data-action": "briefing-load", text: "상태·저장 브리핑 조회"});
        reload.disabled = pending || view?.loading === true ||
            BRIEFING_IMPROVEMENT_CASES.has(caseId) && state.improvementMutations.has(caseId);
        toolbar.append(generate, reload, node("span", {className: "packet-note", text: "생성 버튼을 누를 때만 모델을 호출합니다. 조회·검토 저장은 재생성하지 않습니다."}));
        target.append(toolbar);
        const status = node("div", {id: "case-briefing-status", className: "briefing-status", role: "status", "aria-live": "polite", tabindex: "-1"});
        if (view?.loading) status.append(node("p", {text: "저장된 브리핑과 검토 상태를 읽고 있습니다."}));
        if (view?.notice) status.append(node("p", {className: pending ? "briefing-generation-note" : "", text: view.notice}));
        if (serverGenerating && !pending) status.append(node("p", {className: "briefing-generation-note",
            text: "이 사건의 브리핑이 서버에서 처리 중입니다. 사건 근거를 살펴본 뒤 상태·저장 브리핑 조회로 확인할 수 있습니다."}));
        if (view?.error) status.append(node("p", {className: "ai-draft-error", text: view.error}));
        if (view?.data?.failed) status.append(node("p", {className: "ai-draft-error", text: "최근 브리핑 생성 결과를 확인하지 못했습니다. 기존 브리핑이 있으면 아래에 이전 기록으로 표시하며 새 성공 결과로 대체하지 않습니다."}));
        target.append(status);
        const securityNote = dispatchInspectionPanel(view?.securityInspection ?? view?.data?.securityInspection, view?.data?.securityInspectionError);
        if (securityNote) target.append(securityNote);
        const inspectionHistory = inspectionHistoryPanel(view?.data);
        if (inspectionHistory) target.append(inspectionHistory);
        if (!view?.data?.draft) {
            if (!view?.loading && !pending && !serverGenerating) target.append(node("p", {className: "packet-note",
                text: view?.data?.generationAvailable ? "아직 저장된 조사 브리핑이 없습니다. 필요할 때 생성 버튼으로 요청하세요." :
                    "지금은 브리핑을 생성할 모델 연결이 확인되지 않았습니다. 사건의 공통 카드와 관련 기록은 계속 볼 수 있습니다."}));
            return;
        }
        const {draft, review, references, writable} = view.data, briefing = draft.briefing;
        const masking = inputMaskingPanel(draft.model_info); if (masking) target.append(masking);
        const performance = nativePerformancePanel(draft.model_info); if (performance) target.append(performance);
        const reviewLabels = {NOT_REVIEWED: "검토 전", ACCEPTED: "채택 · 로컬 검토", REJECTED: "기각 · 로컬 검토"};
        const body = node("article", {className: "ai-draft-body"},
            node("div", {className: "ai-draft-summary-heading"}, node("h4", {text: "모델이 작성한 조사 요약"}),
                node("span", {className: `verdict-badge ${draft.review_status === "REJECTED" ? "is-warning" : "is-neutral"}`, text: reviewLabels[draft.review_status]})),
            node("p", {className: "briefing-summary", text: briefing.summary}), briefingReferenceChips(briefing.summary_refs, references),
            node("p", {className: "packet-note", text: "근거 참조는 아래 입력 자료에 연결됩니다. 인용이 있다는 사실만으로 문장의 판단이 옳다고 확정하지 않습니다."}),
            node("h4", {className: "briefing-unknowns", text: "다음 조사 질문"}));
        const questions = node("ol", {className: "briefing-questions"});
        briefing.questions.forEach((item, index) => questions.append(node("li", {className: "briefing-question"},
            node("strong", {text: `${index + 1}. ${item.question}`}), node("p", {text: item.reason}),
            briefingReferenceChips(item.evidence_refs, references))));
        body.append(questions, node("div", {className: "briefing-unknowns"}, aiTextList("아직 확인하지 못한 내용", briefing.unknowns)),
            node("div", {className: "briefing-unknowns"}, node("h4", {text: "입력 근거와 검토 지식"}),
                node("p", {className: "packet-note", text: `관련 사건 ${draft.context_summary.related_case_count}건 · 검토 지식 ${draft.context_summary.knowledge_count}건. 지식은 과거에 검토한 참고 자료이며 현재 사건에서 관측한 사실과 구분합니다.`})));
        const referenceCards = node("div", {className: "briefing-reference-grid"});
        const kindLabels = {SELECTED_CASE: "선택 사건", RELATED_CASE: "관련 사건", REVIEWED_KNOWLEDGE: "검토된 참고 지식"};
        draft.references.forEach(item => {
            const reference = node("article", {className: "briefing-reference"}, node("h5", {text: `${item.id} · ${kindLabels[item.kind]}`}),
                node("p", {text: item.label}));
            if (item.text) reference.append(node("p", {text: item.text}));
            if (item.kind === "REVIEWED_KNOWLEDGE" && item.source_case_id) {
                reference.append(node("p", {text: `지식의 원천 사례 · ${item.source_case_id}`}));
            }
            reference.append(node("p", {className: "artifact-hash", text: item.evidence_refs.join(" · ")}),
                node("details", {className: "ai-draft-metadata"}, node("summary", {text: "근거 참조 확인"}),
                    node("p", {className: "artifact-hash", text: `SHA-256 ${item.sha256}`})));
            if (item.kind === "RELATED_CASE" && state.snapshot?.cases.some(value => value.id === item.case_id)) {
                reference.append(node("button", {type: "button", className: "button button-secondary", "data-case-id": item.case_id, text: "관련 사건 조사 열기"}));
            }
            referenceCards.append(reference);
        });
        body.append(referenceCards, node("details", {className: "ai-draft-metadata"}, node("summary", {text: "모델·입력·브리핑 기록"}),
            node("dl", {className: "packet-facts"}, fact("승인 모델", draft.model_info.model_name, true),
                fact("입력 SHA-256", draft.input_sha256, true), fact("브리핑 SHA-256", draft.draft_sha256, true),
                fact("모델 실행 근거", draft.runtime_identity.proof_sha256, true))),
            node("p", {className: "packet-note", text: "표시된 모델 정보는 이 브리핑 생성 당시의 기록이며 현재 모델 서버의 가동을 보증하지 않습니다."}));
        target.append(body);
        if (review) {
            const record = node("article", {className: "ai-review-record"}, node("h4", {text: "이 브리핑의 최근 검토"}),
                node("p", {text: `${review.decision === "ACCEPT" ? "채택" : "기각"} · ${review.reviewer} · ${formattedTime(review.recorded_at_utc)} KST`}),
                node("p", {text: review.reason}));
            if (review.corrected_summary) record.append(node("h4", {text: "검토자의 수정 요약"}), node("p", {text: review.corrected_summary}));
            record.append(node("p", {className: "packet-note", text: "수정 요약은 검토 의견으로 별도 보존합니다. 모델 원문과 원 사건 판정을 덮어쓰지 않습니다."}));
            target.append(record);
        }
        if (!writable) {
            target.append(node("p", {className: "ai-review-unavailable", text: "이 브리핑은 검토 저장이 연결되지 않아 읽기 전용으로 표시합니다."}));
            return;
        }
        const form = node("form", {id: "briefing-review-form", className: "ai-review-form"}), fields = node("fieldset");
        fields.disabled = busy;
        fields.append(node("legend", {text: review ? "브리핑 추가 검토" : "브리핑 검토 기록"}),
            node("p", {id: "briefing-review-help", className: "packet-note", text: "요약과 질문을 인용 근거와 대조한 뒤 사유를 남겨 주세요. 비밀번호·토큰·원문 payload는 입력하지 마세요."}));
        const decision = node("select", {id: "briefing-review-decision", name: "decision", "data-briefing-field": "decision", "aria-describedby": "briefing-review-help"});
        decision.required = true;
        for (const [value, label] of [["", "검토 결과 선택"], ["ACCEPT", "채택"], ["REJECT", "기각"]]) decision.append(node("option", {value, text: label}));
        decision.value = view.form.decision;
        fields.append(node("div", {className: "ai-review-controls"},
            node("div", {className: "ai-review-field"}, node("label", {for: "briefing-review-decision", text: "검토 결과"}), decision),
            briefingReviewField("검토자 표시명 · 직접 입력", "reviewer", "input", 80, true, view.form.reviewer)),
            briefingReviewField("검토 사유", "reason", "textarea", 2000, true, view.form.reason),
            briefingReviewField("수정 요약 · 선택", "corrected_summary", "textarea", 1000, false, view.form.corrected_summary),
            node("p", {className: "packet-note", text: "표시명은 자기 신고 로컬 기록입니다. 브리핑 검토는 원 사건 판정·규칙·대응 조치를 변경하지 않습니다."}),
            node("button", {type: "submit", className: "button button-primary", text: pending ? "검토 저장 중" : "브리핑 검토 저장"}));
        form.append(fields); target.append(form);
    }
    function caseBriefingSection() {
        const section = node("section", {id: "case-ai-briefing", className: "case-ai-briefing", "aria-label": "AI 조사 브리핑과 검토"});
        renderCaseBriefing(section);
        return section;
    }
    function resetCaseImprovements() {
        state.improvementController?.abort(); ++state.improvementEpoch;
        state.improvementController = null; state.improvements = null;
    }
    function invalidateBriefingImprovements(caseId) {
        if (!BRIEFING_IMPROVEMENT_CASES.has(caseId)) return;
        resetCaseImprovements(); renderCaseImprovements();
    }
    function briefingImprovementBusy(caseId) {
        return BRIEFING_IMPROVEMENT_CASES.has(caseId) && (state.briefingMutations.has(caseId) ||
            state.briefing?.caseId === caseId && (state.briefing.loading || state.briefing.data?.status === "generating"));
    }
    function matchingImprovementBriefing(caseId, basis) {
        if (!BRIEFING_IMPROVEMENT_CASES.has(caseId)) return true;
        const view = state.briefing, data = view?.caseId === caseId ? view.data : null;
        return !briefingImprovementBusy(caseId) && data?.status === "draft" && data.draft?.case_id === caseId &&
            data.draft.draft_sha256 === basis?.draft_sha256 && data.review?.case_id === caseId &&
            data.review.review_id === basis?.review_id && data.review.decision === "ACCEPT" && basis?.review_decision === "ACCEPT";
    }
    function validateImprovementEnvelope(data, detail) {
        requireValue(isObject(data) && IMPROVEMENT_CASES.has(detail.case.id) &&
            (data.case_id === undefined || data.case_id === detail.case.id) &&
            ["AVAILABLE", "UNAVAILABLE"].includes(data.source_status) && typeof data.writable === "boolean" &&
            Array.isArray(data.candidates) && data.candidates.length <= 128 &&
            Array.isArray(data.limitations) && data.limitations.length <= 16 &&
            data.limitations.every(value => isText(value, 4096) && value.trim().length > 0));
        const basis = data.basis;
        requireValue(basis === null || isObject(basis));
        if (basis !== null) {
            requireValue(isImprovementHash(basis.draft_sha256) && isImprovementReviewId(basis.review_id) &&
                ["ACCEPT", "REJECT"].includes(basis.review_decision) && basis.reviewer_trust === "LOCAL_SELF_REPORTED" &&
                Array.isArray(basis.allowed_kinds) && basis.allowed_kinds.length <= 2 &&
                basis.allowed_kinds.every(value => Object.hasOwn(IMPROVEMENT_KINDS, value)) &&
                new Set(basis.allowed_kinds).size === basis.allowed_kinds.length &&
                (!WEB_IMPROVEMENT_CASES.has(detail.case.id) || basis.allowed_kinds.every(value => value === "PLAYBOOK_UPDATE")));
        }
        requireValue(!data.writable || data.source_status === "AVAILABLE" && basis?.review_decision === "ACCEPT" && basis.allowed_kinds.length > 0);
        const currentReferences = new Set([detail.case.evidence_id, ...(detail.alerts ?? []).map(row => row.id),
            ...(detail.evidence ?? []).map(row => row.id), ...detail.intelligence.facts.flatMap(row => row.evidence_refs)]);
        data.candidates.forEach(item => {
            requireValue(isObject(item) && isImprovementHash(item.candidate_id) && item.schema_version === 1 &&
                item.scope === "REVIEWED_CASE_IMPROVEMENT_CANDIDATE" && item.origin === HISTORY &&
                item.case_id === detail.case.id && Object.hasOwn(IMPROVEMENT_KINDS, item.kind) &&
                (!WEB_IMPROVEMENT_CASES.has(detail.case.id) || item.kind === "PLAYBOOK_UPDATE") &&
                item.status === "PROPOSAL_ONLY" && item.applied === false && item.actions_created === 0 &&
                item.knowledge_promoted === false && item.case_verdict_changed === false &&
                ["CURRENT", "STALE"].includes(item.binding_status) && isTime(item.created_at_utc) &&
                isImprovementReviewId(item.review_id) && item.reviewer_trust === "LOCAL_SELF_REPORTED" &&
                isText(item.reviewer, 80) && item.reviewer.trim().length > 0 &&
                isObject(item.playbook) && PLAYBOOK_PATHS.has(item.playbook.path) && isImprovementHash(item.playbook.sha256));
            requireValue(item.playbook.path === (WEB_IMPROVEMENT_CASES.has(detail.case.id) ?
                "playbooks/03_web_attack_investigation.md" : "playbooks/01_port_scan_investigation.md"));
            ["source_sha256", "draft_sha256", "input_sha256", "runtime_proof_sha256", "review_entry_sha256"].forEach(key => requireValue(isImprovementHash(item[key])));
            ["lesson", "proposed_change", "expected_result"].forEach(key => requireValue(isText(item[key], 2000) && item[key].trim().length > 0));
            requireValue(Array.isArray(item.evidence_refs) && item.evidence_refs.length > 0 && item.evidence_refs.length <= 32 &&
                item.evidence_refs.every(value => isText(value, 1024) && value.trim().length > 0) &&
                new Set(item.evidence_refs).size === item.evidence_refs.length);
            if (item.binding_status === "CURRENT") requireValue(data.source_status === "AVAILABLE" &&
                basis?.review_decision === "ACCEPT" && item.draft_sha256 === basis.draft_sha256 &&
                item.review_id === basis.review_id && item.evidence_refs.every(value => currentReferences.has(value)));
            const reason = item.binding_reason ?? item.reason;
            requireValue(reason === undefined || isText(reason, 2048));
        });
        requireValue(new Set(data.candidates.map(item => item.candidate_id)).size === data.candidates.length);
        if (data.reviewed_answer_notes !== undefined && data.reviewed_answer_notes !== null) {
            try { validateReviewedAnswerNotes(data.reviewed_answer_notes, data, detail); }
            catch { return {...data, reviewed_answer_notes: null, reviewedAnswerNotesError: true}; }
        }
        return data;
    }
    function validateReviewedAnswerNotes(notes, envelope, detail) {
        requireValue(isObject(notes) && notes.status === "AVAILABLE" && notes.schema_version === 1 &&
            notes.scope === "REVIEWED_INVESTIGATION_ANSWERS" && notes.case_id === "web-sql-20261126-01" &&
            notes.case_id === detail.case.id && notes.candidate_id === REVIEWED_QUESTION_CANDIDATE &&
            notes.origin === HISTORY && HASH.test(notes.source_context_sha256) && HASH.test(notes.basis_sha256) &&
            notes.actions_created === 0 && notes.case_verdict_changed === false && notes.candidate_applied === false && notes.knowledge_promoted === false);
        const candidate = envelope.candidates.find(item => item.candidate_id === notes.candidate_id), binding = notes.binding;
        requireValue(candidate?.binding_status === "CURRENT" && envelope.source_status === "AVAILABLE" && envelope.basis?.review_decision === "ACCEPT" &&
            isObject(binding) && binding.case_id === notes.case_id &&
            ["source_sha256", "draft_sha256", "input_sha256", "runtime_proof_sha256", "review_id", "review_entry_sha256"].every(key => binding[key] === candidate[key]) &&
            binding.draft_sha256 === envelope.basis.draft_sha256 && binding.review_id === envelope.basis.review_id);
        requireValue(isObject(notes.work) && WORK_ID.test(notes.work.work_id) && Number.isSafeInteger(notes.work.revision) && notes.work.revision > 0 && HASH.test(notes.work.entry_sha256));
        const text = (value, maximum = 2000) => requireValue(isText(value, maximum) && value.trim().length > 0);
        const rows = values => { requireValue(Array.isArray(values) && values.length <= 16); values.forEach(value => text(value)); };
        const refs = values => { requireValue(Array.isArray(values) && values.length <= 16 && new Set(values).size === values.length &&
            values.every(value => typeof value === "string" && /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,239}$/.test(value))); };
        requireValue(isObject(notes.review) && notes.review.principal_trust === "LOCAL_SELF_REPORTED" && isTime(notes.review.reviewed_at_utc));
        text(notes.review.reviewer, 80); text(notes.review.reason);
        requireValue(Array.isArray(notes.answers) && notes.answers.length > 0 && notes.answers.length <= 8 &&
            new Set(notes.answers.map(item => item.question_id)).size === notes.answers.length);
        for (const answer of notes.answers) {
            requireValue(isObject(answer) && HASH.test(answer.question_id) && ["EVIDENCE_RECORDED", "UNKNOWN"].includes(answer.status));
            text(answer.question, 1000); text(answer.reason, 1000); text(answer.answer);
            refs(answer.evidence_refs); refs(answer.answer_evidence_refs);
            requireValue(answer.answer_evidence_refs.every(ref => answer.evidence_refs.includes(ref)) &&
                (answer.status !== "EVIDENCE_RECORDED" || answer.answer_evidence_refs.length > 0));
            rows(answer.verified_scope); rows(answer.unknowns);
            requireValue(Array.isArray(answer.evidence_ids) && answer.evidence_ids.length === 1 && answer.evidence_ids[0] === "EV-INTEL-015");
        }
        requireValue(isObject(notes.playbook) && notes.playbook.route_id === "03-web-server-db-followup" &&
            notes.playbook.path === "playbooks/supplements/03_web_server_db_followup_2026-11-28.md" && HASH.test(notes.playbook.sha256));
        requireValue(Array.isArray(notes.source_artifacts) && notes.source_artifacts.length > 0 && notes.source_artifacts.length <= 16 &&
            new Set(notes.source_artifacts.map(item => item.id)).size === notes.source_artifacts.length);
        for (const artifact of notes.source_artifacts) {
            requireValue(isObject(artifact) && HASH.test(artifact.sha256)); text(artifact.id, 128); text(artifact.path, 512);
        }
        return notes;
    }
    async function fetchImprovementJSON(caseId, method, controller, payload = null) {
        const timeout = setTimeout(() => controller.abort("timeout"), 15000);
        try {
            const options = {method, headers: {Accept: "application/json"}, cache: "no-store",
                credentials: "same-origin", redirect: "error", signal: controller.signal};
            if (method === "POST") {
                options.headers["Content-Type"] = "application/json";
                options.headers["X-Aegis-Review"] = "local";
                options.body = JSON.stringify(payload);
            }
            const response = await fetch(`/api/console/cases/${encodeURIComponent(caseId)}/improvements`, options);
            if (!response.ok) {
                const message = response.status === 409 ? "초안·검토·원천 근거가 바뀌었습니다. 개선 후보를 다시 조회해 주세요." :
                    response.status === 401 || response.status === 403 ? "이 경로에서 개선 후보를 저장할 권한이 없습니다." :
                    response.status === 422 ? "선택한 개선 유형과 검토 근거를 확인해 주세요." :
                    "개선 후보를 확인하지 못했습니다. 사건의 기존 실측 근거는 계속 볼 수 있습니다.";
                const error = new ViewError(message); error.status = response.status; throw error;
            }
            const length = response.headers.get("Content-Length");
            requireValue(length === null || /^\d+$/.test(length) && Number(length) <= 4000000);
            const text = await response.text(); requireValue(text.length <= 4000000);
            try { return JSON.parse(text); } catch { throw new ViewError("개선 후보 응답 형식을 확인하지 못했습니다."); }
        } catch (error) {
            if (controller.signal.aborted && controller.signal.reason !== "timeout") throw error;
            if (controller.signal.reason === "timeout") throw new ViewError("개선 후보 요청 시간이 초과되었습니다. 저장 결과를 다시 조회해 확인해 주세요. 자동으로 재시도하지 않습니다.");
            if (error instanceof ViewError) throw error;
            throw new ViewError("개선 후보 경로에 연결하지 못했습니다. 요청을 자동으로 반복하지 않습니다.");
        } finally { clearTimeout(timeout); }
    }
    function currentImprovementCase(caseId, epoch) {
        return epoch === state.improvementEpoch && state.scope === "historical" && !state.caseLoading &&
            state.detail?.case.id === caseId && state.selectedCase === caseId;
    }
    async function loadCaseImprovements() {
        const caseId = state.detail?.case.id;
        if (!IMPROVEMENT_CASES.has(caseId) || state.scope !== "historical" || state.caseLoading || state.improvementMutations.has(caseId) ||
            state.aiMutations.has(caseId) || briefingImprovementBusy(caseId)) return;
        state.improvementController?.abort();
        const controller = new AbortController(), epoch = ++state.improvementEpoch;
        const kind = state.improvements?.caseId === caseId ? state.improvements.kind : "";
        state.improvementController = controller;
        state.improvements = {caseId, loading: true, data: null, error: null, notice: null, kind};
        renderCaseImprovements(); renderCaseAI();
        try {
            const data = await fetchImprovementJSON(caseId, "GET", controller);
            if (!currentImprovementCase(caseId, epoch) || controller.signal.aborted) return;
            state.improvements.data = validateImprovementEnvelope(data, state.detail);
            if (!data.basis?.allowed_kinds.includes(kind)) state.improvements.kind = "";
        } catch (error) {
            if (!currentImprovementCase(caseId, epoch) || controller.signal.aborted && controller.signal.reason !== "timeout") return;
            state.improvements.error = error instanceof ViewError ? error.message : "개선 후보를 확인하지 못했습니다.";
        } finally {
            if (currentImprovementCase(caseId, epoch)) { state.improvements.loading = false; renderCaseImprovements(); }
        }
    }
    async function createCaseImprovement() {
        const selected = state.improvements, caseId = state.detail?.case.id, data = selected?.data;
        if (!selected || selected.caseId !== caseId || !currentImprovementCase(caseId, state.improvementEpoch) ||
            selected.loading || !data?.writable || data.source_status !== "AVAILABLE" || data.basis?.review_decision !== "ACCEPT" ||
            !IMPROVEMENT_CASES.has(caseId) || !matchingImprovementBriefing(caseId, data.basis) ||
            state.aiMutations.has(caseId) || state.improvementMutations.has(caseId) || briefingImprovementBusy(caseId)) return;
        if (!data.basis.allowed_kinds.includes(selected.kind)) {
            selected.error = "보존할 개선 유형을 선택해 주세요."; renderCaseImprovements(); return;
        }
        const payload = {draft_sha256: data.basis.draft_sha256, review_id: data.basis.review_id, kind: selected.kind};
        const epoch = state.improvementEpoch, controller = new AbortController();
        state.improvementMutations.add(caseId); selected.error = null; selected.notice = "검토 근거에 연결된 개선 후보를 보존하고 있습니다.";
        renderCaseImprovements(); renderCaseAI(); renderCaseBriefing();
        try {
            const envelope = await fetchImprovementJSON(caseId, "POST", controller, payload);
            if (!currentImprovementCase(caseId, epoch)) return;
            const validated = validateImprovementEnvelope(envelope, state.detail);
            requireValue(isText(envelope.report_markdown, 200000) && envelope.report_markdown.trim().length > 0);
            selected.data = validated;
            state.detail.report_markdown = envelope.report_markdown;
            const report = byId("case-report-markdown");
            if (report) report.textContent = envelope.report_markdown;
            selected.notice = "개선 후보를 보존했습니다. 조사 절차·탐지 규칙에 적용하려면 별도 변경과 재검증이 필요합니다.";
            byId("announcer").textContent = selected.notice;
        } catch (error) {
            if (!currentImprovementCase(caseId, epoch)) return;
            selected.error = error instanceof ViewError ? error.message : "개선 후보를 보존하지 못했습니다.";
            selected.notice = null;
            // A dispatched write can finish even when the response is lost. Require a fresh GET before another write.
            selected.data = null;
        } finally {
            state.improvementMutations.delete(caseId);
            if (currentImprovementCase(caseId, epoch)) { renderCaseImprovements(); renderCaseAI(); renderCaseBriefing(); byId("case-improvement-status")?.focus(); }
            else if (state.detail?.case.id === caseId && state.scope === "historical") void loadCaseImprovements();
        }
    }
    function improvementCandidateCard(item) {
        const current = item.binding_status === "CURRENT";
        const article = node("article", {className: "improvement-record"},
            node("div", {className: "improvement-record-heading"}, node("h4", {text: IMPROVEMENT_KINDS[item.kind]}),
                node("span", {className: `verdict-badge ${current ? "is-neutral" : "is-warning"}`, text: current ? "현재 검토에 연결" : "이전 근거 · 읽기 전용"})),
            node("p", {className: "artifact-hash", text: `후보 ID ${item.candidate_id}`}),
            node("p", {className: "packet-note", text: `PROPOSAL_ONLY · applied=false · ${formattedTime(item.created_at_utc)} KST`}),
            node("dl", {className: "improvement-content"}, fact("관측에서 얻은 교훈", item.lesson),
                fact("제안한 변경", item.proposed_change), fact("후속 검증 기준", item.expected_result)),
            intelligenceReference(item.evidence_refs));
        if (!current) article.append(node("p", {className: "improvement-stale", text: item.binding_reason ?? item.reason ?? "현재 원천·초안·최근 채택 기록과의 연결을 확인할 수 없어 보존된 제안으로만 표시합니다."}));
        const playbookId = item.playbook.path === "playbooks/01_port_scan_investigation.md" ? "01-network-scan" : "03-web-attack";
        const playbook = node("div", {className: "improvement-playbook"}, node("strong", {text: "관련 조사 절차"}),
            node("p", {className: "artifact-hash"}, node("a", {href: `/api/console/playbooks/${playbookId}?sha256=${item.playbook.sha256}`,
                download: item.playbook.path.split("/").pop(), text: item.playbook.path})),
            node("p", {className: "artifact-hash", text: `SHA-256 ${item.playbook.sha256}`}));
        article.append(playbook, node("details", {className: "ai-draft-metadata"}, node("summary", {text: "원천·초안·검토 연결 확인"}),
            node("dl", {className: "packet-facts"}, fact("원천 SHA-256", item.source_sha256, true),
                fact("입력 SHA-256", item.input_sha256, true), fact("초안 SHA-256", item.draft_sha256, true),
                fact("실행 증거 SHA-256", item.runtime_proof_sha256, true), fact("검토 ID", item.review_id, true),
                fact("검토 기록 SHA-256", item.review_entry_sha256, true), fact("검토자 표시명", item.reviewer),
                fact("신원 기준", "LOCAL_SELF_REPORTED · 직접 입력한 로컬 표시명"))),
            node("p", {className: "packet-note", text: "조치 생성 0 · 지식 승격 없음 · 사건 판정 변경 없음"}));
        return article;
    }
    function reviewedAnswerNotesPanel(notes) {
        const section = node("section", {className: "improvement-record", "aria-label": "검토한 조사 답·플레이북 보충"},
            node("div", {className: "subsection-title"}, node("h3", {text: "검토한 조사 답·플레이북 보충"}),
                node("span", {className: "quiet-badge", text: "보존 자료 · 읽기 전용"})),
            node("p", {className: "packet-note", text: "보존된 선택 자료를 검토해 질문에 답한 조사 보충 기록입니다. 기존 후보·플레이북 원본·AI 초안은 그대로 보존합니다."}),
            node("p", {className: "packet-note", text: "근거 기록은 확인한 범위와 미확인을 남긴 상태입니다. 원 판정·AI 검토·후보 적용·운영 조치 승인과 별도로 유지됩니다."}),
            node("p", {className: "packet-note", text: `${notes.review.reviewer} · LOCAL_SELF_REPORTED · ${formattedTime(notes.review.reviewed_at_utc)} KST`}),
            node("p", {text: notes.review.reason}));
        for (const answer of notes.answers) {
            const row = node("article", {className: "improvement-playbook"}, node("h4", {text: answer.question}),
                node("span", {className: "quiet-badge", text: answer.status === "UNKNOWN" ? "미확인" : "근거 기록"}),
                node("p", {className: "packet-note", text: answer.reason}), node("p", {text: answer.answer}),
                intelligenceReference(answer.evidence_refs), node("p", {className: "packet-note", text: `답변의 기존 브리핑 참조: ${answer.answer_evidence_refs.join(" · ") || "없음"}`}),
                node("p", {className: "packet-note", text: `추가 검토 자료: ${answer.evidence_ids.join(" · ")} · 원 브리핑 별칭과 구분합니다.`}));
            for (const [label, values] of [["확인한 관측 범위", answer.verified_scope], ["남은 미확인", answer.unknowns]]) {
                row.append(node("strong", {text: label}));
                if (values.length) row.append(node("ul", {className: "intelligence-list"}, ...values.map(value => node("li", {text: value}))));
                else row.append(node("p", {className: "packet-note", text: "이 보충 기록에 별도 항목이 없습니다."}));
            }
            section.append(row);
        }
        section.append(node("div", {className: "improvement-playbook"}, node("strong", {text: "별도 플레이북 보충문서"}),
            node("p", {}, node("a", {href: `/api/console/playbooks/03-web-server-db-followup?sha256=${notes.playbook.sha256}`,
                download: "03_web_server_db_followup_2026-11-28.md", text: notes.playbook.path})),
            node("p", {className: "artifact-hash", text: `SHA-256 ${notes.playbook.sha256}`})),
            node("details", {className: "ai-draft-metadata"}, node("summary", {text: "조사 업무·추가 근거 연결"}),
                node("p", {className: "artifact-hash", text: `업무 ${notes.work.work_id} · 개정 ${notes.work.revision} · ${notes.work.entry_sha256}`}),
                node("p", {className: "artifact-hash", text: `질문 기준 ${notes.basis_sha256} · 원천 맥락 ${notes.source_context_sha256}`}),
                ...notes.source_artifacts.map(item => node("p", {className: "artifact-hash", text: `${item.id} · ${item.path} · SHA-256 ${item.sha256}`}))),
            node("p", {className: "packet-note", text: "추가 원본 PCAP 다운로드 없음 · 조치 생성 0 · 후보 적용 없음 · 지식 승격 없음 · 사건 판정 변경 없음"}));
        return section;
    }
    function renderCaseImprovements(target = byId("case-improvements")) {
        if (!target || !state.detail?.intelligence || !IMPROVEMENT_CASES.has(state.detail.case.id)) return;
        const caseId = state.detail.case.id, selected = state.improvements?.caseId === caseId ? state.improvements : null;
        const pending = state.improvementMutations.has(caseId), busy = pending || selected?.loading === true ||
            state.aiMutations.has(caseId) || briefingImprovementBusy(caseId);
        target.setAttribute("aria-busy", String(busy));
        target.replaceChildren(node("div", {className: "subsection-title"}, node("h3", {text: "검토 기반 개선 후보"}),
            node("span", {className: "quiet-badge", text: "제안 보존 · 적용 전"})),
            node("p", {className: "ai-draft-boundary", text: "실측 사건의 교훈을 최근 채택 기록과 묶어 보존합니다. 후보 생성은 분석가의 검토 기록이며, 조사 절차·탐지 규칙 변경이나 자동 대응을 실행하지 않습니다."}));
        const reload = node("button", {type: "button", className: "button button-secondary", "data-action": "improvement-load", text: "개선 후보 다시 조회"});
        reload.disabled = busy;
        target.append(node("div", {className: "ai-draft-toolbar"}, reload));
        const status = node("div", {id: "case-improvement-status", className: "ai-draft-status", role: "status", "aria-live": "polite", tabindex: "-1"});
        if (selected?.loading) status.append(node("p", {text: "개선 후보와 최근 검토의 연결을 확인하고 있습니다."}));
        if (selected?.notice) status.append(node("p", {text: selected.notice}));
        if (selected?.error) status.append(node("p", {className: "ai-draft-error", text: selected.error}));
        target.append(status);
        if (!selected?.data) {
            if (!selected?.loading && !pending) target.append(node("p", {className: "packet-note", text: "개선 후보의 근거를 아직 확인하지 못했습니다. 다시 조회해 주세요."}));
            return;
        }
        const {data} = selected, basis = data.basis;
        if (data.candidates.length) {
            const records = node("div", {className: "improvement-records"});
            data.candidates.forEach(item => records.append(improvementCandidateCard(item))); target.append(records);
        } else target.append(node("p", {className: "improvement-empty", text: "보존된 개선 후보가 없습니다. 최근 채택 근거가 준비되면 유형을 선택해 제안만 보존할 수 있습니다."}));
        if (data.reviewed_answer_notes) target.append(reviewedAnswerNotesPanel(data.reviewed_answer_notes));
        else if (data.reviewedAnswerNotesError) target.append(node("p", {className: "ai-draft-error", text: "조사 답변 보충자료의 사건·후보·검토 연결을 확인하지 못해 숨겼습니다. 기존 개선 후보와 원 판정은 별도로 보존됩니다."}));
        if (data.limitations.length) target.append(node("ul", {className: "intelligence-list improvement-limitations"}, ...data.limitations.map(value => node("li", {text: value}))));
        if (!data.writable || !matchingImprovementBriefing(caseId, basis)) {
            const message = data.source_status === "UNAVAILABLE" ? "원천·실행 근거의 유효성을 확인할 수 없어 읽기 전용입니다." :
                basis?.review_decision === "REJECT" ? "최근 검토가 기각되어 새 개선 후보를 만들 수 없습니다. 보존된 후보는 적용 전 제안으로만 표시합니다." :
                BRIEFING_IMPROVEMENT_CASES.has(caseId) && !matchingImprovementBriefing(caseId, basis) ? "같은 사건의 브리핑과 최근 채택 기록을 다시 조회해 주세요. 표시된 초안·검토가 후보 근거와 일치해야 등록할 수 있습니다." :
                basis?.review_decision === "ACCEPT" ? "최근 채택 기록은 확인했지만 이 경로의 개선 후보 저장은 읽기 전용입니다." :
                "현재 초안에 대한 최근 채택 기록이 필요합니다. AI 초안의 사실·근거를 검토한 뒤 후보를 보존할 수 있습니다.";
            target.append(node("p", {className: "ai-review-unavailable", text: message})); return;
        }
        const form = node("form", {id: "case-improvement-form", className: "improvement-form"});
        const fieldset = node("fieldset"); fieldset.disabled = busy;
        const select = node("select", {id: "case-improvement-kind", name: "kind", "data-improvement-field": "kind", "aria-describedby": "improvement-help"});
        select.required = true;
        select.append(node("option", {value: "", text: "개선 유형 선택"}));
        basis.allowed_kinds.forEach(value => select.append(node("option", {value, text: IMPROVEMENT_KINDS[value]})));
        select.value = selected.kind;
        fieldset.append(node("legend", {text: "최근 채택 근거로 후보 보존"}),
            node("p", {id: "improvement-help", className: "packet-note", text: "서버가 이 사건의 검토된 교훈·제안·후속 검증 기준을 연결합니다. 자유 입력이나 모델 실행 없이, 아래 버튼을 누를 때만 후보를 보존합니다."}),
            node("p", {className: "artifact-hash", text: `검토 ID ${basis.review_id}`}),
            node("p", {className: "packet-note", text: "LOCAL_SELF_REPORTED · 검토자 표시명은 인증된 사용자 신원 증명이 아닙니다."}),
            node("div", {className: "improvement-form-controls"}, node("div", {className: "ai-review-field"},
                node("label", {for: "case-improvement-kind", text: "개선 유형"}), select),
                node("button", {type: "submit", className: "button button-primary", text: pending ? "후보 보존 중" : "개선 후보 보존"})));
        form.append(fieldset); target.append(form);
    }
    function caseImprovementSection() {
        const section = node("section", {id: "case-improvements", className: "case-improvements", "aria-label": "검토 기반 개선 후보"});
        renderCaseImprovements(section); return section;
    }
    function renderCaseDetail() {
        const workspace = byId("case-workspace");
        workspace.setAttribute("aria-busy", String(state.caseLoading));
        workspace.replaceChildren();
        if (state.caseLoading) { workspace.append(node("div", {className: "loading-label", text: "선택한 사건의 근거를 읽는 중입니다."})); return; }
        if (state.caseError) {
            const error = emptyState("조사 근거를 불러오지 못했습니다.", state.caseError);
            error.classList.add("workspace-empty");
            error.append(node("button", {type: "button", className: "button button-secondary", "data-action": "retry-case", text: "이 사건 다시 조회"}));
            workspace.append(error); return;
        }
        if (!state.detail || state.scope !== "historical") {
            const blank = emptyState("조사할 자료를 선택하세요.", "사건의 시각·규칙·원문 참조·PCAP 근거를 같은 작업대에서 확인합니다.", state.scope !== "historical");
            blank.classList.add("workspace-empty"); workspace.append(blank); return;
        }
        const data = state.detail, record = data.case;
        const header = node("header", {className: "case-header"},
            node("div", {className: "case-header-top"}, node("span", {className: "case-reference", text: record.id}),
                node("button", {type: "button", className: "button button-secondary", "data-action": "download-report", text: "조사 기록 내려받기"})),
            node("h2", {text: record.title}), node("p", {text: record.summary || record.reasoning || "판정 사유는 아래 조사 기록에서 확인하세요."}),
            node("div", {className: "case-origin"}, verdictBadge(record), node("span", {text: " · 과거 승인 Lab의 선택 실측 · 현재 운영 인수 아님"})));
        header.append(node("button", {type: "button", className: "button button-secondary", "data-work-register-case": record.id, text: "조사 업무로 등록"}));
        workspace.append(header);
        if (state.currentCaseHandoff?.caseId === record.id) header.append(node("p", {className: "packet-note",
            text: "현재 조회에서 선택한 같은 경보의 보존 조사 기록입니다. 현재 목록의 유효시간과 별도로 원래 발생·수신 시각을 유지합니다."}));
        const sourceIPs = [...new Set(data.alerts.map(item => item.src_ip))].join(", ");
        const destIPs = [...new Set(data.alerts.map(item => item.dst_ip))].join(", ");
        const ruleIDs = [...new Set(data.alerts.map(item => `${item.sid} / rev ${item.rev}`))].join(", ");
        workspace.append(node("dl", {className: "case-facts"}, fact("출발지", sourceIPs, true), fact("목적지", destIPs, true),
            fact("기록된 규칙", ruleIDs, true), fact("보존된 선택 경보", `${data.alerts.length}건`)));
        const relationLinks = node("div", {className: "intelligence-case-links", "aria-label": "자산과 행동의 관련 사건 탐색"},
            node("button", {type: "button", className: "button button-secondary", "data-intelligence-case": record.id, text: "관련 사건 보기"}));
        [...new Set(data.alerts.map(item => item.dst_ip))].slice(0, 8).forEach(ip => relationLinks.append(
            node("button", {type: "button", className: "button button-secondary", "data-intelligence-asset": ip, text: `${ip} 자산 이력`})));
        [...new Set(data.alerts.map(item => item.src_ip))].slice(0, 8).forEach(ip => relationLinks.append(
            node("button", {type: "button", className: "button button-secondary", "data-intelligence-asset": ip, text: `${ip} 출발지 이력`})));
        [...new Set(data.alerts.map(item => `${item.engine}:${item.sid}`))].slice(0, 8).forEach(behavior => relationLinks.append(
            node("button", {type: "button", className: "button button-secondary", "data-intelligence-behavior": behavior, text: `${behavior} 행동 이력`})));
        workspace.append(relationLinks);
        if (record.raw_original_utf8_identity === "FAIL") {
            const identity = node("div", {className: "case-limitations"}, node("h3", {text: "원문 UTF-8 동일성 · FAIL"}),
                node("p", {className: "step-details", text: "원 EVE와 Manager full_log의 표현 차이가 남아 있습니다. 같은 사건 추적과 원문 bytes 일치 판정을 구분합니다."}));
            workspace.append(identity);
        }
        const left = node("div", {className: "case-timeline-column"}, node("div", {className: "subsection-title"}, node("h3", {text: "관측 타임라인"}), node("span", {className: "subtle-label", text: "KST · 원천 시각"})));
        const timeline = node("ol", {className: "timeline"});
        data.timeline.forEach(item => timeline.append(node("li", {className: "timeline-item"},
            node("time", {className: "timeline-time", datetime: item.timestamp, title: item.timestamp, text: formattedTime(item.timestamp)}), node("strong", {text: item.label}))));
        if (!data.timeline.length) timeline.append(node("li", {className: "panel-placeholder", text: "선택 자료에 타임라인 관측이 없습니다."}));
        left.append(timeline);
        const right = node("div", {className: "case-evidence-column"}, node("div", {className: "subsection-title"}, node("h3", {text: "패킷 근거"}), node("span", {className: "subtle-label", text: "보존 원본"})));
        const evidence = node("div", {className: "evidence-list"});
        if (data.packet_context) evidence.append(packetContextCard(data.packet_context));
        data.evidence.forEach(item => {
            const footer = node("div", {className: "artifact-footer"}, node("span", {text: bytesLabel(item.bytes), title: `${item.bytes} bytes`}));
            const url = safeAssetURL(item.download_url, item.id);
            if (item.kind === "PCAP" && url) footer.append(node("a", {href: url, download: `${item.id}.pcap`, text: "PCAP 내려받기"}));
            const artifact = node("article", {className: "evidence-item"}, node("div", {className: "evidence-heading"},
                node("strong", {text: item.label}), node("span", {className: "artifact-kind", text: item.kind})),
                node("p", {className: "artifact-hash", text: `SHA-256 ${item.sha256}`}));
            const capture = data.packet_context?.captures.find(value => value.evidence_id === item.id) || item;
            if (Object.hasOwn(capture, "records")) {
                artifact.append(node("dl", {className: "packet-facts"},
                    fact("전체 캡처", `${countFormat.format(capture.records)}개 레코드`),
                    fact("EVE 첨부 프레임", `#${countFormat.format(capture.matched_record_ordinal)}`, true),
                    fact("프레임 시각 · 원천 기록", capture.matched_record_timestamp, true)));
            }
            artifact.append(footer);
            evidence.append(artifact);
        });
        right.append(evidence, node("div", {className: "subsection-title"}, node("h3", {text: "같은 사건의 원문·SIEM 참조"})));
        const references = node("div", {className: "evidence-list"});
        data.alerts.forEach(item => {
            const ref = node("article", {className: "evidence-item"}, node("strong", {text: `SID ${item.sid} · ${formattedTime(item.timestamp, timeFormat)} KST`}),
                node("p", {className: "artifact-hash", text: item.raw_event_ref || "원문 digest 참조 없음"}));
            if (isObject(item.siem)) {
                ref.append(node("p", {className: "artifact-hash", text: `Manager ${isText(item.siem.manager_id, 256) ? item.siem.manager_id : "미확인"}`}),
                    node("p", {className: "artifact-hash", text: `Index ${isText(item.siem.index, 256) ? item.siem.index : "미확인"}`}),
                    node("p", {className: "artifact-hash", text: `Document ${isText(item.siem.document_id, 256) ? item.siem.document_id : "미확인"}`}));
            }
            references.append(ref);
        });
        right.append(references);
        workspace.append(node("div", {className: "case-body"}, left, right));
        if (data.intelligence) workspace.append(caseIntelligenceSection(data.intelligence));
        if (data.intelligence) workspace.append(caseBriefingSection());
        if (data.intelligence && AI_CASES.has(record.id)) workspace.append(caseAISection());
        if (data.intelligence && IMPROVEMENT_CASES.has(record.id)) workspace.append(caseImprovementSection());
        const limits = node("ul");
        data.limitations.forEach(item => limits.append(node("li", {text: item})));
        workspace.append(node("aside", {className: "case-limitations"}, node("h3", {text: "관측 범위와 미확인 항목"}), limits));
        const steps = node("section", {className: "case-steps"}, node("div", {className: "subsection-title"}, node("h3", {text: "14단계 조사 기록"}), node("span", {className: "subtle-label", text: "보존된 확인 범위"})));
        data.steps.forEach(item => steps.append(node("details", {className: "step-row"},
            node("summary", {}, node("span", {className: "step-number", text: String(item.number).padStart(2, "0")}), node("span", {className: "step-name", text: item.name}),
                node("span", {className: `step-status${item.status === "FAIL" ? " is-fail" : ""}`, text: STEP_STATUS_LABELS[item.status]})),
            node("p", {className: "step-details", text: item.details}))));
        workspace.append(steps, node("details", {className: "case-report"}, node("summary", {text: "원문 없는 조사 보고서 보기"}), node("pre", {id: "case-report-markdown", text: data.report_markdown})));
    }
    const INTEGRATED_ORIGINS = Object.freeze({HISTORICAL_MEASURED: "실측 · 보존 자료", SYNTHETIC: "합성 자료", NOT_VERIFIED: "출처 미확인", MIXED: "출처 혼합 · 개별 확인"});
    const INTEGRATED_FILTERS = Object.freeze({measured: "실측만", synthetic: "합성만", unverified: "미확인만", all: "전체 · 출처별 구분"});
    const INTEGRATED_PRODUCERS = Object.freeze({soc: "SOC 탐지·조사", assessment: "취약점 점검", patch: "패치 대응"});
    const ASSET_SECTIONS = Object.freeze({
        soc: {title: "SOC 사건", producer: "soc", group: "soc_cases"},
        assessment: {title: "취약점 점검", producer: "assessment", group: "vulnerability_findings"},
        response: {title: "대응·운영 승인", producer: "patch", group: "response_cases"},
        products: {title: "이미지별 판정", producer: "patch", group: "product_assessments"},
    });
    const integratedOrigin = value => typeof value === "string" && Object.hasOwn(INTEGRATED_ORIGINS, value);
    const integratedProducer = value => typeof value === "string" && Object.hasOwn(INTEGRATED_PRODUCERS, value);
    const integratedHash = value => typeof value === "string" && HASH.test(value);
    const integratedId = value => typeof value === "string" && CASE_ID.test(value);
    function integratedOriginAllowed(origin, filter) {
        return typeof origin === "string" && origin !== "MIXED" && integratedOrigin(origin) &&
            (filter === "all" || origin === {measured: HISTORY, synthetic: "SYNTHETIC", unverified: "NOT_VERIFIED"}[filter]);
    }
    function integratedArray(value, maximum = 512) { requireValue(Array.isArray(value) && value.length <= maximum); return value; }
    function integratedText(value, maximum = 2048, nullable = false) {
        requireValue(nullable && value === null || isText(value, maximum));
    }
    const KEV_MEMBERSHIP = Object.freeze({IN_CATALOG: "공개 KEV 등재", NOT_LISTED_IN_THIS_SNAPSHOT: "이 사본에 미등재"});
    const KEV_GROUPS = Object.freeze({vulnerability_findings: "점검 결과", response_cases: "대응 사례", product_assessments: "제품별 기록"});
    function validateAssetKev(value, detail) {
        requireValue(isObject(value) && value.schema_version === 1 && ["AVAILABLE", "UNAVAILABLE"].includes(value.status) &&
            value.asset_id === detail.asset.id && value.source_context_sha256 === detail.context_sha256 &&
            value.origin === "EXTERNAL_PUBLISHED_REFERENCE" && value.asset_applicability === "NOT_EVALUATED" &&
            value.incident_verdict === "NOT_EVALUATED" && value.runtime_verified === false && value.actions_created === 0 &&
            Array.isArray(value.approval_requests) && value.approval_requests.length === 0 && integratedHash(value.reference_sha256));
        integratedText(value.reason, 128);
        if (value.status === "UNAVAILABLE") {
            requireValue(value.source === null && value.counts === null && value.source_origin_counts === null && Array.isArray(value.rows) && value.rows.length === 0);
            return value;
        }
        const source = value.source, counts = value.counts;
        requireValue(isObject(source) && source.publisher === "CISA" && source.repository === "https://github.com/cisagov/kev-data" &&
            typeof source.commit === "string" && /^[a-f0-9]{40}$/.test(source.commit) && integratedHash(source.sha256) &&
            source.source_url === `https://raw.githubusercontent.com/cisagov/kev-data/${source.commit}/known_exploited_vulnerabilities.json` &&
            source.freshness === "PINNED_SNAPSHOT_NOT_LIVE" && source.integrity === "SHA256_MATCH" && source.license === "CC0-1.0" &&
            isTime(source.date_released) && isTime(source.retrieved_at_utc) && isCount(source.count) &&
            Number.isSafeInteger(source.bytes) && source.bytes > 0 && source.bytes <= 8 * 1024 * 1024);
        integratedText(source.catalog_version, 80);
        requireValue(isObject(counts) && isObject(value.source_origin_counts));
        for (const key of ["cves", "in_catalog", "not_listed", "source_links", "non_cve_identifiers"]) requireValue(isCount(counts[key]));
        const origins = {[HISTORY]: 0, SYNTHETIC: 0, NOT_VERIFIED: 0}, cves = new Set();
        let listed = 0, links = 0;
        integratedArray(value.rows, 512).forEach(row => {
            requireValue(isObject(row) && typeof row.cve_id === "string" && /^CVE-[0-9]{4}-[0-9]{4,19}$/.test(row.cve_id) && !cves.has(row.cve_id) &&
                Object.hasOwn(KEV_MEMBERSHIP, row.catalog_membership) && row.asset_applicability === "NOT_EVALUATED" && row.incident_verdict === "NOT_EVALUATED");
            cves.add(row.cve_id);
            if (row.catalog_membership === "IN_CATALOG") {
                listed += 1; requireValue(isObject(row.record) && row.record.cveID === row.cve_id);
                for (const key of ["vendorProject", "product", "vulnerabilityName"]) integratedText(row.record[key], 2048);
            } else requireValue(row.record === null);
            requireValue(Array.isArray(row.asset_sources) && row.asset_sources.length > 0);
            integratedArray(row.asset_sources, 2048).forEach(link => {
                requireValue(isObject(link) && Object.hasOwn(KEV_GROUPS, link.group) && integratedOriginAllowed(link.origin, detail.origin_filter));
                integratedText(link.row_id, 2048);
                const ids = integratedArray(link.reference_ids, 512);
                requireValue(ids.length > 0 && new Set(ids).size === ids.length && ids.every(id => typeof id === "string"));
                const rowKey = {vulnerability_findings: "finding_id", response_cases: "case_id", product_assessments: "product_sha256"}[link.group];
                requireValue(detail[link.group].some(item => item[rowKey] === link.row_id && item.origin === link.origin &&
                    (item.vulnerability_id === row.cve_id || Array.isArray(item.vulnerability_ids) && item.vulnerability_ids.includes(row.cve_id)) &&
                    ids.length === item.reference_ids.length && ids.every(id => item.reference_ids.includes(id))));
                origins[link.origin] += 1; links += 1;
            });
        });
        requireValue(counts.cves === cves.size && counts.in_catalog === listed && counts.not_listed === cves.size - listed && counts.source_links === links);
        for (const key of Object.keys(origins)) requireValue(value.source_origin_counts[key] === origins[key]);
        return value;
    }
    function assetKevForDetail(detail) {
        const value = detail?.external_intelligence?.kev;
        if (value === undefined) return null;
        try { return validateAssetKev(value, detail); } catch { return null; }
    }
    function assetKevAnnotation(data, detail) {
        if (!isObject(data.reference_annotation)) return null;
        try {
            const value = data.reference_annotation, kev = validateAssetKev(data.external_intelligence?.kev, detail), current = assetKevForDetail(detail);
            requireValue(current && kev.reference_sha256 === current.reference_sha256 && value.reference_sha256 === kev.reference_sha256 &&
                value.origin === "DETERMINISTIC_PUBLIC_REFERENCE_ANNOTATION" && value.model_coverage === "NOT_INCLUDED_IN_MODEL_INPUT_OR_OUTPUT" &&
                value.ai_review_scope === "EXISTING_MODEL_DRAFT_ONLY" && value.status === kev.status && value.asset_applicability === "NOT_EVALUATED" &&
                value.incident_verdict === "NOT_EVALUATED" && value.model_executed === false && value.actions_created === 0 &&
                Array.isArray(value.approval_requests) && value.approval_requests.length === 0);
            integratedText(value.summary_ko, 2000);
            integratedArray(value.next_questions_ko, 4).forEach(question => integratedText(question, 1000));
            if (kev.status === "AVAILABLE") {
                requireValue(isObject(value.source_citation));
                for (const key of ["publisher", "catalog_version", "date_released", "retrieved_at_utc", "commit", "sha256"]) requireValue(value.source_citation[key] === kev.source[key]);
            } else requireValue(value.source_citation === null);
            return value;
        } catch { return null; }
    }
    function validateAssetImpact(value, detail) {
        const kev = assetKevForDetail(detail);
        requireValue(isObject(value) && value.schema_version === 1 && ["AVAILABLE", "UNAVAILABLE"].includes(value.status) &&
            value.asset_id === detail.asset.id && value.source_context_sha256 === detail.context_sha256 &&
            kev && value.kev_reference_sha256 === kev.reference_sha256 && integratedHash(value.impact_sha256) &&
            value.origin === "DETERMINISTIC_SOURCE_IMPACT_REVIEW" && value.impact_assessment === "NOT_VERIFIED" &&
            value.incident_verdict === "NOT_EVALUATED" && value.model_executed === false && value.actions_created === 0 &&
            Array.isArray(value.approval_requests) && value.approval_requests.length === 0 &&
            typeof value.cve_id === "string" && /^CVE-[0-9]{4}-[0-9]{4,19}$/.test(value.cve_id) &&
            ["RECORDED_SOURCE_FIX_CRITERION_MET", "SOURCE_EVIDENCE_AVAILABLE", "SOURCE_EVIDENCE_UNAVAILABLE"].includes(value.comparison));
        integratedText(value.summary_ko, 4000);
        if (Object.hasOwn(value, "published_range_comparison")) requireValue([
            "RECORDED_OPENSSL_3_OUTSIDE_PUBLISHED_UPSTREAM_BRANCHES", "NOT_COMPARED"].includes(value.published_range_comparison));
        integratedArray(value.evidence_gaps, 32).forEach(item => integratedText(item, 2000));
        const text = (item, maximum = 1024) => requireValue(item === null || isText(item, maximum));
        const time = item => requireValue(item === null || isTime(item));
        integratedArray(value.evidence, 128).forEach(item => {
            requireValue(isObject(item) && integratedOriginAllowed(item.origin, detail.origin_filter) && integratedHash(item.source_sha256));
            for (const key of ["finding_id", "source_asset_id", "run_id"]) integratedText(item[key], 160);
            const finding = detail.vulnerability_findings.find(row => row.finding_id === item.finding_id &&
                row.source_asset_id === item.source_asset_id && row.vulnerability_id === value.cve_id && row.origin === item.origin);
            requireValue(finding && finding.reference_ids.some(id => detail.references.some(ref =>
                ref.id === id && ref.producer === "assessment" && ref.origin === item.origin && ref.sha256 === item.source_sha256)));
            requireValue(isObject(item.package) && isObject(item.observation) && isObject(item.ingestion) && isObject(item.producer_assessment));
            for (const key of ["binary_name", "binary_version", "source_name", "source_version", "architecture", "distribution"]) text(item.package[key]);
            text(item.observation.observation_id, 160); text(item.observation.record_locator, 1024);
            text(item.observation.observed_at_raw, 160); time(item.observation.observed_at_utc);
            for (const key of ["imported_at_utc", "run_started_at_utc", "run_finished_at_utc"]) time(item.ingestion[key]);
            requireValue(item.producer_assessment.decision === finding.vulnerability_verdict);
            text(item.producer_assessment.decision); text(item.producer_assessment.reason, 4000);
            text(item.producer_assessment.rule_version); text(item.producer_assessment.comparator); time(item.producer_assessment.decided_at_utc);
            const vendor = item.vendor_advisory;
            requireValue(vendor === null || isObject(vendor));
            if (vendor) {
                for (const key of ["snapshot_id", "as_of", "source_url", "release", "source_package", "fixed_version", "tracker_status"]) text(vendor[key], 2048);
                requireValue((vendor.cve_id === null || vendor.cve_id === value.cve_id) &&
                    (vendor.source_sha256 === null || integratedHash(vendor.source_sha256)));
            }
        });
        if (value.status === "AVAILABLE") requireValue(kev.rows.some(row => row.cve_id === value.cve_id && row.catalog_membership === "IN_CATALOG"));
        return value;
    }
    function assetImpactForDetail(detail) {
        try { return validateAssetImpact(detail?.external_intelligence?.impact_review, detail); } catch { return null; }
    }
    function validateAssetRuntimeObservation(value, assetId, registrySha) {
        const keys = ["schema_version", "scope", "status", "asset_id", "registry_context_sha256", "collected_at_utc", "binding", "boot", "service",
            "packages", "loaded_libraries", "gaps", "limitations", "source_receipt_sha256", "context_sha256", "reference", "current_identity_verified",
            "cve_impact", "patch_status", "incident_verdict", "counts_as_accepted_alert", "actions_created", "model_calls"];
        const exact = (object, fields) => isObject(object) && Object.keys(object).length === fields.length && fields.every(key => Object.hasOwn(object, key));
        const uuid = value => typeof value === "string" && /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/.test(value) && value.replaceAll("-", "") !== "0".repeat(32);
        const text = (value, max = 128) => isText(value, max) && value.trim().length > 0 && !/[\x00-\x1f\x7f]/.test(value);
        const packageRow = value => {
            requireValue(exact(value, ["name", "status", "full_version", "architecture", "installed"]) && text(value.name) && !/[\\/]/.test(value.name) && ![".", ".."].includes(value.name) &&
                [value.status, value.full_version, value.architecture].every(item => item === null || text(item)) &&
                value.installed === (value.status === null ? null : value.status === "install ok installed"));
        };
        requireValue(exact(value, keys) && value.schema_version === 1 && value.scope === "ASSET_RUNTIME_COLLECTION_ONLY" && value.status === "AVAILABLE" &&
            value.asset_id === assetId && ASSET_ID.test(assetId) && HASH.test(registrySha) && value.registry_context_sha256 === registrySha &&
            isTime(value.collected_at_utc) && /(?:Z|[+-]00:?00)$/.test(value.collected_at_utc) && HASH.test(value.source_receipt_sha256) && HASH.test(value.context_sha256) &&
            value.current_identity_verified === false && value.cve_impact === "NOT_EVALUATED" && value.patch_status === "NOT_EVALUATED" &&
            value.incident_verdict === "UNRESOLVED" && value.counts_as_accepted_alert === false && value.actions_created === 0 && value.model_calls === 0);
        const binding = value.binding, boot = value.boot, service = value.service, ref = value.reference;
        requireValue(exact(binding, ["vmx_sha256", "vmware_bios_uuid", "guest_dmi_uuid", "ssh_host_key_sha256", "verified_at_collection"]) &&
            HASH.test(binding.vmx_sha256) && uuid(binding.vmware_bios_uuid) && uuid(binding.guest_dmi_uuid) &&
            HASH.test(binding.ssh_host_key_sha256) &&
            binding.verified_at_collection === true && exact(boot, ["boot_id", "stable"]) && uuid(boot.boot_id) && boot.stable === true &&
            exact(service, ["name", "pid", "start_ticks", "exe_sha256", "stable"]) && text(service.name) && !/[\\/]/.test(service.name) && ![".", ".."].includes(service.name) &&
            Number.isSafeInteger(service.pid) && service.pid > 0 && Number.isSafeInteger(service.start_ticks) && service.start_ticks > 0 &&
            HASH.test(service.exe_sha256) && service.stable === true &&
            exact(ref, ["id", "sha256", "hash_scope", "origin"]) && ref.id === `host-runtime-${value.source_receipt_sha256.slice(0, 24)}` &&
            ref.sha256 === value.source_receipt_sha256 && ref.hash_scope === "PINNED_COLLECTION_RECEIPT" && ref.origin === "measured");
        requireValue(Array.isArray(value.packages) && value.packages.length <= 128);
        value.packages.forEach(packageRow);
        requireValue(new Set(value.packages.map(row => row.name)).size === value.packages.length);
        requireValue(value.loaded_libraries === null || Array.isArray(value.loaded_libraries) && value.loaded_libraries.length <= 128);
        if (value.loaded_libraries !== null) value.loaded_libraries.forEach(library => {
            requireValue(exact(library, ["file_name", "sha256", "mapping_verified", "package_owner"]) && text(library.file_name) &&
                !/[\\/]/.test(library.file_name) && ![".", ".."].includes(library.file_name) &&
                (library.sha256 === null || HASH.test(library.sha256)) && typeof library.mapping_verified === "boolean");
            if (library.package_owner !== null) packageRow(library.package_owner);
        });
        for (const rows of [value.gaps, value.limitations]) requireValue(Array.isArray(rows) && rows.length <= 20 && rows.every(item => text(item, 1024)));
        return value;
    }
    function renderAssetRuntimeObservation(value, assetId, registrySha) {
        if (value === undefined || value === null) return null;
        const section = node("section", {className: "asset-result-section observation-intelligence-section", "aria-label": "수집 시점 실행 정보"},
            node("h3", {text: "수집 시점 실행 정보"}));
        let data;
        try { data = validateAssetRuntimeObservation(value, assetId, registrySha); }
        catch {
            section.append(node("p", {className: "iw-notice", text: "수집 시점 실행 정보의 자산·출처·범위를 확인하지 못했습니다. 이 주석은 미확인이며 기존 자산·사건·AI 기록은 유지됩니다."}));
            return section;
        }
        section.append(node("p", {className: "packet-note", text: "별도로 수집한 당시의 실행 정보입니다. 사건 시각의 자산 신원·현재 실행 상태·취약점 영향·패치 완료·침해 판정을 확정하지 않습니다. 설치 패키지와 실제 매핑된 라이브러리는 각각의 근거로 구분합니다."}),
            node("p", {className: "packet-note", text: "등록 결속은 서버가 명시한 전체 출처(all)의 자산 맥락을 기준으로 합니다. 현재 화면의 출처 필터·원 자산 맥락 SHA·기존 AI 입력을 바꾸지 않습니다."}),
            node("dl", {className: "packet-facts"}, fact("수집 시각 · UTC", data.collected_at_utc),
                fact("승인 VM·SSH·guest 결속", "수집 당시 결속 확인 · 현재/사건 시각 신원은 미확인"),
                fact("VMX SHA-256", data.binding.vmx_sha256, true), fact("VMware BIOS UUID", data.binding.vmware_bios_uuid, true),
                fact("Guest DMI UUID", data.binding.guest_dmi_uuid, true), fact("SSH host key SHA-256", data.binding.ssh_host_key_sha256, true),
                fact("Guest boot ID", data.boot.boot_id, true), fact("서비스", data.service.name),
                fact("수집 당시 PID / 시작 ticks", `${data.service.pid} / ${data.service.start_ticks}`), fact("실행 파일 SHA-256", data.service.exe_sha256, true)));
        const packageText = item => `${item.name} · 전체 버전 ${item.full_version ?? "미확인"} · ${item.architecture ?? "아키텍처 미확인"} · ${item.installed === true ? "설치 기록 있음" : item.installed === false ? "설치 조건 미충족 기록" : "설치 여부 미확인"}`;
        section.append(node("h4", {text: "설치 패키지 · 수집 기록"}));
        if (!data.packages.length) section.append(node("p", {className: "packet-note", text: "패키지 기록이 제공되지 않았습니다. 미설치·안전 판정이 아닙니다."}));
        data.packages.forEach(item => section.append(node("p", {text: packageText(item)}),
            node("p", {className: "packet-note", text: `원 설치 상태 ${item.status ?? "미확인"} · 설치 버전을 해당 PID의 실제 로드 버전으로 대신하지 않습니다.`})));
        section.append(node("h4", {text: "라이브러리 매핑 관측 · 선택 PID 범위"}));
        if (data.loaded_libraries === null) section.append(node("p", {className: "packet-note", text: "라이브러리 매핑을 수집하지 못했습니다. 설치 패키지 버전으로 로드 버전을 채우지 않습니다."}));
        else if (!data.loaded_libraries.length) section.append(node("p", {className: "packet-note", text: "선택한 라이브러리의 매핑 관측이 없습니다. 전체 라이브러리 부재나 취약성 없음의 증거가 아닙니다."}));
        else data.loaded_libraries.forEach(library => section.append(node("article", {className: "asset-result-card"},
            node("h5", {text: library.file_name}), node("p", {text: library.mapping_verified ? "수집 당시 선택 PID의 매핑 확인" : "해당 PID의 매핑 결속 미확인"}),
            node("p", {className: "artifact-hash", text: `라이브러리 SHA-256 ${library.sha256 ?? "미확인"}`}),
            node("p", {text: library.package_owner ? `소유 패키지 · ${packageText(library.package_owner)}` : "소유 패키지·전체 버전 미확인"}))));
        if (data.gaps.length) section.append(node("h4", {text: "누락된 근거"}), node("ul", {className: "iw-priority-reasons"}, ...data.gaps.map(item => node("li", {text: item}))));
        section.append(node("ul", {className: "iw-priority-reasons"}, ...data.limitations.map(item => node("li", {text: item}))),
            node("p", {className: "artifact-hash", text: `수집 근거 ${data.reference.id} · SHA-256 ${data.source_receipt_sha256} · 주석 맥락 ${data.context_sha256}`}),
            node("p", {className: "packet-note", text: "원 등록 자산 맥락·KEV·판정·과거 AI를 변경하지 않습니다. 기존 보존 자산 AI가 이 자료를 분석했다는 기록이 아니며 새 브리핑 포함 여부는 해당 초안의 입력 근거에서 확인합니다."}));
        return section;
    }
    function assetImpactAnnotation(data, detail) {
        if (!isObject(data?.impact_annotation)) return null;
        try {
            const value = data.impact_annotation, current = assetImpactForDetail(detail);
            const review = validateAssetImpact(data.external_intelligence?.impact_review, detail);
            requireValue(current && review.impact_sha256 === current.impact_sha256 && value.impact_sha256 === current.impact_sha256 &&
                value.origin === "DETERMINISTIC_SOURCE_IMPACT_REVIEW_ANNOTATION" && value.impact_assessment === "NOT_VERIFIED" &&
                value.model_coverage === "NOT_INCLUDED_IN_MODEL_INPUT_OR_OUTPUT" && value.ai_review_scope === "EXISTING_MODEL_DRAFT_ONLY");
            integratedText(value.summary_ko, 4000);
            integratedArray(value.next_questions_ko, 8).forEach(item => integratedText(item, 2000));
            return value;
        } catch { return null; }
    }
    function integratedPassive(data, filter) {
        requireValue(isObject(data) && data.schema_version === 1 && data.scope === "REGISTERED_LOCAL_READ_ONLY_ASSETS" &&
            data.origin_filter === filter && Object.hasOwn(INTEGRATED_FILTERS, filter) &&
            integratedOrigin(data.origin) && data.actions_created === 0 &&
            Array.isArray(data.approval_requests) && data.approval_requests.length === 0 && data.model_executed === false);
        requireValue(isObject(data.counts));
        for (const key of ["soc_cases", "vulnerability_findings", "response_cases", "product_assessments", "references"]) requireValue(isCount(data.counts[key]));
        integratedArray(data.source_status, 120).forEach(item => {
            requireValue(isObject(item) && integratedProducer(item.producer) &&
                ["AVAILABLE", "UNAVAILABLE", "FILTERED"].includes(item.status) &&
                integratedOrigin(item.origin));
            integratedText(item.source_asset_id, 160, true); integratedText(item.reason, 1024);
        });
    }
    function validateIntegratedAssets(data, filter) {
        integratedPassive(data, filter); requireValue(isCount(data.counts.assets));
        const ids = new Set();
        integratedArray(data.assets, 256).forEach(item => {
            requireValue(isObject(item) && integratedId(item.id) && !ids.has(item.id) && integratedOrigin(item.origin));
            ids.add(item.id); integratedText(item.label, 256); integratedText(item.kind, 128);
            requireValue(isObject(item.counts));
            for (const key of ["soc_cases", "vulnerability_findings", "response_cases", "product_assessments", "references"]) requireValue(isCount(item.counts[key]));
            integratedArray(item.source_status, 120).forEach(status => requireValue(isObject(status) &&
                integratedProducer(status.producer) && ["AVAILABLE", "UNAVAILABLE", "FILTERED"].includes(status.status) &&
                integratedOrigin(status.origin) && isText(status.reason, 1024) &&
                (status.source_asset_id === null || isText(status.source_asset_id, 160))));
        });
        requireValue(data.counts.assets === data.assets.length);
        return data;
    }
    function validateIntegratedAsset(data, assetId, filter) {
        integratedPassive(data, filter);
        requireValue(isObject(data.asset) && data.asset.id === assetId && integratedId(assetId) && integratedHash(data.context_sha256));
        integratedText(data.asset.label, 256); integratedText(data.asset.kind, 128); integratedText(data.asset.registration_basis, 2048);
        integratedText(data.report_markdown, 200000);
        integratedArray(data.bindings, 120).forEach(item => {
            requireValue(isObject(item) && integratedProducer(item.producer) &&
                integratedOrigin(item.origin) &&
                (item.evidence_sha256 === null || integratedHash(item.evidence_sha256)));
            integratedText(item.source_asset_id, 160); integratedText(item.mapping_basis, 2048);
        });
        const refs = new Map();
        integratedArray(data.references).forEach(item => {
            requireValue(isObject(item) && isText(item.id, 240) && item.id.length > 0 && !refs.has(item.id) &&
                integratedProducer(item.producer) && integratedHash(item.sha256) && integratedOriginAllowed(item.origin, filter));
            integratedText(item.kind, 128); integratedText(item.text, 6000); refs.set(item.id, item);
        });
        const validateRow = (item, producer) => {
            requireValue(isObject(item) && integratedOriginAllowed(item.origin, filter));
            const ids = integratedArray(item.reference_ids, 512);
            requireValue(ids.length > 0 && new Set(ids).size === ids.length);
            ids.forEach(id => requireValue(refs.has(id) && refs.get(id).origin === item.origin && refs.get(id).producer === producer));
        };
        integratedArray(data.soc_cases).forEach(item => {
            validateRow(item, "soc"); requireValue(integratedId(item.case_id));
            integratedText(item.title, 1024); integratedText(item.incident_verdict, 160, true);
            integratedText(item.classification_verdict, 160, true); integratedText(item.observed_at, 128, true);
        });
        integratedArray(data.vulnerability_findings).forEach(item => {
            validateRow(item, "assessment"); requireValue(item.producer === "assessment");
            for (const key of ["finding_id", "source_asset_id", "vulnerability_id", "location", "severity", "vulnerability_verdict", "manual_verdict", "reason", "rule_version"]) integratedText(item[key], key === "reason" ? 4000 : 1024, true);
        });
        integratedArray(data.response_cases).forEach(item => {
            validateRow(item, "patch");
            for (const key of ["case_id", "source_asset_id", "package", "installed_version", "response_phase", "vulnerability_verdict", "approval_status"]) integratedText(item[key], 1024, true);
            integratedArray(item.vulnerability_ids, 64).forEach(value => integratedText(value, 160));
            if (Object.hasOwn(item, "recorded_active_product_sha256")) requireValue(item.recorded_active_product_sha256 === null || integratedHash(item.recorded_active_product_sha256));
            if (Object.hasOwn(item, "matched_versions")) integratedArray(item.matched_versions, 64).forEach(value => {
                requireValue(isObject(value)); integratedText(value.package, 128); integratedText(value.version, 128);
            });
        });
        integratedArray(data.product_assessments).forEach(item => {
            validateRow(item, "patch"); integratedText(item.vulnerability_id, 160); requireValue(integratedHash(item.product_sha256));
            integratedText(item.vulnerability_verdict, 128);
        });
        for (const key of ["soc_cases", "vulnerability_findings", "response_cases", "product_assessments", "references"]) requireValue(data.counts[key] === data[key].length);
        return data;
    }
    function validateAssetBriefingEnvelope(data, detail, filter) {
        requireValue(filter === "measured" && isObject(data) && data.asset_id === detail.asset.id && data.case_id === detail.asset.id &&
            (data.context_sha256 === detail.context_sha256 || data.briefing_draft === null && data.context_sha256 === null) && ["ready", "generating", "unavailable", "draft"].includes(data.status) &&
            typeof data.generation_available === "boolean" && typeof data.review_writable === "boolean" && (data.error === null || isText(data.error, 128)));
        const inspectionTarget = {subject_type: "asset", subject_id: detail.asset.id, work_id: null};
        const referenceAnnotation = assetKevAnnotation(data, detail), impactAnnotation = assetImpactAnnotation(data, detail);
        if (data.briefing_draft === null) {
            requireValue(data.status !== "draft");
            return withDispatchInspection({draft: null, review: null, writable: data.review_writable, generationAvailable: data.generation_available, status: data.status, failed: data.error !== null, referenceAnnotation, impactAnnotation}, data, inspectionTarget);
        }
        const draft = data.briefing_draft, briefing = draft.briefing;
        requireValue(isObject(draft) && draft.kind === "AI_ASSET_INVESTIGATION_BRIEFING" && draft.case_id === detail.asset.id && draft.asset_id === detail.asset.id &&
            draft.context_sha256 === detail.context_sha256 && draft.source_origin === HISTORY && draft.status === "DRAFT_NOT_REVIEWED" &&
            draft.model_executed === true && integratedHash(draft.input_sha256) && integratedHash(draft.draft_sha256) &&
            isObject(draft.runtime_identity) && integratedHash(draft.runtime_identity.proof_sha256) && isObject(draft.model_info) &&
            draft.model_info.model_name === "qwen2.5:7b-instruct-q4_K_M" && draft.actions_created === 0 &&
            Array.isArray(draft.approval_requests) && draft.approval_requests.length === 0 && draft.global_gates === "BLOCKED" &&
            typeof draft.review_writable === "boolean" && draft.review_writable === data.review_writable &&
            isObject(briefing) && isText(briefing.summary, 1000) && briefing.summary.trim().length >= 12);
        const references = new Map(), sources = new Map(detail.references.map(item => [item.id, item]));
        integratedArray(draft.references, 6).forEach(item => {
            requireValue(isObject(item) && isText(item.id, 2) && /^A[1-6]$/.test(item.id) && !references.has(item.id) && item.origin === HISTORY &&
                isText(item.label, 1024) && isText(item.kind, 128) && isText(item.hash_scope, 160));
            const source = sources.get(item.source_reference_id);
            requireValue(source && source.origin === HISTORY && item.sha256 === source.sha256 && item.text === source.text &&
                item.producer === source.producer && item.kind === source.kind);
            references.set(item.id, item);
        });
        requireValue(references.has("A1"));
        const validRefs = values => requireValue(Array.isArray(values) && values.length > 0 && values.length <= 6 &&
            new Set(values).size === values.length && values.every(id => references.has(id)));
        validRefs(briefing.summary_refs);
        requireValue(Array.isArray(briefing.questions) && briefing.questions.length === 2 &&
            Array.isArray(briefing.unknowns) && briefing.unknowns.length >= 1 && briefing.unknowns.length <= 2 &&
            briefing.unknowns.every(value => isText(value, 1000) && value.trim().length > 0));
        briefing.questions.forEach(item => {
            requireValue(isObject(item) && isText(item.question, 600) && item.question.trim().length > 0 &&
                isText(item.reason, 600) && item.reason.trim().length > 0); validRefs(item.evidence_refs);
        });
        const review = draft.review;
        if (review !== null) requireValue(isObject(review) && isText(review.review_id, 36) && REVIEW_ID.test(review.review_id) && review.case_id === draft.case_id &&
            review.draft_sha256 === draft.draft_sha256 && review.input_sha256 === draft.input_sha256 &&
            review.runtime_proof_sha256 === draft.runtime_identity.proof_sha256 && ["ACCEPT", "REJECT"].includes(review.decision) &&
            isTime(review.recorded_at_utc) && isText(review.reviewer, 80) && review.reviewer.trim().length > 0 &&
            isText(review.reason, 2000) && review.reason.trim().length > 0 && (review.corrected_summary === null || isText(review.corrected_summary, 1000)) &&
            review.principal_trust === "LOCAL_SELF_REPORTED" && review.scope === "INVESTIGATION_DRAFT_REVIEW_ONLY" &&
            review.case_verdict_changed === false && review.actions_created === 0 && review.knowledge_promoted === false &&
            draft.review_status === (review.decision === "ACCEPT" ? "ACCEPTED" : "REJECTED"));
        else requireValue(draft.review_status === "NOT_REVIEWED");
        return withDispatchInspection({draft, review, references, writable: data.review_writable, generationAvailable: data.generation_available, status: data.status, failed: data.error !== null, referenceAnnotation, impactAnnotation}, data, inspectionTarget);
    }
    function integratedOriginBadge(origin) {
        return node("span", {className: `asset-origin-badge${origin === HISTORY ? " is-measured" : " is-unverified"}`, text: INTEGRATED_ORIGINS[origin]});
    }
    function renderAssetKev(detail) {
        const kev = assetKevForDetail(detail);
        const panel = node("section", {className: "asset-kev-panel", "aria-label": "자산 CVE의 CISA KEV 공개 참고자료"},
            node("div", {className: "asset-record-heading"}, node("h3", {text: "CISA KEV · 공개 취약점 참고"}),
                node("span", {className: "asset-origin-badge is-reference", text: "외부 공개 자료"})),
            node("p", {className: "asset-kev-boundary", text: "공개 목록 등재는 이 자산의 영향·침해 판정이 아닙니다. 원천 판정과 운영 승인은 아래 기록에서 각각 확인합니다."}));
        if (!kev || kev.status === "UNAVAILABLE") {
            panel.append(node("p", {className: "asset-kev-unavailable", text: "KEV 참고자료 연결을 확인하지 못했습니다. CVE 미등재·영향 없음·안전으로 판정하지 않습니다."}));
            return panel;
        }
        const ordered = kev.rows.filter(row => row.catalog_membership === "IN_CATALOG")
            .concat(kev.rows.filter(row => row.catalog_membership === "NOT_LISTED_IN_THIS_SNAPSHOT"));
        const source = kev.source, displayed = ordered.slice(0, state.assets.rowLimit || 12);
        panel.append(node("div", {className: "asset-kev-counts"},
            node("span", {text: `선택 출처의 명시 CVE ${countFormat.format(kev.counts.cves)}개`}),
            node("span", {className: "asset-kev-status is-listed", text: `공개 목록 등재 ${countFormat.format(kev.counts.in_catalog)}개`}),
            node("span", {className: "asset-kev-status", text: `이 사본 미등재 ${countFormat.format(kev.counts.not_listed)}개`})),
            node("p", {className: "asset-kev-snapshot", text: `CISA 사본 ${source.catalog_version} · 고정 사본 참조 · 실시간 갱신 아님`}),
            node("p", {className: "packet-note", text: `원천 연결: 보존 실측 ${countFormat.format(kev.source_origin_counts[HISTORY])} / 합성 ${countFormat.format(kev.source_origin_counts.SYNTHETIC)} / 미확인 ${countFormat.format(kev.source_origin_counts.NOT_VERIFIED)}. 공개 참고자료를 실측 건수에 더하지 않습니다.`}));
        if (!kev.rows.length) panel.append(node("p", {className: "asset-empty-result", text: "선택 출처의 결과에 명시된 CVE가 없습니다. 서비스명·경보 문장으로 CVE를 추정하지 않습니다."}));
        displayed.forEach(row => {
            const entry = node("article", {className: "asset-kev-row", "data-asset-kev-cve": row.cve_id},
                node("div", {className: "asset-record-heading"}, node("h4", {text: row.cve_id}),
                    node("span", {className: `asset-kev-status${row.catalog_membership === "IN_CATALOG" ? " is-listed" : ""}`, text: KEV_MEMBERSHIP[row.catalog_membership]})));
            if (row.record) entry.append(node("p", {text: row.record.vulnerabilityName}));
            entry.append(node("p", {className: "packet-note", text: "이 연결의 자산 영향·침해 판정: 평가하지 않음 · 조치 승인 없음"}));
            row.asset_sources.slice(0, 8).forEach(link => entry.append(node("div", {className: "asset-kev-source"},
                integratedOriginBadge(link.origin), node("span", {text: `${KEV_GROUPS[link.group]} · ${link.row_id}`}), integratedReferenceIds(link.reference_ids))));
            if (row.asset_sources.length > 8) entry.append(node("p", {className: "packet-note", text: `원천 순서의 연결 8개를 표시합니다. 전체 연결 ${countFormat.format(row.asset_sources.length)}개는 보고서에서 확인합니다.`}));
            panel.append(entry);
        });
        if (kev.rows.length > displayed.length) panel.append(node("p", {className: "packet-note", text: `고유 CVE ${countFormat.format(kev.rows.length)}개 중 ${countFormat.format(displayed.length)}개를 표시합니다. 위험 순위가 아닙니다.`}),
            node("button", {type: "button", className: "button button-secondary", "data-action": "asset-record-more", text: "CVE 연결 더 보기"}));
        panel.append(node("details", {className: "asset-kev-metadata"}, node("summary", {text: "공개 사본 출처·시각·무결성 확인"}),
            node("dl", {className: "asset-result-facts"}, fact("발행자 · 라이선스", `${source.publisher} · ${source.license}`),
                fact("공개 시각", `${formattedTime(source.date_released)} KST`), fact("사본 취득 시각", `${formattedTime(source.retrieved_at_utc)} KST`),
                fact("고정 commit", source.commit, true), fact("공개 사본 SHA-256", source.sha256, true), fact("자산 연결 SHA-256", kev.reference_sha256, true)),
            node("a", {className: "button button-secondary", href: `https://github.com/cisagov/kev-data/blob/${source.commit}/known_exploited_vulnerabilities.json`,
                target: "_blank", rel: "noopener noreferrer", text: "고정된 CISA 공개 원문 열기"})));
        return panel;
    }
    function renderAssetKevBriefingAnnotation(detail, annotation) {
        const panel = node("aside", {className: "asset-kev-briefing", "aria-label": "AI 원문과 분리된 공개 참고자료 주석"},
            node("h4", {text: "공개 참고자료 주석 · 애플리케이션 작성"}),
            node("p", {text: "보존 AI 원문과 분리된 공개 참고자료입니다. 이 주석은 모델 입력·출력에 포함되지 않았으며 기존 AI 검토가 적용되는 범위도 아닙니다."}));
        if (annotation) {
            panel.append(node("p", {text: annotation.summary_ko}));
            if (annotation.source_citation) panel.append(node("p", {className: "asset-kev-snapshot", text: `CISA 사본 ${annotation.source_citation.catalog_version} · 이 KEV 연결의 자산 영향·침해 판정은 평가하지 않음`}));
            if (annotation.next_questions_ko.length) {
                const questions = node("ul");
                annotation.next_questions_ko.forEach(question => questions.append(node("li", {text: question})));
                panel.append(node("p", {className: "packet-note", text: "공개 참고자료에서 이어갈 확인 질문 · 모델 생성 아님"}), questions);
            }
        } else {
            const kev = assetKevForDetail(detail);
            panel.append(node("p", {className: "packet-note", text: kev?.status === "AVAILABLE" ?
                "선택 자산의 공개 CVE 연결은 위 KEV 카드에서 확인할 수 있습니다. 저장 브리핑의 참고 주석은 아직 확인하지 않았습니다." :
                "공개 참고자료 주석의 연결을 확인하지 못했습니다. 원 모델 요약과 검토 기록은 별도로 유지합니다."}));
        }
        return panel;
    }
    function validateAssetEvidenceComparison(value, detail) {
        const optionalText = (item, maximum = 1024) => requireValue(item === null || isText(item, maximum));
        const optionalTime = item => requireValue(item === null || isTime(item));
        const comparison = item => requireValue(["SAME_STRING", "DIFFERENT_STRING", "NOT_COMPARABLE"].includes(item));
        requireValue(isObject(value) && value.schema_version === 1 && value.scope === "ASSET_EVIDENCE_STRING_COMPARISON_ONLY" &&
            ["AVAILABLE", "PARTIAL", "UNAVAILABLE"].includes(value.status) && value.asset_id === detail.asset.id &&
            value.source_context_sha256 === detail.context_sha256 && value.origin_filter === detail.origin_filter && HASH.test(value.comparison_sha256) &&
            value.asset_impact === "NOT_EVALUATED" && value.incident_verdict === "NOT_EVALUATED" && value.actions_created === 0 && value.model_calls === 0 &&
            Array.isArray(value.approval_requests) && value.approval_requests.length === 0 &&
            ["AVAILABLE", "UNAVAILABLE", "NOT_PROVIDED"].includes(value.runtime_status) &&
            (value.runtime_registry_context_sha256 === null || HASH.test(value.runtime_registry_context_sha256)));
        const counts = value.counts, explicitCve = finding => typeof finding.vulnerability_id === "string" && /^CVE-[0-9]{4}-[0-9]{4,19}$/.test(finding.vulnerability_id);
        requireValue(isObject(counts) && ["total_findings", "eligible_cve_findings", "selected_findings", "omitted_findings"].every(key => isCount(counts[key])) &&
            counts.total_findings === detail.vulnerability_findings.length && counts.eligible_cve_findings === detail.vulnerability_findings.filter(explicitCve).length &&
            counts.eligible_cve_findings > 0 && counts.selected_findings === Math.min(16, counts.eligible_cve_findings) &&
            counts.omitted_findings === counts.eligible_cve_findings - counts.selected_findings && Array.isArray(value.rows) && value.rows.length === counts.selected_findings);
        requireValue(Array.isArray(value.limitations) && value.limitations.length <= 32 && value.limitations.every(item => isText(item, 4000)));
        const annotation = detail.evidence_comparison_annotation;
        if (annotation !== undefined && annotation !== null) requireValue(isObject(annotation) && annotation.origin === "APPLICATION_SOURCE_COMPARISON_ANNOTATION" &&
            annotation.comparison_sha256 === value.comparison_sha256 && annotation.model_coverage === "NOT_INCLUDED_IN_MODEL_INPUT_OR_OUTPUT" && annotation.ai_review_scope === "EXISTING_MODEL_DRAFT_ONLY");
        let runtime = null;
        if (value.runtime_status === "AVAILABLE") {
            const external = detail.external_intelligence;
            requireValue(HASH.test(value.runtime_registry_context_sha256) && value.runtime_registry_context_sha256 === external.asset_runtime_registry_context_sha256);
            runtime = validateAssetRuntimeObservation(external.asset_runtime_observation, detail.asset.id, value.runtime_registry_context_sha256);
        }
        const seen = new Set(), sourceKev = assetKevForDetail(detail);
        for (const row of value.rows) {
            requireValue(isObject(row) && isText(row.finding_id, 160) && isText(row.source_asset_id, 160) && /^CVE-[0-9]{4}-[0-9]{4,19}$/.test(row.cve_id) &&
                integratedOriginAllowed(row.origin, detail.origin_filter) && ["AVAILABLE", "UNAVAILABLE", "AMBIGUOUS"].includes(row.source_status) && isCount(row.source_record_count));
            const key = JSON.stringify([row.finding_id, row.source_asset_id, row.cve_id, row.origin]); requireValue(!seen.has(key)); seen.add(key);
            const finding = detail.vulnerability_findings.find(item => item.finding_id === row.finding_id && item.source_asset_id === row.source_asset_id &&
                item.vulnerability_id === row.cve_id && item.origin === row.origin);
            requireValue(finding && Array.isArray(row.reference_ids) && row.reference_ids.length === finding.reference_ids.length &&
                new Set(row.reference_ids).size === row.reference_ids.length && row.reference_ids.every(id => finding.reference_ids.includes(id)));
            const producer = row.producer_assessment;
            requireValue(isObject(producer));
            for (const [key, original] of [["decision", finding.vulnerability_verdict], ["manual_verdict", finding.manual_verdict], ["severity", finding.severity], ["reason", finding.reason]]) {
                optionalText(producer[key], key === "reason" ? 4000 : 1024); requireValue(producer[key] === null || producer[key] === original);
            }
            if (row.source_status === "AVAILABLE") {
                const source = row.source_record;
                requireValue(row.source_record_count === 1 && isObject(source) && source.finding_id === row.finding_id && source.source_asset_id === row.source_asset_id &&
                    source.cve_id === row.cve_id && source.origin === row.origin && HASH.test(source.source_sha256) &&
                    row.reference_ids.some(id => detail.references.some(ref => ref.id === id && ref.producer === "assessment" && ref.origin === row.origin && ref.sha256 === source.source_sha256)));
                integratedText(source.run_id, 160); requireValue(isObject(source.package) && isObject(source.observation) && isObject(source.ingestion) && isObject(source.producer_assessment));
                for (const name of ["binary_name", "binary_version", "source_name", "source_version", "architecture", "distribution"]) optionalText(source.package[name], 2048);
                for (const name of ["binary_name", "source_name"]) requireValue(source.package[name] === null || !/[\\/\x00-\x1f\x7f]/.test(source.package[name]));
                for (const name of ["observation_id", "record_locator", "observed_at_raw"]) optionalText(source.observation[name]);
                optionalTime(source.observation.observed_at_utc);
                for (const name of ["imported_at_utc", "run_started_at_utc", "run_finished_at_utc"]) optionalTime(source.ingestion[name]);
                for (const name of ["decision", "reason", "rule_version", "comparator"]) optionalText(source.producer_assessment[name], name === "reason" ? 4000 : 1024);
                optionalTime(source.producer_assessment.decided_at_utc);
            } else requireValue(row.source_record === null && (row.source_status === "AMBIGUOUS" ? row.source_record_count > 1 : row.source_record_count <= 1));
            const kev = row.kev;
            requireValue(isObject(kev) && ["AVAILABLE", "UNAVAILABLE"].includes(kev.status) &&
                [null, "IN_CATALOG", "NOT_LISTED_IN_THIS_SNAPSHOT"].includes(kev.catalog_membership) && (kev.reference_sha256 === null || HASH.test(kev.reference_sha256)));
            if (kev.status === "AVAILABLE") {
                requireValue(sourceKev && kev.reference_sha256 === sourceKev.reference_sha256 && sourceKev.rows.some(item => item.cve_id === row.cve_id && item.catalog_membership === kev.catalog_membership));
            } else requireValue(kev.catalog_membership === null);
            const current = row.runtime_comparison;
            requireValue(isObject(current) && current.status === value.runtime_status && (current.asset_id === null || current.asset_id === detail.asset.id));
            for (const name of ["registry_context_sha256", "context_sha256", "source_receipt_sha256"]) requireValue(current[name] === null || HASH.test(current[name]));
            optionalTime(current.collected_at_utc); comparison(current.comparison);
            requireValue(Array.isArray(current.package_matches) && current.package_matches.length <= 128 && Array.isArray(current.library_matches) && current.library_matches.length <= 128);
            if (current.status === "AVAILABLE") requireValue(runtime && current.asset_id === detail.asset.id && current.registry_context_sha256 === runtime.registry_context_sha256 &&
                current.context_sha256 === runtime.context_sha256 && current.source_receipt_sha256 === runtime.source_receipt_sha256 && current.collected_at_utc === runtime.collected_at_utc);
            else requireValue(current.comparison === "NOT_COMPARABLE" && current.package_matches.length === 0 && current.library_matches.length === 0);
            const packageFields = ["name", "status", "full_version", "architecture"];
            current.package_matches.forEach(item => {
                requireValue(isObject(item)); packageFields.forEach(name => optionalText(item[name], 128)); comparison(item.comparison);
                requireValue(runtime && runtime.packages.some(original => packageFields.every(name => item[name] === original[name])));
            });
            current.library_matches.forEach(item => {
                requireValue(isObject(item) && isText(item.file_name, 128) && item.file_name.length > 0 && !/[\\/]/.test(item.file_name) &&
                    (item.sha256 === null || HASH.test(item.sha256)) && item.mapping_verified === true); comparison(item.comparison);
                requireValue(isObject(item.package_owner)); packageFields.forEach(name => optionalText(item.package_owner[name], 128));
                requireValue(runtime && runtime.loaded_libraries?.some(original => original.file_name === item.file_name && original.sha256 === item.sha256 && original.mapping_verified === true &&
                    (item.package_owner === null ? original.package_owner === null : original.package_owner && packageFields.every(name => item.package_owner[name] === original.package_owner[name]))));
            });
            for (const name of ["gaps", "priority_reasons"]) requireValue(Array.isArray(row[name]) && row[name].length <= 32 && row[name].every(item => isText(item, 256)));
        }
        const available = value.rows.filter(row => row.source_status === "AVAILABLE").length;
        requireValue(value.status === "AVAILABLE" ? available === value.rows.length : value.status === "PARTIAL" ? available > 0 && available < value.rows.length : available === 0);
        return value;
    }
    const ASSET_EVIDENCE_COMPARISONS = {SAME_STRING: "보존 버전 문자열 일치", DIFFERENT_STRING: "보존 버전 문자열 다름", NOT_COMPARABLE: "자료 부족 · 버전 대조 불가"};
    const ASSET_EVIDENCE_REASONS = {
        SOURCE_BINDING_UNAVAILABLE: "이 결과와 등록된 원천의 연결을 확인해야 합니다.",
        SOURCE_RECORD_UNAVAILABLE: "결과에 연결된 보존 패키지·관측 기록이 필요합니다.",
        MULTIPLE_SOURCE_RECORDS: "여러 관측 기록 중 어떤 자료를 비교할지 구분해야 합니다.",
        SOURCE_OBSERVATION_TIME_MISSING: "원천 패키지를 관측한 시각이 필요합니다. 자료 반입 시각으로 대신하지 않습니다.",
        PACKAGE_IDENTITY_INCOMPLETE: "패키지 이름과 아키텍처를 정확히 확인해야 합니다.",
        PACKAGE_VERSION_MISSING: "대조할 보존 패키지의 전체 버전이 필요합니다.",
        VENDOR_ADVISORY_UNAVAILABLE: "해당 배포판과 패키지에 적용되는 권고 근거가 필요합니다.",
        RUNTIME_NOT_PROVIDED: "같은 등록 자산의 수집 시점 실행 정보가 제공되지 않았습니다.",
        RUNTIME_BINDING_UNAVAILABLE: "실행 정보와 같은 등록 자산의 연결을 확인해야 합니다.",
        EXACT_RUNTIME_PACKAGE_NOT_FOUND: "실행 정보에서 이름·아키텍처가 일치하는 패키지를 확인하지 못했습니다.",
        COLLECTION_TIME_NOT_EVENT_TIME: "실행 정보의 수집 시각과 사건 발생 시각은 별도로 확인해야 합니다.",
        CURRENT_IMPACT_NOT_EVALUATED: "현재 자산의 CVE 영향은 아직 평가하지 않았습니다.",
        KEV_LISTED_REVIEW_PRIORITY: "공개 KEV 목록에 등재된 CVE이므로 자산 영향 근거를 우선 검토합니다.",
        PRODUCER_AFFECTED_REVIEW: "생산자가 영향 대상으로 판정한 보존 결과의 근거를 우선 확인합니다.",
        PRODUCER_REVIEW_REQUIRED: "생산자 판정과 대조 자료를 함께 검토해야 합니다.",
        SOURCE_EVIDENCE_GAP: "패키지·시각 등 부족한 원천 근거를 먼저 확인해야 합니다.",
        RUNTIME_COMPARISON_GAP: "같은 자산의 실행 정보와 버전 대조에 필요한 근거가 부족합니다."
    };
    function renderAssetEvidenceComparison(detail) {
        const value = detail?.external_intelligence?.evidence_comparison;
        if (value == null) return null;
        const panel = node("section", {className: "asset-impact-panel asset-evidence-comparison", "aria-label": "자산 영향 근거 대조"},
            node("div", {className: "asset-record-heading"}, node("h3", {text: "자산 영향 근거 대조"}), node("span", {className: "asset-impact-status", text: "영향 판정 전"})),
            node("p", {className: "asset-impact-boundary", text: "취약점 생산자의 보존 판정·패키지와 관측 시각·공개 KEV 등재·같은 등록 자산의 수집 시점 실행 정보를 구분해 봅니다."}));
        let comparison;
        try { comparison = validateAssetEvidenceComparison(value, detail); }
        catch { panel.append(node("p", {text: "이 대조 주석은 미확인입니다. 기존 자산 자료·영향 검토·AI 원문과 보고서는 그대로 확인할 수 있습니다."})); return panel; }
        const counts = comparison.counts, summary = node("dl", {className: "asset-evidence-counts"});
        for (const [label, count] of [["전체 취약점 결과", counts.total_findings], ["명시 CVE 결과", counts.eligible_cve_findings], ["이번에 선택", counts.selected_findings], ["생략한 CVE 결과", counts.omitted_findings]])
            summary.append(node("div", {}, node("dt", {text: label}), node("dd", {text: countFormat.format(count)})));
        panel.append(summary, node("p", {className: "packet-note", text: "KEV 등재 결과를 먼저, 같은 순서 기준으로 최대 16개를 표시합니다. 생략된 결과와 목록 미등재는 안전 판정이 아닙니다."}));
        panel.append(node("p", {className: "packet-note", text: `선택한 ${counts.selected_findings}건 중 원천 기록 연결 ${comparison.rows.filter(row => row.source_status === "AVAILABLE").length}건 · 생략된 결과를 읽거나 현재 영향을 평가한 수치가 아닙니다.`}));
        if (comparison.status === "UNAVAILABLE") panel.append(node("p", {className: "asset-evidence-warning", text: "선택한 결과의 보존 원천 연결을 확인하지 못했습니다. 원 판정과 부족한 근거를 구분해 표시합니다."}));
        if (!comparison.rows.length) panel.append(node("p", {text: "대조할 명시 CVE 결과를 확인하지 못했습니다. 취약점이 없다는 뜻은 아닙니다."}));
        const missing = value => value === null || value === "" ? "미제공 · 미확인" : value;
        for (const row of comparison.rows) {
            const card = node("article", {className: "asset-evidence-row"}, node("div", {className: "asset-record-heading"}, node("h4", {text: row.cve_id}), integratedOriginBadge(row.origin)),
                node("p", {className: "packet-note", text: `보존 결과 ${row.finding_id}`}));
            const producer = row.producer_assessment;
            card.append(node("dl", {className: "asset-result-facts asset-impact-facts"}, fact("생산자 원판정 · 보존 결과", missing(producer.decision)),
                fact("생산자 수동 판정 · 별도", missing(producer.manual_verdict)), fact("원천 심각도", missing(producer.severity)),
                fact("공개 KEV 사본", row.kev.status !== "AVAILABLE" ? "등재 여부 미확인" : row.kev.catalog_membership === "IN_CATALOG" ? "등재 · 자산 영향과 별도" : "이 사본에 미등재 · 안전 판정 아님")));
            if (producer.reason) card.append(node("p", {text: producer.reason}));
            const source = row.source_record;
            if (source) {
                const pkg = source.package, observation = source.observation;
                card.append(node("h5", {text: "보존 패키지와 관측 시각"}), node("dl", {className: "asset-result-facts asset-impact-facts"},
                    fact("바이너리 패키지", missing(pkg.binary_name), true), fact("보존 바이너리 버전", missing(pkg.binary_version), true),
                    fact("소스 패키지", missing(pkg.source_name), true), fact("보존 소스 버전", missing(pkg.source_version), true),
                    fact("배포판 / 아키텍처", `${missing(pkg.distribution)} / ${missing(pkg.architecture)}`),
                    fact("원천 관측 시각 · UTC 정규화", missing(observation.observed_at_utc), true)));
                card.append(node("details", {className: "asset-impact-metadata"}, node("summary", {text: "원천 기록의 시각과 판정 범위"}),
                    node("dl", {className: "asset-result-facts"}, fact("원문 시각 표기 · 시간대 확인 별도", missing(observation.observed_at_raw), true),
                        fact("자료 반입 시각 · 관측과 별도", missing(source.ingestion.imported_at_utc), true),
                        fact("생산자 판정 시각", missing(source.producer_assessment.decided_at_utc), true),
                        fact("원천 규칙 / 비교기", `${missing(source.producer_assessment.rule_version)} / ${missing(source.producer_assessment.comparator)}`),
                        fact("결과 / 회차", `${row.finding_id} / ${source.run_id}`))));
            } else card.append(node("p", {className: "asset-evidence-warning", text: row.source_status === "AMBIGUOUS" ?
                `원천 기록 ${row.source_record_count}개를 구분하지 못해 한 기록을 임의 선택하지 않았습니다. 패키지·버전·시각은 미확인입니다.` :
                "이 결과에 연결된 보존 패키지·버전·관측 시각을 확인하지 못했습니다."}));
            const runtime = row.runtime_comparison;
            card.append(node("h5", {text: "같은 등록 자산의 수집 시점 실행 정보"}), node("p", {className: "asset-evidence-comparison-result", text: ASSET_EVIDENCE_COMPARISONS[runtime.comparison]}));
            if (runtime.status !== "AVAILABLE") card.append(node("p", {text: runtime.status === "NOT_PROVIDED" ? "이 등록 자산의 실행 정보 주석이 제공되지 않았습니다." : "이 등록 자산의 실행 정보 주석을 확인하지 못했습니다."}));
            else {
                card.append(node("p", {className: "packet-note", text: `수집 시각 ${runtime.collected_at_utc} · 이 시점의 자료이며 현재나 사건 발생 시점의 신원·영향 증명은 아닙니다.`}));
                const packages = node("ul", {className: "asset-evidence-runtime"});
                for (const pkg of runtime.package_matches) packages.append(node("li", {text: `${pkg.name} · 전체 버전 ${missing(pkg.full_version)} · 상태 ${missing(pkg.status)} · ${ASSET_EVIDENCE_COMPARISONS[pkg.comparison]}`}));
                for (const library of runtime.library_matches) packages.append(node("li", {text: `${library.file_name} · 수집 시점 매핑 관측 · 소유 패키지 ${library.package_owner?.name || "미확인"} / ${missing(library.package_owner?.full_version ?? null)} · ${ASSET_EVIDENCE_COMPARISONS[library.comparison]}`}));
                if (packages.children.length) card.append(packages);
            }
            for (const [label, codes] of [["우선 확인할 이유", row.priority_reasons], ["추가로 필요한 근거", row.gaps]]) {
                if (!codes.length) continue;
                const list = node("ul"); for (const code of codes) list.append(node("li", {text: ASSET_EVIDENCE_REASONS[code] || "이 결과의 원천·관측 시점·자산 연결을 추가로 확인해야 합니다."}));
                card.append(node("h5", {text: label}), list);
            }
            card.append(integratedReferenceIds(row.reference_ids)); panel.append(card);
        }
        panel.append(node("p", {className: "asset-evidence-boundary", text: "버전 문자열 대조는 CVE 영향 평가가 아닙니다. 같은 등록 자산의 자료만 비교하며 다른 장비의 실행 정보를 이어 붙이지 않습니다. 원천 판정과 조치 승인은 바뀌지 않습니다."}),
            node("p", {className: "packet-note", text: "앱의 별도 대조 주석입니다. 기존 AI 입력·초안·검토와 분리되어 있으며, 이전 모델이 이 주석을 읽었다고 표시하지 않습니다. 기존 보고서 경로에서 보존 자료와 별도 부록을 확인할 수 있습니다."}));
        return panel;
    }
    function renderAssetImpact(detail) {
        if (detail?.external_intelligence?.impact_review == null) return null;
        const review = assetImpactForDetail(detail);
        const panel = node("section", {className: "asset-impact-panel", "aria-label": "자산 영향 검토와 원천 대조"},
            node("div", {className: "asset-record-heading"}, node("h3", {text: "자산 영향 검토 · 원천 대조"}),
                node("span", {className: "asset-impact-status", text: "현재 자산 영향 · 미확인"})),
            node("p", {className: "asset-impact-boundary", text: "공개 KEV 등재·보존 원천의 판정·현재 자산 영향·침해 판정을 각각 구분합니다."}));
        if (!review) {
            panel.append(node("p", {text: "자산 영향 검토의 근거 연결을 확인하지 못했습니다. 원천 결과와 AI 원문은 별도로 유지합니다."}));
            return panel;
        }
        panel.append(node("p", {className: "mono", text: review.cve_id}), node("p", {text: review.summary_ko}));
        if (review.published_range_comparison === "RECORDED_OPENSSL_3_OUTSIDE_PUBLISHED_UPSTREAM_BRANCHES")
            panel.append(node("p", {className: "packet-note", text: "공개 영향 범위 대조: 보존 OpenSSL 3.x는 공개된 영향 브랜치 밖의 기록입니다. 현재 실행 자산의 영향 판단에는 별도 근거가 필요합니다."}));
        const comparison = {RECORDED_SOURCE_FIX_CRITERION_MET: "보존 원천의 수정 기준 충족 기록", SOURCE_EVIDENCE_AVAILABLE: "원천 대조 자료 있음", SOURCE_EVIDENCE_UNAVAILABLE: "원천 대조 자료 미확인"};
        panel.append(node("p", {className: "packet-note", text: `${comparison[review.comparison]} · 현재 자산 영향 NOT_VERIFIED · 침해 판정 NOT_EVALUATED · 조치 승인 없음`}));
        const shown = review.evidence.slice(0, 6), missing = value => value == null || value === "" ? "원천에 없음 · 미확인" : value;
        shown.forEach(item => {
            const pkg = item.package, observation = item.observation, ingestion = item.ingestion, producer = item.producer_assessment;
            const sourceFinding = detail.vulnerability_findings.find(row => row.finding_id === item.finding_id);
            const entry = node("article", {className: "asset-impact-evidence"},
                node("div", {className: "asset-record-heading"}, node("h4", {text: missing(pkg.binary_name)}), integratedOriginBadge(item.origin)),
                node("dl", {className: "asset-result-facts asset-impact-facts"}, fact("바이너리 패키지 버전 · 원천 기록", missing(pkg.binary_version), true),
                    fact("소스 패키지", missing(pkg.source_name), true), fact("소스 패키지 버전", missing(pkg.source_version), true),
                    fact("아키텍처 / 배포판", `${missing(pkg.architecture)} / ${missing(pkg.distribution)}`),
                    fact("원천 관측 시각 · 원문", missing(observation.observed_at_raw), true), fact("관측 시각 · UTC 정규화", missing(observation.observed_at_utc), true)),
                node("p", {className: "packet-note", text: "아래 반입·회차 시각은 원천 관측 시각을 대체하지 않습니다."}),
                node("dl", {className: "asset-result-facts asset-impact-facts"}, fact("자료 반입 시각 · UTC", missing(ingestion.imported_at_utc), true),
                    fact("회차 시작 / 종료 · UTC", `${missing(ingestion.run_started_at_utc)} / ${missing(ingestion.run_finished_at_utc)}`, true),
                    fact("생산자 원판정 · 보존 기록", missing(producer.decision)), fact("생산자 판정 시각 · UTC", missing(producer.decided_at_utc), true),
                    fact("원천 규칙 / 비교기", `${missing(producer.rule_version)} / ${missing(producer.comparator)}`)),
                node("p", {text: missing(producer.reason)}));
            const vendor = item.vendor_advisory;
            if (vendor) entry.append(node("details", {className: "asset-impact-metadata"}, node("summary", {text: "대조에 사용한 배포판 권고와 원천 식별"}),
                node("dl", {className: "asset-result-facts"}, fact("배포판 / 소스 패키지", `${missing(vendor.release)} / ${missing(vendor.source_package)}`),
                    fact("권고의 수정 기준 버전", missing(vendor.fixed_version), true), fact("추적기 기록 상태", missing(vendor.tracker_status)),
                    fact("권고 사본 / 기준 시각", `${missing(vendor.snapshot_id)} / ${missing(vendor.as_of)}`, true),
                    fact("원천 finding / observation", `${item.finding_id} / ${missing(observation.observation_id)}`, true),
                    fact("원천 run", item.run_id, true), fact("원천 위치", missing(observation.record_locator), true),
                    fact("원천 사본 SHA-256", item.source_sha256, true), fact("권고 출처", missing(vendor.source_url), true),
                    fact("권고 SHA-256", missing(vendor.source_sha256), true))));
            if (sourceFinding) entry.append(integratedReferenceIds(sourceFinding.reference_ids));
            panel.append(entry);
        });
        if (review.evidence.length > shown.length) panel.append(node("p", {className: "packet-note", text: `원천 대조 ${review.evidence.length}건 중 ${shown.length}건을 표시합니다. 전체 연결은 같은 자산 보고서에서 확인하세요.`}));
        if (review.evidence_gaps.length) {
            const gaps = node("ul"); review.evidence_gaps.forEach((item, index) => {
                const entry = node("li", {}, node("p", {text: item}));
                const prepare = node("button", {type: "button", className: "button button-secondary",
                    "data-asset-impact-guide": String(index), "data-guide-asset": detail.asset.id,
                    "data-guide-origin": detail.origin_filter, "data-guide-source": detail.context_sha256,
                    "data-guide-impact": review.impact_sha256, text: "이 항목으로 조사 준비"});
                prepare.disabled = !["measured", "unverified", "synthetic"].includes(detail.origin_filter);
                entry.append(prepare); gaps.append(entry);
            });
            panel.append(node("h4", {text: "현재 영향 판단에 부족한 근거"}), gaps);
            panel.append(node("p", {className: "packet-note", text: "선택 항목은 기존 조사 업무의 다음 행동 입력에만 옮길 수 있습니다. 저장·영향 판정·근거 등록은 자동으로 수행하지 않습니다. 전체 출처(all)라면 먼저 하나의 자료 범위를 선택하세요."}));
        }
        panel.append(node("details", {className: "asset-impact-metadata"}, node("summary", {text: "검토의 자산·공개 자료 연결"}),
            node("dl", {className: "asset-result-facts"}, fact("원 자산 Context SHA-256", review.source_context_sha256, true),
                fact("KEV 연결 SHA-256", review.kev_reference_sha256, true), fact("영향 검토 SHA-256", review.impact_sha256, true))));
        return panel;
    }
    function renderAssetImpactBriefingAnnotation(detail, annotation) {
        if (detail?.external_intelligence?.impact_review == null) return null;
        const value = annotation || assetImpactAnnotation(detail, detail);
        const panel = node("aside", {className: "asset-impact-briefing", "aria-label": "AI 원문과 분리된 자산 영향 검토 주석"},
            node("h4", {text: "자산 영향 검토 주석 · 원천 대조"}),
            node("p", {text: "애플리케이션이 작성한 원천 대조 주석입니다. 모델 입력·출력과 기존 AI 검토 범위에 포함되지 않습니다."}));
        if (!value) panel.append(node("p", {text: "자산 영향 검토 주석의 연결을 확인하지 못했습니다. 현재 자산 영향은 미확인으로 남깁니다."}));
        else {
            panel.append(node("p", {text: value.summary_ko}), node("p", {className: "packet-note", text: "현재 자산 영향 · 미확인 / 침해 판정·조치 승인과 별도"}));
            const questions = node("ul"); value.next_questions_ko.forEach(item => questions.append(node("li", {text: item})));
            if (value.next_questions_ko.length) panel.append(node("p", {className: "packet-note", text: "원천 대조에서 이어갈 조사 질문 · 모델 생성 아님"}), questions);
        }
        return panel;
    }
    function currentAssetImpactWorkGuide() {
        const guide = state.work.assetImpactGuide, assets = state.assets, detail = assets.detail;
        if (!guide || assets.detailLoading || assets.detailError || !detail || assets.selected !== guide.assetId ||
            assets.origin !== guide.origin || detail.asset.id !== guide.assetId || detail.origin_filter !== guide.origin ||
            detail.context_sha256 !== guide.sourceSha) return null;
        const review = assetImpactForDetail(detail);
        return review && review.impact_sha256 === guide.impactSha && review.cve_id === guide.cve &&
            review.evidence_gaps[guide.gapIndex] === guide.text ? guide : null;
    }
    function assetImpactGuideTarget() {
        const work = state.work, guide = currentAssetImpactWorkGuide();
        if (!guide || state.view !== "work" || work.saving || work.detailLoading || work.contextLoading || work.needsRefresh || !work.writable) return null;
        const row = work.detail?.work, context = row?.context || work.context?.source;
        if (!context || context.subject_type !== "asset" || context.subject_id !== guide.assetId || context.origin !== guide.origin ||
            context.source_context_sha256 !== guide.sourceSha) return null;
        if (row) return row.status !== "CLOSED" && row.source_binding_status === "CURRENT" &&
            work.selected === row.work_id && work.revision === row.revision && !work.feedbackMutations.has(row.work_id) && work.editForm ?
                {form: work.editForm, mode: "edit", id: row.work_id, revision: String(row.revision)} : null;
        return work.context?.existing_work_id === null && work.createForm ?
            {form: work.createForm, mode: "create", id: "NEW", revision: ""} : null;
    }
    function assetImpactGuideHasUnsavedInput() {
        const work = state.work;
        if (work.timeline?.dirty || work.questionsDirty || work.recordChecksDirty || work.saving || work.detailLoading || work.contextLoading || work.feedbackMutations.size || work.observationMutations.size) return true;
        const row = work.detail?.work, form = row ? work.editForm : (work.subject || work.context) ? work.createForm : null;
        if (!form) return false;
        const original = newWorkForm(row || null);
        return Object.keys(original).some(key => String(form[key] ?? "") !== String(original[key] ?? ""));
    }
    function prepareAssetImpactWorkGuide(index, assetId, origin, sourceSha, impactSha) {
        const assets = state.assets, detail = assets.detail;
        if (state.view !== "assets" || assets.detailLoading || assets.detailError || !detail ||
            !["measured", "unverified", "synthetic"].includes(origin) || assets.selected !== assetId || assets.origin !== origin ||
            detail.asset.id !== assetId || detail.origin_filter !== origin || detail.context_sha256 !== sourceSha ||
            !/^(?:0|[1-9][0-9]?)$/.test(String(index))) return;
        const review = assetImpactForDetail(detail), gapIndex = Number(index);
        if (!review || review.impact_sha256 !== impactSha || !isText(review.evidence_gaps[gapIndex], 2000)) return;
        const guide = {assetId, origin, sourceSha, impactSha, cve: review.cve_id, gapIndex, text: review.evidence_gaps[gapIndex]};
        if (state.work.assetImpactGuide && JSON.stringify(state.work.assetImpactGuide) !== JSON.stringify(guide)) {
            state.work.assetImpactGuideNotice = "이전에 선택한 안내를 유지했습니다. 조사 화면에서 안내 선택만 해제한 뒤 다른 항목을 준비하세요.";
        } else {
            state.work.assetImpactGuide = guide;
            state.work.assetImpactGuideNotice = "안내만 선택했습니다. 기존 업무 입력은 유지하며 같은 자산 업무를 명시적으로 열거나 등록한 뒤 추가하세요.";
        }
        changeView("work");
    }
    async function openAssetImpactWorkGuide() {
        const work = state.work, guide = currentAssetImpactWorkGuide();
        if (!guide || state.view !== "work") return;
        if (assetImpactGuideHasUnsavedInput()) {
            work.assetImpactGuideNotice = "미저장 업무·질문 입력을 그대로 유지했습니다. 먼저 해당 기록을 저장하거나 직접 정리한 뒤 자산 업무를 여세요.";
            renderInvestigationWork(); return;
        }
        // Reuse the existing explicit context GET. Never insert a late response into a form.
        await openWorkRegistration({subject_type: "asset", subject_id: guide.assetId, origin: guide.origin}, true);
    }
    function useAssetImpactWorkGuide(impactSha, sourceSha, index, workId, revision) {
        const work = state.work, guide = currentAssetImpactWorkGuide(), target = assetImpactGuideTarget();
        if (!guide || !target || guide.impactSha !== impactSha || guide.sourceSha !== sourceSha ||
            String(guide.gapIndex) !== String(index) || target.id !== workId || target.revision !== String(revision)) {
            work.assetImpactGuideNotice = "선택 자산·업무·주석 연결이 바뀌어 입력에 추가하지 않았습니다. 같은 자료 범위에서 다시 확인하세요.";
            renderInvestigationWork(); return;
        }
        const current = target.form.next_action;
        if (typeof current !== "string") return;
        const marker = `[자산 영향 조사 안내 ${guide.cve} / ${guide.impactSha} / ${guide.gapIndex}]`;
        if (current.includes(marker)) {
            work.assetImpactGuideNotice = "같은 안내가 이미 다음 조사 입력에 있습니다. 기존 입력을 유지했습니다.";
            renderInvestigationWork(); return;
        }
        const proposal = `${marker}\n${guide.text}\n자산 ${guide.assetId} · 출처 ${guide.origin} · 원 맥락 ${guide.sourceSha}\n앱의 조사 안내이며 영향 판정·실측 근거 등록·AI 검토·조치 승인이 아닙니다.`;
        const next = current ? `${current}\n\n${proposal}` : proposal;
        if (next.length > 1000) {
            work.assetImpactGuideNotice = "기존 입력을 유지했습니다. 안내를 더하면 1,000자 한도를 넘으므로 다음 조사 행동을 직접 정리하세요.";
            renderInvestigationWork(); return;
        }
        target.form.next_action = next;
        work.assetImpactGuideNotice = "다음 조사 입력에만 추가했습니다. 작성자·사유를 확인하고 기존 업무 저장을 눌러야 기록됩니다. 조사 결과나 영향 판정은 바뀌지 않습니다.";
        renderInvestigationWork(); byId(`iw-${target.mode}-next_action`)?.focus();
    }
    function renderAssetImpactWorkGuide() {
        const guide = state.work.assetImpactGuide;
        if (state.view !== "work" || !guide) return;
        const current = currentAssetImpactWorkGuide(), target = assetImpactGuideTarget();
        const panel = node("section", {className: "iw-section asset-impact-panel", "aria-label": "선택한 자산 영향 조사 안내"},
            node("h3", {text: "선택한 미확인 영향 항목 · 조사 안내"}),
            node("p", {text: `${guide.assetId} · ${guide.origin} · ${guide.cve}`}), node("p", {text: guide.text}),
            node("p", {className: "artifact-hash", text: `선택 원 맥락 ${guide.sourceSha} · 영향 주석 ${guide.impactSha}`}),
            node("p", {className: "iw-caption", text: "선택 당시 주석의 안내입니다. 자산 신원·현재 영향·침해·AI 채택·운영 승인과 별도이며 기존 미확인 원천 검토 조건은 유지합니다."}));
        if (state.work.assetImpactGuideNotice) panel.append(node("p", {className: "iw-notice", text: state.work.assetImpactGuideNotice}));
        if (!current) panel.append(node("p", {className: "iw-caption", text: "현재 자산·출처·맥락·영향 주석 SHA와 선택 항목이 일치하지 않습니다. 이전 안내는 보존하되 입력 추가는 차단합니다."}));
        const open = node("button", {type: "button", className: "iw-button", "data-work-action": "asset-impact-guide-open", text: "같은 자산의 등록·기존 업무 확인"});
        open.disabled = !current || state.work.saving || state.work.detailLoading || state.work.contextLoading;
        const use = node("button", {type: "button", className: "iw-button", "data-work-action": "asset-impact-guide-use",
            "data-guide-impact": guide.impactSha, "data-guide-source": guide.sourceSha, "data-guide-index": String(guide.gapIndex),
            "data-guide-work": target?.id || "", "data-guide-revision": target?.revision || "", text: "선택 항목을 다음 조사 입력에 추가"});
        use.disabled = !target;
        const clear = node("button", {type: "button", className: "iw-button", "data-work-action": "asset-impact-guide-clear", text: "안내 선택만 해제 · 업무 입력 유지"});
        panel.append(node("div", {className: "iw-actions"}, open, use, clear));
        byId("investigation-work-root").append(panel);
    }
    function integratedSourceStatus(statuses) {
        const list = node("div", {className: "asset-source-statuses"});
        const labels = {AVAILABLE: "조회 가능", UNAVAILABLE: "조회 불가", FILTERED: "선택 출처에서 제외"};
        const reasons = {PINNED_SOURCE_READ: "고정한 원천 자료를 읽었습니다.", SOURCE_NOT_CONFIGURED: "이 원천을 아직 연결하지 않았습니다.",
            ORIGIN_FILTERED: "현재 선택한 출처 범위에서 제외했습니다.", SOURCE_UNAVAILABLE_OR_CHANGED: "원천을 읽지 못했거나 고정한 자료와 달라졌습니다."};
        statuses.forEach(item => list.append(node("article", {className: "asset-source-status"},
            node("div", {className: "asset-record-heading"}, node("strong", {text: INTEGRATED_PRODUCERS[item.producer]}),
                node("span", {className: "quiet-badge", text: labels[item.status]}), integratedOriginBadge(item.origin)),
            node("p", {text: item.source_asset_id || "연결된 원천 자산 없음"}), node("p", {className: "packet-note", text: reasons[item.reason] || "원천 조회 가능 범위를 확인해 주세요."}))));
        if (!statuses.length) list.append(node("p", {className: "packet-note", text: "연결된 원천의 조회 상태를 확인하지 못했습니다."}));
        return list;
    }
    function integratedReferenceIds(ids) {
        return node("div", {className: "asset-reference-links", "aria-label": "이 결과의 근거"},
            ...(ids.length ? ids.map((id, index) => node("button", {type: "button", className: "asset-reference-button",
                "data-asset-ref": id, title: id, text: `관측 근거 ${index + 1}`})) : [node("span", {text: "연결된 근거 없음"})]));
    }
    function assetBriefingReferenceChips(values, references) {
        return node("div", {className: "briefing-citation-list", "aria-label": "문장의 실제 근거 열기"},
            ...values.map(value => node("button", {type: "button", className: "briefing-citation asset-reference-button",
                "data-asset-ref": references.get(value).source_reference_id, text: value,
                "aria-label": `${value} 인용 자료 보기`, title: references.get(value).label})));
    }
    function integratedSection(title, description, children) {
        const keys = {"SOC 사건 판정": "soc", "취약점 점검 판정": "assessment",
            "패치 대응 단계와 운영 승인": "response", "이미지별 취약점 판정 · OpenVEX": "products"};
        const panel = node("section", {className: "asset-result-section"}, node("h3", {text: title}),
            node("p", {className: "asset-section-description", text: description}),
            ...(children.length ? children : [node("p", {className: "asset-empty-result", text: "선택 출처에서 조회 가능한 결과가 없습니다. 원천 조회 상태를 확인하세요."})]));
        if (keys[title]) {
            const key = keys[title], count = state.assets.detail?.counts[ASSET_SECTIONS[key].group];
            panel.assetSectionKey = key;
            panel.setAttribute("id", `asset-section-${key}`); panel.setAttribute("data-asset-panel", key);
            panel.setAttribute("data-asset-section-panel", key); panel.setAttribute("aria-labelledby", `asset-selector-${key}`);
            if (isCount(count) && count > children.length) panel.append(node("p", {className: "packet-note",
                text: `선택 출처 ${countFormat.format(count)}건 중 원천 순서의 ${children.length}건을 표시합니다.`}),
                node("button", {type: "button", className: "button button-secondary", "data-action": "asset-record-more", text: "다음 기록 더 보기"}));
        }
        return panel;
    }
    function assetBound(detail, producer) { return detail.bindings.some(item => item.producer === producer); }
    function assetReferenceLabel(reference) {
        return {SOC_CASE_CONTEXT: "보존 사건 자료", NATIVE_ASSESSMENT_SNAPSHOT: "보존 점검 결과",
            NATIVE_PATCH_CASE_SNAPSHOT: "보존 대응 기록", OPENVEX_SNAPSHOT: "이미지별 판정 문서"}[reference.kind] || "등록 근거";
    }
    function dashboardAnalytics() {
        const historical = state.scope === "historical", current = currentInfo();
        const ready = Boolean(state.snapshot && !state.loading && !state.error);
        const known = ready && (historical || (current.connected && current.query?.withheld_count === 0));
        return {scope: state.scope, known, casesKnown: historical && known,
            alerts: known ? historical ? state.snapshot.alerts : current.alerts : [],
            cases: historical && known ? state.snapshot.cases : [], status: current.status,
            queryStart: historical ? state.snapshot?.historical?.window_start || null : current.query?.start || null,
            queryEnd: historical ? state.snapshot?.historical?.window_end || null : current.query?.end || null,
            withheldCount: !historical && Number.isSafeInteger(current.query?.withheld_count) ? current.query.withheld_count : null};
    }
    let operationsFilter = "ALL", operationsAuto = true, operationsRefreshTimer = null;
    const operationsVisible = () => state.view === "overview" && operationsAuto && document.visibilityState !== "hidden";
    function cancelOperationsRefresh() {
        clearTimeout(operationsRefreshTimer); operationsRefreshTimer = null;
    }
    function scheduleOperationsRefresh() {
        cancelOperationsRefresh();
        if (operationsVisible()) operationsRefreshTimer = setTimeout(() => {
            operationsRefreshTimer = null; void loadCollectionLogs();
        }, 30000);
    }
    function enterOperationsDashboard() {
        renderOperationsDashboard();
        if (!operationsVisible() || state.collectionLogs.loading) return;
        if (state.collectionLogs.data && !state.collectionLogs.expired &&
            state.collectionLogs.expiryDeadline > performance.now() + 30000) scheduleOperationsRefresh();
        else void loadCollectionLogs();
    }
    function renderOperationsDashboard() {
        if (!globalThis.AegisOperations || state.view !== "overview") return;
        globalThis.AegisOperations.render(byId("operations-overview"), {
            collection: state.collectionLogs, work: state.work, filter: operationsFilter, automatic: operationsAuto
        });
    }
    function renderPersonalWorkspace() {
        const target = byId("personal-workbench"); if (!target) return;
        if (!globalThis.AegisWorkspace) {
            target.replaceChildren(node("p", {className: "panel-placeholder", text: "작업대 구성을 불러오지 못했습니다. 새로고침으로 다시 확인하세요."})); return;
        }
        const workspace = state.workspace;
        globalThis.AegisWorkspace.renderWorkbench(target, {overview: workspace.overview, snapshot: state.snapshot,
            briefings: workspace.briefings, loading: workspace.loading, error: workspace.error,
            aiLoading: workspace.aiLoading, aiChecked: workspace.aiChecked, aiTotal: workspace.aiTotal,
            currentLabel: currentStatusLabel(currentInfo()), analytics: dashboardAnalytics(), search: workspace.search});
    }
    async function loadPersonalWorkspace() {
        const workspace = state.workspace;
        workspace.controller?.abort(); const controller = new AbortController(), epoch = ++workspace.epoch;
        workspace.controller = controller; workspace.loading = true; workspace.aiLoading = false;
        workspace.overview = null; workspace.briefings = []; workspace.error = null; workspace.aiChecked = null; workspace.aiTotal = null;
        renderPersonalWorkspace();
        try {
            const overview = validateIntegratedAssets(await fetchIntegratedAssetJSON(null, "all", "", "GET", controller), "all");
            if (epoch !== workspace.epoch || controller.signal.aborted) return;
            workspace.overview = overview; workspace.loading = false;
            const candidates = overview.assets.filter(item => item.source_status.some(source => source.origin === HISTORY && source.status === "AVAILABLE"));
            workspace.aiTotal = candidates.length; workspace.aiChecked = 0; workspace.aiLoading = candidates.length > 0; renderPersonalWorkspace();
            const rows = await Promise.all(candidates.slice(0, 6).map(async item => {
                try {
                    const detail = validateIntegratedAsset(await fetchIntegratedAssetJSON(item.id, "measured", "", "GET", controller), item.id, "measured");
                    const envelope = detail.ai_briefing || await fetchIntegratedAssetJSON(item.id, "measured", "/ai-briefing", "GET", controller);
                    const value = validateAssetBriefingEnvelope(envelope, detail, "measured");
                    return {asset_id: item.id, context_sha256: detail.context_sha256,
                        status: value.failed || ["generating", "unavailable"].includes(value.status) ? "UNAVAILABLE" : value.draft?.review_status || "NO_DRAFT",
                        generation_available: value.generationAvailable};
                } catch { return {asset_id: item.id, status: "UNAVAILABLE"}; }
            }));
            if (epoch !== workspace.epoch || controller.signal.aborted) return;
            workspace.briefings = rows;
            workspace.aiChecked = rows.filter(row => row.status !== "UNAVAILABLE").length;
        } catch (error) {
            if (epoch !== workspace.epoch || controller.signal.aborted && controller.signal.reason !== "timeout") return;
            workspace.error = error instanceof ViewError ? error.message : "등록 자료의 작업 목록을 확인하지 못했습니다.";
        } finally {
            if (epoch === workspace.epoch) { workspace.loading = false; workspace.aiLoading = false; renderPersonalWorkspace(); }
        }
    }
    async function openWorkspaceAsset(assetId, origin, openAI = false) {
        const workSource = state.view === "work" ? state.work.detail?.work?.context || state.work.context?.source : null;
        const admittedWorkSource = workSource?.subject_type === "asset" &&
            workSource.subject_id === assetId && workSource.origin === origin;
        const observationAsset = state.view === "work" && workSource?.subject_type === "observation" &&
            workObservationCurrent(state.work.selected, state.work.observationEpoch) && state.work.observationIntel?.data?.assets.some(asset =>
                asset.asset_id === assetId && {HISTORICAL_MEASURED: "measured", NOT_VERIFIED: "unverified", SYNTHETIC: "synthetic", MIXED: "all"}[asset.origin] === origin);
        if (!integratedId(assetId) || !Object.hasOwn(INTEGRATED_FILTERS, origin) ||
            (!state.workspace.overview?.assets.some(item => item.id === assetId) && !admittedWorkSource && !observationAsset)) return;
        changeView("assets"); state.assets.selected = null;
        const loading = loadIntegratedAssets(origin), epoch = state.assets.epoch;
        await loading;
        if (state.view === "assets" && state.assets.origin === origin && state.assets.epoch === epoch) {
            const detailRequest = loadIntegratedAsset(assetId, true), detailEpoch = state.assets.detailEpoch;
            await detailRequest;
            if (openAI && origin === "measured" && state.view === "assets" && state.assets.origin === origin &&
                    state.assets.epoch === epoch && state.assets.detailEpoch === detailEpoch &&
                    state.assets.selected === assetId && state.assets.detail?.asset.id === assetId) {
                state.assets.aiOpen = true;
                renderIntegratedAssetDetail();
                byId("asset-ai-disclosure")?.focus();
            }
        }
    }
    function updateDashboardSearch(input, composing = false) {
        state.workspace.search = input.value.slice(0, 200);
        if (composing) return;
        const focused = document.activeElement === input, start = input.selectionStart, end = input.selectionEnd;
        renderPersonalWorkspace();
        const replacement = byId("enterprise-dashboard-search");
        if (focused && replacement) {
            replacement.focus({preventScroll: true});
            if (start !== null && end !== null) replacement.setSelectionRange?.(start, end);
        }
    }
    function selectAssetSection(section) {
        const assets = state.assets, detail = assets.detail, definition = ASSET_SECTIONS[section];
        if (state.view !== "assets" || !definition || !detail || detail.asset.id !== assets.selected ||
            detail.origin_filter !== assets.origin || !assetBound(detail, definition.producer)) return false;
        assets.section = section; assets.rowLimit = 12;
        if (assets.referenceId && !detail.references.some(item => item.id === assets.referenceId && item.producer === definition.producer)) assets.referenceId = null;
        renderIntegratedAssetDetail(); return true;
    }
    function selectAssetReference(referenceId) {
        const assets = state.assets, detail = assets.detail;
        if (state.view !== "assets" || !detail || detail.asset.id !== assets.selected || detail.origin_filter !== assets.origin) return false;
        const reference = detail.references.find(item => item.id === referenceId);
        if (!reference || !assetBound(detail, reference.producer)) return false;
        assets.referenceId = referenceId;
        if (ASSET_SECTIONS[assets.section]?.producer !== reference.producer ||
            !detail[ASSET_SECTIONS[assets.section].group].some(row => row.reference_ids.includes(reference.id)))
            assets.section = Object.keys(ASSET_SECTIONS).find(key => ASSET_SECTIONS[key].producer === reference.producer &&
                detail[ASSET_SECTIONS[key].group].some(row => row.reference_ids.includes(reference.id))) ||
                Object.keys(ASSET_SECTIONS).find(key => ASSET_SECTIONS[key].producer === reference.producer);
        renderIntegratedAssetDetail(); byId("asset-inspector-title")?.focus(); return true;
    }
    function renderAssetEvidenceInspector() {
        const target = byId("asset-evidence-inspector"); if (!target) return;
        const assets = state.assets, detail = assets.detail;
        target.replaceChildren(node("div", {className: "asset-inspector-heading"},
            node("span", {className: "asset-inspector-kicker", text: "선택 근거"}),
            node("h2", {id: "asset-inspector-title", tabindex: "-1", text: "기록의 출처를 펼쳐보세요"})));
        if (!detail || assets.detailLoading || detail.asset.id !== assets.selected || detail.origin_filter !== assets.origin) {
            target.append(node("p", {className: "asset-inspector-empty", text: "자산과 결과를 선택하면 같은 자료의 근거를 이곳에서 확인합니다."})); return;
        }
        const reference = detail.references.find(item => item.id === assets.referenceId && assetBound(detail, item.producer));
        const binding = detail.bindings.find(item => item.producer === ASSET_SECTIONS[assets.section]?.producer);
        if (reference) textAt("asset-inspector-title", `${INTEGRATED_PRODUCERS[reference.producer]} · ${assetReferenceLabel(reference)}`);
        if (reference) target.append(node("article", {className: "asset-inspector-content"},
            integratedOriginBadge(reference.origin), node("h3", {text: `${INTEGRATED_PRODUCERS[reference.producer]} · ${assetReferenceLabel(reference)}`}),
            node("p", {text: reference.text}), node("details", {}, node("summary", {text: "근거 식별값·SHA-256"}),
                node("p", {className: "artifact-hash", text: reference.kind}),
                node("p", {className: "artifact-hash", text: reference.id}), node("p", {className: "artifact-hash", text: reference.sha256}))));
        else target.append(node("p", {className: "asset-inspector-empty", text: "결과 옆의 관측 근거나 AI 질문의 인용을 누르면 실제 발췌가 열립니다."}));
        if (binding) target.append(node("details", {className: "asset-inspector-binding"}, node("summary", {text: "이 원천의 자산 연결 근거"}),
            integratedOriginBadge(binding.origin), node("p", {text: binding.mapping_basis}),
            node("p", {className: "artifact-hash", text: binding.source_asset_id}),
            node("p", {className: "artifact-hash", text: binding.evidence_sha256 || "연결 근거 해시 미확인"})));
        target.append(node("section", {className: "asset-inspector-index"}, node("h3", {text: "이 자산의 근거 목록"}), node("div", {className: "asset-inspector-list"},
            ...detail.references.filter(item => assetBound(detail, item.producer)).map((item, index) =>
                node("button", {type: "button", className: `asset-reference-button${reference?.id === item.id ? " is-selected" : ""}`,
                    "data-asset-ref": item.id, "aria-pressed": String(reference?.id === item.id),
                    text: `${index + 1}. ${INTEGRATED_PRODUCERS[item.producer]} · ${assetReferenceLabel(item)}`})))));
        target.append(node("p", {className: "packet-note", text: "보존 기록은 현재 배포나 침해 성공의 증명이 아닙니다. 근거 열기와 실증 PASS는 구분합니다."}));
    }
    function installAssetWorkspaceLayout(target, records, detail) {
        const assets = state.assets, parts = Array.from(records.children);
        const panels = parts.filter(part => part.assetSectionKey);
        const available = Object.keys(ASSET_SECTIONS).filter(key => assetBound(detail, ASSET_SECTIONS[key].producer));
        if (!available.includes(assets.section)) assets.section = available.find(key => detail.counts[ASSET_SECTIONS[key].group] > 0) || available[0] || null;
        const hero = node("header", {className: "asset-investigation-hero"}, parts[0],
            node("p", {className: "asset-investigation-lead", text: "탐지에서 판정까지, 같은 자산의 기록을 따라갑니다."}),
            node("p", {className: "asset-authority-note", text: `${INTEGRATED_FILTERS[assets.origin]} 자료 · 현재 가동 상태와 별도. SOC·취약점 판정, 대응 단계, 운영 승인은 각각 원천 기록입니다.`}));
        const sourceMap = node("div", {className: "asset-source-map", "aria-label": "명시적으로 등록된 원천 연결"});
        for (const [producer, section] of [["soc", "soc"], ["assessment", "assessment"], ["patch", "response"]]) {
            const bound = assetBound(detail, producer), selected = ASSET_SECTIONS[assets.section]?.producer === producer;
            const status = detail.source_status.find(item => item.producer === producer);
            const button = node("button", {type: "button", className: `button asset-source-node${selected ? " is-selected" : ""}${bound ? " is-bound" : " is-unbound"}`,
                "data-asset-section": section, "aria-pressed": String(selected)}, node("span", {className: "asset-connection-mark", "aria-hidden": "true"}),
                node("strong", {text: INTEGRATED_PRODUCERS[producer]}),
                node("small", {text: !bound ? "등록 연결 없음" : status?.status === "AVAILABLE" ? "등록 자료 조회 가능" : status?.status === "FILTERED" ? "선택 출처에서 제외" : "원천 조회 미확인"}),
                ...(bound && status ? [integratedOriginBadge(status.origin)] : []));
            button.disabled = !bound; sourceMap.append(button);
        }
        const tabs = node("div", {className: "asset-section-tabs", role: "group", "aria-label": "표시할 원천 자료 종류"});
        for (const key of available) tabs.append(node("button", {type: "button", id: `asset-selector-${key}`, className: `button${assets.section === key ? " is-selected" : ""}`,
            "data-asset-section": key, "aria-controls": `asset-section-${key}`, "aria-pressed": String(assets.section === key),
            text: `${ASSET_SECTIONS[key].title} ${countFormat.format(detail.counts[ASSET_SECTIONS[key].group])}`}));
        target.append(hero, sourceMap);
        const runtimePanel = renderAssetRuntimeObservation(detail.external_intelligence?.asset_runtime_observation, detail.asset.id,
            detail.external_intelligence?.asset_runtime_registry_context_sha256);
        if (runtimePanel) target.append(runtimePanel);
        const impactPanel = renderAssetImpact(detail); if (impactPanel) target.append(impactPanel);
        const evidenceComparison = renderAssetEvidenceComparison(detail); if (evidenceComparison) target.append(evidenceComparison);
        target.append(renderAssetKev(detail), node("p", {className: "asset-authority-note", text: "자료 종류 선택은 화면만 좁힙니다. AI 브리핑·보고서는 선택 자산과 출처 전체의 문맥을 유지합니다."}), tabs);
        panels.forEach(panel => { panel.hidden = panel.assetSectionKey !== assets.section; target.append(panel); });
        const briefing = parts.find(part => part.assetBriefingPanel), report = parts.find(part => part.assetReportPanel);
        if (briefing) {
            const draft = assets.briefing?.data?.draft;
            const label = {NOT_REVIEWED: "로컬 검토 전", ACCEPTED: "로컬 검토 채택", REJECTED: "로컬 검토 기각"}[draft?.review_status] || "브리핑 상태 확인";
            if (draft) target.append(node("aside", {className: "asset-ai-preview"}, node("span", {className: "quiet-badge", text: label}),
                node("h3", {text: "관측 정리와 다음 조사 질문"}), node("p", {text: draft.briefing.summary}),
                node("button", {type: "button", className: "button button-primary", "data-action": "asset-ai-open", text: "AI 질문·로컬 검토 열기"})));
            const disclosure = node("details", {id: "asset-ai-disclosure", className: "asset-ai-disclosure", tabindex: "-1"},
                node("summary", {text: `AI 조사 질문·로컬 검토 · ${label}`}), briefing);
            disclosure.open = assets.aiOpen || assets.briefing?.loading === true || assets.mutations.has(`${assets.origin}:${assets.selected}`);
            target.append(disclosure);
        }
        if (report) target.append(report);
        target.append(node("details", {className: "asset-advanced"}, node("summary", {text: "연결 근거·조회 상태·전체 참조 자세히"}),
            ...parts.filter((part, index) => index > 0 && !part.assetSectionKey && !part.assetBriefingPanel && !part.assetReportPanel)));
        renderAssetEvidenceInspector();
    }
    function renderIntegratedAssets() {
        const assets = state.assets, list = byId("integrated-asset-list");
        byId("asset-origin-filter").value = assets.origin;
        list.setAttribute("aria-busy", String(assets.loading)); list.replaceChildren();
        if (assets.loading) list.append(node("p", {className: "panel-placeholder", text: "등록 자산과 원천 조회 상태를 읽고 있습니다."}));
        else if (assets.error) list.append(node("div", {className: "asset-read-error", role: "alert"}, node("p", {text: assets.error}),
            node("button", {type: "button", className: "button button-secondary", "data-action": "asset-reload", text: "등록 자산 다시 조회"})));
        else if (!assets.overview) list.append(node("p", {className: "panel-placeholder", text: "등록 자산 자료를 아직 조회하지 않았습니다."}));
        else {
            assets.overview.assets.forEach(item => {
                const selected = assets.selected === item.id, filtered = item.source_status.some(source => source.status === "FILTERED");
                const kind = {VM: "가상머신", CONTAINER_TARGET: "컨테이너", ASSESSMENT_TARGET: "점검 대상"}[item.kind] || "등록 대상";
                const unread = !item.source_status.length || item.source_status.some(source => source.status === "UNAVAILABLE");
                const recordSummary = unread ? "결과 건수 미확인 · 출처 조회 상태 확인" : filtered ? "선택한 출처에서 제외된 자료" :
                    `선택 범위 · SOC ${item.counts.soc_cases} / 점검 ${item.counts.vulnerability_findings} / 대응 ${item.counts.response_cases}`;
                const card = node("article", {className: `integrated-asset-card asset-film-card${selected ? " is-selected" : ""}`},
                    node("button", {type: "button", className: "asset-film-action", "data-integrated-asset-id": item.id,
                        "aria-pressed": String(selected), "aria-controls": "integrated-asset-detail"},
                        node("span", {className: "asset-film-head"}, node("strong", {text: item.label}), integratedOriginBadge(item.origin)),
                        node("span", {className: "asset-film-meta", text: `${kind} · ${recordSummary}`}),
                        node("span", {className: "asset-film-hint", text: selected ? "이 파일을 보고 있습니다" : "파일 펼치기"})));
                list.append(card);
            });
            if (!assets.overview.assets.length) list.append(node("p", {className: "panel-placeholder", text: "등록된 자산이 없습니다. 원천 결과를 자산으로 자동 등록하지 않습니다."}));
        }
        renderIntegratedAssetDetail();
    }
    function renderIntegratedAssetDetail() {
        const assets = state.assets, target = byId("integrated-asset-detail");
        target.setAttribute("aria-busy", String(assets.detailLoading)); target.replaceChildren(); renderAssetEvidenceInspector();
        if (assets.detailLoading) { target.append(node("div", {className: "loading-label", text: "선택 자산의 결과와 연결 근거를 읽고 있습니다."})); return; }
        if (assets.detailError) { target.append(emptyState("선택 자산을 확인하지 못했습니다.", assets.detailError),
            node("button", {type: "button", className: "button button-secondary asset-detail-retry", "data-action": "asset-detail-reload", text: "선택 자산 다시 조회"})); return; }
        const detail = assets.detail;
        if (!detail || detail.asset.id !== assets.selected || detail.origin_filter !== assets.origin) {
            target.append(emptyState("등록 자산을 선택하세요.", "연결 근거와 각 원천의 조회 가능 범위를 확인합니다.")); return;
        }
        const registration = node("div", {className: "iw-source-registration"});
        if (["measured", "unverified", "synthetic"].includes(assets.origin)) registration.append(node("button", {type: "button", className: "button button-secondary", "data-work-register-asset": detail.asset.id, "data-work-origin": assets.origin, text: "조사 업무로 등록"}));
        else registration.append(node("p", {className: "packet-note", text: "조사 업무를 등록하려면 보존 실측·미확인·합성 중 하나의 자료 범위를 선택하세요."}));
        target.append(registration);
        const records = node("div");
        records.append(node("div", {className: "section-heading asset-record-heading"}, node("div", {}, node("h2", {id: "integrated-asset-title", tabindex: "-1", text: detail.asset.label}),
            node("p", {text: `${detail.asset.id} · ${detail.asset.kind}`})), integratedOriginBadge(detail.origin)),
            node("p", {className: "asset-boundary-note", text: detail.asset.registration_basis}),
            integratedSection("자산 연결 근거", "원천 자산 ID와 명시적으로 등록한 연결만 사용합니다.", detail.bindings.map(item =>
                node("article", {className: "asset-result-card"}, node("div", {className: "asset-record-heading"},
                    node("h4", {text: `${INTEGRATED_PRODUCERS[item.producer]} · ${item.source_asset_id}`}), integratedOriginBadge(item.origin)),
                    node("p", {text: item.mapping_basis}), node("p", {className: "artifact-hash", text: `연결 근거 SHA-256 · ${item.evidence_sha256 || "미확인"}`})))),
            integratedSection("원천 조회 가능 범위", "조회 불가와 출처 필터 제외는 결과가 없다는 판정과 다릅니다.", [integratedSourceStatus(detail.source_status)]),
            integratedSection("SOC 사건 판정", "실제 등록 사건 ID로 원래 조사 작업대를 엽니다. 취약점의 존재만으로 침해를 확정하지 않습니다.", detail.soc_cases.slice(0, assets.rowLimit || 12).map(item => {
                const card = node("article", {className: "asset-result-card"}, node("div", {className: "asset-record-heading"},
                    node("h4", {text: item.title}), integratedOriginBadge(item.origin)),
                    node("dl", {className: "asset-result-facts"}, fact("실제 SOC 사건 ID", item.case_id, true),
                        fact("SOC 사건 판정", item.incident_verdict || "미확인"), fact("탐지 분류 판정", item.classification_verdict || "미확인"),
                        fact("관측 시각", formattedTime(item.observed_at))), integratedReferenceIds(item.reference_ids));
                const available = item.origin === HISTORY && state.snapshot?.cases.some(value => value.id === item.case_id && value.origin === HISTORY);
                if (available) card.append(node("button", {type: "button", className: "button button-secondary", "data-integrated-case-id": item.case_id, text: "원래 SOC 사건 조사 열기"}));
                else card.append(node("p", {className: "packet-note", text: "현재 보존 사건 목록에서 같은 ID의 실측 조사 경로를 확인하지 못했습니다."}));
                return card;
            })),
            integratedSection("취약점 점검 판정", "점검 도구의 판정·수동 검토·규칙 버전을 원천별로 구분합니다.", detail.vulnerability_findings.slice(0, assets.rowLimit || 12).map(item =>
                node("article", {className: "asset-result-card"}, node("div", {className: "asset-record-heading"}, node("h4", {text: item.vulnerability_id || "취약점 ID 미확인"}),
                    integratedOriginBadge(item.origin)), node("dl", {className: "asset-result-facts"}, fact("원천", INTEGRATED_PRODUCERS[item.producer]),
                    fact("결과 ID", item.finding_id || "미확인", true), fact("점검 위치", item.location || "미확인"), fact("원천 심각도", item.severity || "미확인"),
                    fact("취약점 판정", item.vulnerability_verdict || "미확인"), fact("수동 검토 판정", item.manual_verdict || "미확인"), fact("규칙 버전", item.rule_version || "미확인")),
                    node("p", {text: item.reason || "원천 판정 사유 미확인"}), integratedReferenceIds(item.reference_ids)))),
            integratedSection("패치 대응 단계와 운영 승인", "패치 단계·취약점 판정·원천 운영 승인 기록을 각각 표시합니다. AI 브리핑 채택은 패치 운영 승인이 아닙니다.", detail.response_cases.slice(0, assets.rowLimit || 12).map(item =>
                node("article", {className: "asset-result-card"}, node("div", {className: "asset-record-heading"}, node("h4", {text: item.package || "패키지 미확인"}), integratedOriginBadge(item.origin)),
                    node("dl", {className: "asset-result-facts"}, fact("대응 사건 ID", item.case_id || "미확인", true), fact("보존 실행 이미지의 구성 버전", item.installed_version || "미확인"),
                        fact("보존 실행 이미지 SHA-256", item.recorded_active_product_sha256 || "미확인", true),
                        fact("이전 영향 판정의 일치 버전 · 설치 증거 아님", item.matched_versions?.map(value => `${value.package} ${value.version}`).join(" · ") || "별도 기록 없음"),
                        fact("취약점 ID", item.vulnerability_ids.join(" · ") || "미확인"), fact("원천 취약점 판정", item.vulnerability_verdict || "미확인"),
                        fact("패치 대응 단계", item.response_phase || "미확인"), fact("패치 운영 승인 · 원천 기록", item.approval_status || "미확인")), integratedReferenceIds(item.reference_ids)))),
            integratedSection("이미지별 취약점 판정 · OpenVEX", "명시한 이미지 해시에 대한 원천 판정입니다. 후보 이미지의 판정을 자산의 배포 완료나 해결 상태로 해석하지 않습니다.", detail.product_assessments.slice(0, assets.rowLimit || 12).map(item =>
                node("article", {className: "asset-result-card"}, node("div", {className: "asset-record-heading"}, node("h4", {text: item.vulnerability_id}), integratedOriginBadge(item.origin)),
                    node("dl", {className: "asset-result-facts"}, fact("이미지 SHA-256", item.product_sha256, true), fact("이미지의 취약점 판정 · 원천 기록", item.vulnerability_verdict)), integratedReferenceIds(item.reference_ids)))),
            integratedSection("출처와 근거", "기본 화면은 정제된 발췌와 해시만 표시합니다. 각 근거의 출처를 개별 확인하세요.", detail.references.map(item =>
                node("article", {className: "asset-result-card"}, node("div", {className: "asset-record-heading"}, node("h4", {text: item.id}), integratedOriginBadge(item.origin)),
                    node("p", {className: "packet-note", text: `${INTEGRATED_PRODUCERS[item.producer]} · ${item.kind}`}), node("p", {text: item.text}),
                    node("p", {className: "artifact-hash", text: `SHA-256 ${item.sha256}`})))));
        const briefing = node("section", {id: "integrated-asset-briefing", className: "asset-result-section asset-briefing", "aria-label": "자산 AI 조사 브리핑과 로컬 검토"});
        briefing.assetBriefingPanel = true;
        records.append(briefing); renderIntegratedAssetBriefing(briefing);
        const report = node("section", {className: "asset-result-section asset-report"}, node("h3", {text: "선택 자산의 통합 보고서"}),
            node("p", {className: "asset-section-description", text: `${INTEGRATED_FILTERS[assets.origin]} · 원천 판정·모델 원문·별도 검토 의견을 같은 자산과 입력 근거에 연결합니다.`}));
        const controls = node("div", {className: "ai-draft-toolbar"});
        const download = node("button", {type: "button", className: "button button-secondary", "data-action": "asset-report-download", text: "통합 보고서 내려받기"});
        download.disabled = !assets.report || assets.reportLoading || assets.briefing?.loading === true || assets.mutations.has(`${assets.origin}:${assets.selected}`);
        const reload = node("button", {type: "button", className: "button button-secondary", "data-action": "asset-report-load", text: "같은 자산 보고서 조회"});
        reload.disabled = assets.reportLoading || assets.briefing?.loading === true || assets.mutations.has(`${assets.origin}:${assets.selected}`);
        controls.append(download, reload); report.append(controls);
        if (assets.reportLoading) report.append(node("p", {role: "status", text: "선택 자산의 보고서를 읽고 있습니다."}));
        if (assets.reportError) report.append(node("p", {className: "ai-draft-error", role: "alert", text: assets.reportError}));
        if (assets.report) report.append(node("details", {}, node("summary", {text: "보고서 원문 보기"}), node("pre", {id: "integrated-asset-report-markdown", text: assets.report})));
        else report.append(node("p", {className: "packet-note", text: "현재 브리핑·검토와 연결된 보고서를 다시 조회해 주세요."}));
        report.assetReportPanel = true; records.append(report);
        installAssetWorkspaceLayout(target, records, detail);
    }
    function assetReviewField(label, name, kind, maximum, required, value) {
        const id = `asset-review-${name}`, control = node(kind, {id, name, "data-asset-briefing-field": name, maxlength: maximum});
        control.value = value; control.required = required;
        if (kind === "textarea") control.setAttribute("rows", name === "reason" ? "3" : "4"); else control.setAttribute("type", "text");
        return node("div", {className: "ai-review-field"}, node("label", {for: id, text: label}), control);
    }
    function renderIntegratedAssetBriefing(target = byId("integrated-asset-briefing")) {
        if (!target || !state.assets.detail) return;
        const assets = state.assets, view = assets.briefing, key = `${assets.origin}:${assets.selected}`;
        const pending = assets.mutations.has(key), busy = pending || view?.loading === true || view?.data?.status === "generating";
        const sourceSelection = view?.data?.draft?.model_info?.summary_mode === "SOURCE_FACT_SELECTION";
        target.setAttribute("aria-busy", String(busy));
        target.replaceChildren(node("h3", {text: "자산 AI 조사 브리핑"}), node("p", {className: "asset-section-description", text: sourceSelection ?
            "관측 요약·범위 설명: 실측값에서 정리한 문장 중 모델 선택 · 조사 질문: 모델 작성. 원천 취약점 판정·SOC 사건 판정·패치 운영 승인과 별도로 보존합니다." :
            "실측 근거로 조사 요약과 다음 질문을 작성합니다. 원천 취약점 판정·SOC 사건 판정·패치 운영 승인과 별도로 보존합니다."}));
        target.append(renderAssetKevBriefingAnnotation(assets.detail, view?.data?.referenceAnnotation));
        const impactAnnotation = renderAssetImpactBriefingAnnotation(assets.detail, view?.data?.impactAnnotation);
        if (impactAnnotation) target.append(impactAnnotation);
        const securityNote = dispatchInspectionPanel(view?.securityInspection ?? view?.data?.securityInspection, view?.data?.securityInspectionError);
        if (securityNote) target.append(securityNote);
        const inspectionHistory = inspectionHistoryPanel(view?.data);
        if (inspectionHistory) target.append(inspectionHistory);
        if (assets.origin !== "measured") { target.append(node("p", {className: "ai-review-unavailable", text: "이 출처 범위는 읽기 전용입니다. 합성·미확인 자료로 모델 생성이나 검토 저장을 요청하지 않습니다."})); return; }
        const toolbar = node("div", {className: "ai-draft-toolbar"}), generate = node("button", {type: "button", className: "button button-primary", "data-action": "asset-briefing-generate", text: busy ? "브리핑 처리 중" : "자산 AI 조사 브리핑 생성"});
        generate.disabled = busy || view?.data?.generationAvailable !== true;
        const reload = node("button", {type: "button", className: "button button-secondary", "data-action": "asset-briefing-load", text: "저장 브리핑·상태 조회"});
        reload.disabled = pending || view?.loading === true;
        toolbar.append(generate, reload, node("p", {className: "packet-note", text: "생성 버튼을 누를 때만 모델을 호출합니다. 조회·검토는 재생성하지 않으며 요청을 자동으로 반복하지 않습니다."})); target.append(toolbar);
        const status = node("div", {id: "asset-briefing-status", className: "briefing-status", role: "status", "aria-live": "polite", tabindex: "-1"});
        if (view?.loading) status.append(node("p", {text: "저장된 자산 브리핑과 검토 상태를 읽고 있습니다."}));
        if (view?.notice) status.append(node("p", {className: pending ? "briefing-generation-note" : "", text: view.notice}));
        if (view?.error) status.append(node("p", {className: "ai-draft-error", text: view.error}));
        if (view?.data?.failed) status.append(node("p", {className: "ai-draft-error", text: "최근 생성 결과를 확인하지 못했습니다. 이전 초안이 있다면 새 성공 결과로 승격하지 않습니다."}));
        if (view?.data?.status === "generating" && !pending) status.append(node("p", {text: "서버에서 브리핑을 처리 중입니다. 저장 브리핑·상태 조회로 확인해 주세요."}));
        target.append(status);
        if (!view?.data?.draft) { target.append(node("p", {className: "packet-note", text: view?.data?.generationAvailable ? "아직 저장된 자산 브리핑이 없습니다." : "검증된 실측 근거와 승인 모델 연결이 확인되면 명시적으로 생성할 수 있습니다."})); return; }
        const {draft, review, references, writable} = view.data;
        const masking = inputMaskingPanel(draft.model_info); if (masking) target.append(masking);
        const performance = nativePerformancePanel(draft.model_info); if (performance) target.append(performance);
        const labels = {NOT_REVIEWED: "검토 전", ACCEPTED: "채택 · LOCAL_SELF_REPORTED", REJECTED: "기각 · LOCAL_SELF_REPORTED"};
        target.append(node("div", {className: "asset-record-heading"}, node("h4", {text: sourceSelection ? "근거에서 선택한 관측 요약 · 원문" : "모델이 작성한 조사 요약 · 원문"}), node("span", {className: "asset-origin-badge is-unverified", text: labels[draft.review_status]})),
            node("p", {className: "briefing-summary", text: draft.briefing.summary}), assetBriefingReferenceChips(draft.briefing.summary_refs, references),
            node("p", {className: "packet-note", text: "인용이 있다는 사실만으로 판단이 옳다고 확정하지 않습니다. 브리핑 채택은 패치 운영 승인이 아닙니다."}), node("h4", {className: "briefing-unknowns", text: "다음 조사 질문"}));
        const questions = node("ol", {className: "briefing-questions"});
        draft.briefing.questions.forEach(item => questions.append(node("li", {className: "briefing-question"}, node("strong", {text: item.question}), node("p", {text: item.reason}), assetBriefingReferenceChips(item.evidence_refs, references))));
        target.append(questions, aiTextList("아직 확인하지 못한 내용", draft.briefing.unknowns));
        const cards = node("div", {className: "briefing-reference-grid"});
        draft.references.forEach(item => cards.append(node("article", {className: "briefing-reference"}, node("h5", {text: `${item.id} · ${INTEGRATED_PRODUCERS[item.producer]}`}),
            integratedOriginBadge(item.origin), node("p", {text: item.text}), node("p", {className: "artifact-hash", text: `원천 참조 ${item.source_reference_id}`}),
            node("details", {}, node("summary", {text: "근거 해시 확인"}), node("p", {className: "artifact-hash", text: `SHA-256 ${item.sha256} · ${item.hash_scope}`})))));
        target.append(node("details", {className: "asset-advanced"}, node("summary", {text: "AI가 사용한 전체 근거 목록"}), cards), node("details", {className: "ai-draft-metadata"}, node("summary", {text: "모델·입력·초안 연결"}), node("dl", {className: "asset-result-facts"},
            fact("생성 당시 승인 모델", draft.model_info.model_name, true), fact("자산 맥락 SHA-256", draft.context_sha256, true),
            fact("입력 SHA-256", draft.input_sha256, true), fact("원 초안 SHA-256", draft.draft_sha256, true), fact("모델 실행 근거", draft.runtime_identity.proof_sha256, true))));
        if (review) {
            const record = node("article", {className: "ai-review-record"}, node("h4", {text: "브리핑 로컬 검토 기록"}),
                node("p", {text: `${labels[draft.review_status]} · ${review.reviewer} · ${formattedTime(review.recorded_at_utc)} KST`}), node("p", {text: review.reason}));
            if (review.corrected_summary) record.append(node("h4", {text: "검토자의 수정 요약 · 별도 의견"}), node("p", {text: review.corrected_summary}));
            record.append(node("p", {className: "packet-note", text: "LOCAL_SELF_REPORTED는 직접 입력한 로컬 표시명이며 인증된 사용자 신원 증명이 아닙니다. 원 모델 문장과 패치 운영 승인 기록은 별도로 유지합니다."})); target.append(record);
        }
        if (!writable) { target.append(node("p", {className: "ai-review-unavailable", text: "검토 저장 경로가 연결되지 않아 읽기 전용입니다."})); return; }
        const form = node("form", {id: "asset-briefing-review-form", className: "ai-review-form"}), fields = node("fieldset"); fields.disabled = busy;
        const decision = node("select", {id: "asset-review-decision", name: "decision", "data-asset-briefing-field": "decision"}); decision.required = true;
        for (const [value, label] of [["", "검토 결과 선택"], ["ACCEPT", "브리핑 채택"], ["REJECT", "브리핑 기각"]]) decision.append(node("option", {value, text: label})); decision.value = view.form.decision;
        fields.append(node("legend", {text: "AI 브리핑 검토 · 패치 운영 승인과 별도"}), node("div", {className: "ai-review-controls"},
            node("div", {className: "ai-review-field"}, node("label", {for: "asset-review-decision", text: "브리핑 검토 결과"}), decision),
            assetReviewField("검토자 표시명 · 직접 입력", "reviewer", "input", 80, true, view.form.reviewer)),
            assetReviewField("검토 사유", "reason", "textarea", 2000, true, view.form.reason), assetReviewField("수정 요약 · 별도 의견, 선택", "corrected_summary", "textarea", 1000, false, view.form.corrected_summary),
            node("p", {className: "packet-note", text: "LOCAL_SELF_REPORTED는 직접 입력한 로컬 표시명입니다. 비밀번호·토큰·원문 payload는 입력하지 마세요. 이 검토는 원천 판정·패치 운영 승인·규칙·배포를 변경하지 않습니다."}),
            node("button", {type: "submit", className: "button button-primary", text: pending ? "검토 저장 중" : "브리핑 검토 저장"})); form.append(fields); target.append(form);
    }
    function cancelIntegratedAssetRequests() {
        const assets = state.assets;
        for (const key of ["controller", "detailController", "briefingController", "reportController"]) { assets[key]?.abort(); assets[key] = null; }
        ++assets.epoch; ++assets.detailEpoch; ++assets.briefingEpoch; ++assets.reportEpoch;
        assets.loading = false; assets.detailLoading = false; assets.reportLoading = false;
    }
    function currentIntegratedAsset(assetId, filter, epoch, kind = "detailEpoch") {
        return state.view === "assets" && state.assets.origin === filter && state.assets.selected === assetId && state.assets[kind] === epoch;
    }
    async function fetchIntegratedAssetJSON(assetId, filter, suffix, method, controller, payload = null) {
        const timeout = setTimeout(() => controller.abort("timeout"), method === "POST" && suffix === "/ai-briefing" ? 330000 : 15000);
        try {
            const path = assetId === null ? "" : `/${encodeURIComponent(assetId)}${suffix}`;
            const options = {method, headers: {Accept: "application/json"}, cache: "no-store", credentials: "same-origin", redirect: "error", signal: controller.signal};
            if (method === "POST") { options.headers["Content-Type"] = "application/json"; options.headers["X-Aegis-Review"] = "local"; options.body = JSON.stringify(payload ?? {}); }
            const response = await fetch(`/api/console/integrated-assets${path}?origin=${encodeURIComponent(filter)}`, options);
            if (!response.ok) {
                if (method === "POST" && suffix === "/ai-briefing") {
                    const blocked = await dispatchInspectionError(response); if (blocked) throw blocked;
                }
                const error = new ViewError(response.status === 409 ? "자산 근거·초안·검토 상태가 바뀌었거나 처리 중입니다. 선택 자산을 다시 조회한 뒤 검토해 주세요." :
                    response.status === 401 || response.status === 403 ? "이 경로에서 자산 브리핑 생성·검토를 요청할 권한이 없습니다." :
                    response.status === 422 ? "선택 자산과 출처·검토 입력을 확인해 주세요." : "자산 자료를 확인하지 못했습니다. 원천 상태를 다시 조회해 주세요.");
                error.status = response.status; throw error;
            }
            const length = response.headers.get("Content-Length"); requireValue(length === null || /^\d+$/.test(length) && Number(length) <= 1000000);
            const text = await response.text(); requireValue(text.length <= 1000000);
            try { return JSON.parse(text); } catch { throw new ViewError("자산 자료의 응답 형식을 확인하지 못했습니다."); }
        } catch (error) {
            if (controller.signal.aborted && controller.signal.reason !== "timeout") throw error;
            if (controller.signal.reason === "timeout") throw new ViewError("자산 요청 시간이 초과되었습니다. 서버에서 계속 처리될 수 있으므로 요청을 자동으로 반복하지 않습니다.");
            if (error instanceof ViewError) throw error;
            throw new ViewError("자산 조회 경로에 연결하지 못했습니다. 요청은 자동으로 반복하지 않습니다.");
        } finally { clearTimeout(timeout); }
    }
    async function loadIntegratedAssets(filter = state.assets.origin) {
        if (!Object.hasOwn(INTEGRATED_FILTERS, filter)) return;
        const assets = state.assets, selected = assets.selected; cancelIntegratedAssetRequests();
        assets.origin = filter; assets.loading = true; assets.overview = null; assets.detail = null; assets.report = null;
        assets.briefing = null; assets.error = null; assets.detailError = null; assets.reportError = null;
        assets.section = null; assets.referenceId = null; assets.rowLimit = 12; assets.aiOpen = false;
        const epoch = assets.epoch, controller = new AbortController(); assets.controller = controller; renderScope(); renderIntegratedAssets();
        try {
            const data = await fetchIntegratedAssetJSON(null, filter, "", "GET", controller);
            if (state.view !== "assets" || epoch !== assets.epoch || filter !== assets.origin || controller.signal.aborted) return;
            assets.overview = validateIntegratedAssets(data, filter);
            assets.selected = data.assets.some(item => item.id === selected) ? selected : null;
        } catch (error) {
            if (state.view !== "assets" || epoch !== assets.epoch || controller.signal.aborted && controller.signal.reason !== "timeout") return;
            assets.error = error instanceof ViewError ? error.message : "등록 자산을 확인하지 못했습니다.";
        } finally { if (epoch === assets.epoch && state.view === "assets") { assets.loading = false; renderIntegratedAssets(); } }
        if (assets.overview && assets.selected && epoch === assets.epoch && state.view === "assets") await loadIntegratedAsset(assets.selected);
    }
    async function loadIntegratedAsset(assetId, focusDetail = false) {
        const assets = state.assets;
        if (state.view !== "assets" || assets.loading || !integratedId(assetId) || !assets.overview?.assets.some(item => item.id === assetId)) return;
        assets.detailController?.abort(); assets.briefingController?.abort(); assets.reportController?.abort();
        const epoch = ++assets.detailEpoch, filter = assets.origin, controller = new AbortController();
        ++assets.briefingEpoch; ++assets.reportEpoch; assets.detailController = controller; assets.selected = assetId;
        assets.detail = null; assets.report = null; assets.briefing = null; assets.detailLoading = true; assets.reportLoading = false;
        assets.detailError = null; assets.reportError = null;
        assets.section = null; assets.referenceId = null; assets.rowLimit = 12; assets.aiOpen = false; renderIntegratedAssets();
        try {
            const data = await fetchIntegratedAssetJSON(assetId, filter, "", "GET", controller);
            if (!currentIntegratedAsset(assetId, filter, epoch) || controller.signal.aborted) return;
            assets.detail = validateIntegratedAsset(data, assetId, filter); assets.report = data.report_markdown;
            if (filter === "measured" && data.ai_briefing) {
                assets.briefing = newBriefingView(assetId);
                try { assets.briefing.data = validateAssetBriefingEnvelope(data.ai_briefing, data, filter); }
                catch { assets.briefing.error = "자산 근거와 AI 브리핑의 연결을 확인하지 못했습니다. 원천 결과를 검토하고 브리핑 상태를 다시 조회해 주세요."; assets.report = null; }
            }
            byId("announcer").textContent = `${data.asset.label} · ${INTEGRATED_FILTERS[filter]} 자산 결과를 불러왔습니다.`;
        } catch (error) {
            if (!currentIntegratedAsset(assetId, filter, epoch) || controller.signal.aborted && controller.signal.reason !== "timeout") return;
            assets.detail = null; assets.report = null; assets.briefing = null;
            assets.detailError = error instanceof ViewError ? error.message : "선택 자산을 확인하지 못했습니다.";
        } finally {
            if (currentIntegratedAsset(assetId, filter, epoch)) {
                assets.detailLoading = false; renderIntegratedAssetDetail();
                if (focusDetail) (byId("integrated-asset-title") || byId("integrated-asset-detail")).focus();
            }
        }
        if (currentIntegratedAsset(assetId, filter, epoch) && assets.detail && filter === "measured" && !assets.briefing) void loadIntegratedAssetBriefing();
    }
    async function loadIntegratedAssetBriefing() {
        const assets = state.assets, assetId = assets.selected, filter = assets.origin;
        if (state.view !== "assets" || filter !== "measured" || !assets.detail || assets.detailLoading || assets.mutations.has(`${filter}:${assetId}`)) return;
        assets.briefingController?.abort(); assets.reportController?.abort(); ++assets.reportEpoch;
        assets.report = null; assets.reportLoading = false; assets.reportError = null;
        const epoch = ++assets.briefingEpoch, controller = new AbortController(); assets.briefingController = controller;
        assets.briefing = newBriefingView(assetId, true); renderIntegratedAssetDetail();
        try {
            const data = await fetchIntegratedAssetJSON(assetId, filter, "/ai-briefing", "GET", controller);
            if (!currentIntegratedAsset(assetId, filter, epoch, "briefingEpoch") || controller.signal.aborted) return;
            assets.briefing.data = validateAssetBriefingEnvelope(data, assets.detail, filter);
            assets.report = null;
            if (Object.hasOwn(data, "report_markdown")) { integratedText(data.report_markdown, 200000); assets.report = data.report_markdown; }
        } catch (error) {
            if (!currentIntegratedAsset(assetId, filter, epoch, "briefingEpoch") || controller.signal.aborted && controller.signal.reason !== "timeout") return;
            assets.briefing.error = error instanceof ViewError ? error.message : "자산 브리핑을 확인하지 못했습니다.";
        } finally { if (currentIntegratedAsset(assetId, filter, epoch, "briefingEpoch")) { assets.briefing.loading = false; renderIntegratedAssetDetail(); } }
    }
    async function mutateIntegratedAssetBriefing(review = false) {
        const assets = state.assets, assetId = assets.selected, filter = assets.origin, view = assets.briefing, key = `${filter}:${assetId}`;
        if (state.view !== "assets" || filter !== "measured" || !assets.detail || assets.detailLoading || !view?.data || view.loading ||
            assets.mutations.has(key) || view.data.status === "generating" || (review ? !view.data.draft || !view.data.writable : !view.data.generationAvailable)) return;
        const retainedData = view.data, retainedReport = assets.report;
        let payload = {};
        if (review) {
            const form = view.form;
            if (!["ACCEPT", "REJECT"].includes(form.decision) || !isText(form.reviewer, 80) || !form.reviewer.trim() ||
                !isText(form.reason, 2000) || !form.reason.trim() || !isText(form.corrected_summary, 1000)) {
                view.error = "검토 결과·표시명·사유와 입력 길이를 확인해 주세요."; renderIntegratedAssetBriefing(); return;
            }
            payload = {draft_sha256: view.data.draft.draft_sha256, reviewer: form.reviewer.trim(), decision: form.decision,
                reason: form.reason.trim(), corrected_summary: form.corrected_summary.trim() || null, previous_review_id: view.data.review?.review_id ?? null};
        }
        assets.briefingController?.abort(); assets.reportController?.abort(); ++assets.reportEpoch; assets.reportLoading = false;
        const epoch = ++assets.briefingEpoch, controller = new AbortController(); assets.briefingController = controller; assets.mutations.add(key);
        assets.report = null; assets.reportError = null; view.error = null; view.notice = review ? "자산 브리핑 검토를 저장하고 있습니다." : "승인된 모델로 자산 브리핑을 작성하고 있습니다. 수 분이 걸릴 수 있습니다.";
        if (!review) { view.data = null; view.securityInspection = null; } renderIntegratedAssetDetail();
        try {
            const data = await fetchIntegratedAssetJSON(assetId, filter, review ? "/ai-briefing/review" : "/ai-briefing", "POST", controller, payload);
            if (!currentIntegratedAsset(assetId, filter, epoch, "briefingEpoch") || controller.signal.aborted) return;
            view.data = validateAssetBriefingEnvelope(data, assets.detail, filter);
            if (Object.hasOwn(data, "report_markdown")) { integratedText(data.report_markdown, 200000); assets.report = data.report_markdown; }
            view.notice = review ? "로컬 브리핑 검토를 저장했습니다. 패치 운영 승인과 원천 판정은 별도입니다." : "모델 원문을 받았습니다. 인용 근거와 다음 조사 질문을 검토해 주세요.";
            if (review) view.form = {decision: "", reviewer: view.form.reviewer, reason: "", corrected_summary: ""};
            byId("announcer").textContent = view.notice;
        } catch (error) {
            if (!currentIntegratedAsset(assetId, filter, epoch, "briefingEpoch") || controller.signal.aborted && controller.signal.reason !== "timeout") return;
            view.data = null;
            if (!review && retainInspectionView(error, retainedData)) { view.data = retainedData; assets.report = retainedReport; }
            if (error.securityInspection) view.securityInspection = error.securityInspection;
            view.notice = null; view.error = error instanceof ViewError ? error.message : "자산 브리핑 요청을 완료하지 못했습니다. 다시 조회해 주세요.";
        } finally {
            assets.mutations.delete(key);
            if (currentIntegratedAsset(assetId, filter, epoch, "briefingEpoch")) { renderIntegratedAssetDetail(); byId("asset-briefing-status")?.focus(); }
            else if (state.view === "assets" && assets.selected === assetId && assets.origin === filter) renderIntegratedAssetDetail();
        }
    }
    async function loadIntegratedAssetReport() {
        const assets = state.assets, assetId = assets.selected, filter = assets.origin, detail = assets.detail;
        if (state.view !== "assets" || !detail || assets.detailLoading || assets.briefing?.loading === true || assets.mutations.has(`${filter}:${assetId}`)) return;
        assets.reportController?.abort(); const controller = new AbortController(), epoch = ++assets.reportEpoch;
        assets.reportController = controller; assets.reportLoading = true; assets.reportError = null; assets.report = null; renderIntegratedAssetDetail();
        try {
            const data = await fetchIntegratedAssetJSON(assetId, filter, "/report", "GET", controller);
            if (!currentIntegratedAsset(assetId, filter, epoch, "reportEpoch") || controller.signal.aborted) return;
            requireValue(isObject(data) && data.asset_id === assetId && data.context_sha256 === detail.context_sha256 &&
                (data.origin_filter === filter || data.origin === filter)); integratedText(data.report_markdown, 200000);
            const currentKev = assetKevForDetail(detail);
            if (currentKev) requireValue(validateAssetKev(data.external_intelligence?.kev, detail).reference_sha256 === currentKev.reference_sha256);
            const currentImpact = assetImpactForDetail(detail);
            if (currentImpact) requireValue(validateAssetImpact(data.external_intelligence?.impact_review, detail).impact_sha256 === currentImpact.impact_sha256);
            if (filter === "measured" && data.ai_briefing) {
                const validated = validateAssetBriefingEnvelope(data.ai_briefing, detail, filter);
                const prior = assets.briefing?.data;
                requireValue(!prior?.draft || prior.draft.draft_sha256 === validated.draft?.draft_sha256 &&
                    (prior.review?.review_id ?? null) === (validated.review?.review_id ?? null));
                assets.briefing = newBriefingView(assetId); assets.briefing.data = validated;
            } else requireValue(!assets.briefing?.data?.draft);
            assets.report = data.report_markdown;
        } catch (error) {
            if (!currentIntegratedAsset(assetId, filter, epoch, "reportEpoch") || controller.signal.aborted && controller.signal.reason !== "timeout") return;
            assets.reportError = error instanceof ViewError ? error.message : "같은 자산의 보고서를 확인하지 못했습니다.";
        } finally { if (currentIntegratedAsset(assetId, filter, epoch, "reportEpoch")) { assets.reportLoading = false; renderIntegratedAssetDetail(); } }
    }
    function downloadIntegratedAssetReport() {
        const assets = state.assets;
        if (state.view !== "assets" || !assets.detail || !assets.report || assets.detailLoading || assets.reportLoading || assets.briefing?.loading === true ||
            assets.detail.asset.id !== assets.selected || assets.detail.origin_filter !== assets.origin || assets.mutations.has(`${assets.origin}:${assets.selected}`)) return;
        const url = URL.createObjectURL(new Blob([assets.report], {type: "text/markdown;charset=utf-8"}));
        const anchor = node("a", {href: url, download: `${assets.selected}-${assets.origin}-integrated-report.md`});
        document.body.append(anchor); anchor.click(); anchor.remove(); setTimeout(() => URL.revokeObjectURL(url), 1000);
    }
    async function openIntegratedSOCcase(caseId) {
        const assets = state.assets;
        if (state.view !== "assets" || !assets.detail?.soc_cases.some(item => item.case_id === caseId && item.origin === HISTORY) ||
            !state.snapshot?.cases.some(item => item.id === caseId && item.origin === HISTORY)) return;
        changeScope("historical"); await loadCase(caseId);
    }
    const COLLECTION_CHANNELS = {ALL: "전체 채널", ALERT_METADATA: "수신 경보 메타데이터", MANAGER_OPERATIONAL: "운영 로그"};
    const COLLECTION_COMPONENTS = ["soc-wazuh-manager", "soc-wazuh-indexer", "soc-wazuh-dashboard"];
    const COLLECTION_SOURCES = ["CONTAINER_STATE", "ALERT_METADATA", "MANAGER_OPERATIONAL", "AGENT_STATE"];
    function unavailableServiceObservations(status = "UNAVAILABLE") {
        return {schema_version: 1, scope: "MANAGER_WEB_ACCESS_METADATA_ONLY", status, observed_at: null,
            expires_at: null, rows: [], limitations: []};
    }
    function validateServiceObservationRow(row) {
        const address = value => typeof value === "string" && /^(?:\d{1,3}\.){3}\d{1,3}$/.test(value) &&
            value.split(".").every(part => Number(part) <= 255 && String(Number(part)) === part);
        const fields = ["id", "source_scope", "identity_basis", "manager_name", "manager_alert_id", "agent_id", "agent_name", "location", "decoder",
            "rule_id", "native_level", "http_method", "http_status", "src_ip", "agent_ip", "manager_timestamp", "timestamp", "index",
            "document_id", "source_review", "counts_as_accepted_alert", "incident_verdict"];
        requireValue(isObject(row) && Object.keys(row).length === fields.length && fields.every(key => Object.hasOwn(row, key)) &&
            OBSERVATION_ID.test(row.id) && row.identity_basis === "MANAGER_EVENT_AND_SOURCE_IDENTITY" &&
            row.source_scope === "MANAGER_WEB_ACCESS_METADATA_ONLY" && row.manager_name === "soc-wazuh-manager" &&
            typeof row.manager_alert_id === "string" && /^\d{1,20}\.\d{1,20}$/.test(row.manager_alert_id) &&
            row.agent_id === "002" && row.agent_name === "soc-victim" && row.location === "journald" && row.decoder === "soc-lab-python-http" &&
            row.rule_id === "100130" && row.native_level === 3 && ["GET", "HEAD"].includes(row.http_method) &&
            Number.isInteger(row.http_status) && row.http_status >= 100 && row.http_status <= 599 &&
            address(row.src_ip) && (row.agent_ip === null || address(row.agent_ip)) &&
            isTime(row.manager_timestamp) && row.timestamp === null && row.index === null && row.document_id === null &&
            row.source_review === "NOT_VERIFIED" && row.counts_as_accepted_alert === false && row.incident_verdict === "UNRESOLVED");
        return row;
    }
    function validateServiceObservations(data, collection) {
        requireValue(isObject(data) && data.schema_version === 1 && data.scope === "MANAGER_WEB_ACCESS_METADATA_ONLY" &&
            ["CONNECTED", "UNAVAILABLE", "STALE"].includes(data.status) && isTime(data.observed_at) &&
            Array.isArray(data.rows) && data.rows.length <= 20 && Array.isArray(data.limitations) && data.limitations.length <= 16 &&
            data.limitations.every(value => isText(value, 4000)) && data.model_calls === 0 && data.actions_created === 0);
        if (data.status !== "CONNECTED") {
            requireValue(data.rows.length === 0 && (data.status === "UNAVAILABLE" ? data.expires_at === null :
                isTime(data.expires_at) && Date.parse(data.expires_at) - Date.parse(data.observed_at) === 60000));
            return data;
        }
        requireValue(isTime(data.observed_at) && isTime(data.expires_at) &&
            Date.parse(data.expires_at) - Date.parse(data.observed_at) === 60000 &&
            Date.parse(data.observed_at) === Date.parse(collection.observed_at_utc) &&
            Date.parse(data.expires_at) === Date.parse(collection.expires_at_utc) && collection.status === "AVAILABLE");
        data.rows.forEach(row => validateServiceObservationRow(row));
        requireValue(new Set(data.rows.map(row => row.id)).size === data.rows.length &&
            new Set(data.rows.map(row => `${row.manager_name}:${row.manager_alert_id}`)).size === data.rows.length);
        data.rows.forEach(row => requireValue(Date.parse(data.observed_at) - Date.parse(row.manager_timestamp) >= 0 &&
            Date.parse(data.observed_at) - Date.parse(row.manager_timestamp) <= 900000 && collection.rows.filter(item => item.channel === "ALERT_METADATA" &&
            item.manager_alert_id === row.manager_alert_id && item.agent_id === row.agent_id && item.rule_id === row.rule_id &&
            item.agent_name === row.agent_name && item.rule_level === row.native_level && item.time_scope === "RECENT" && item.timestamp_utc !== null &&
            Date.parse(item.timestamp_utc) === Date.parse(row.manager_timestamp)).length === 1));
        return data;
    }
    const AUTHENTICATION_RULES = Object.freeze({"5710": {level: 5, outcome: "FAILURE"}, "5712": {level: 10, outcome: "FAILURE"}, "5715": {level: 3, outcome: "SUCCESS"}, "5716": {level: 5, outcome: "FAILURE"}, "5720": {level: 10, outcome: "FAILURE"}, "5760": {level: 5, outcome: "FAILURE"}, "5763": {level: 10, outcome: "FAILURE"}});
    const AUTHENTICATION_CORRELATIONS = new Set(["5712", "5720", "5763"]);
    function unavailableAuthenticationObservations() {
        return {schema_version: 1, scope: "MANAGER_SSH_AUTH_METADATA_ONLY", status: "UNAVAILABLE", observed_at: null, expires_at: null, rows: [], limitations: []};
    }
    function validateAuthenticationObservationRow(row) {
        const address = value => typeof value === "string" && /^(?:\d{1,3}\.){3}\d{1,3}$/.test(value) &&
            value.split(".").every(part => Number(part) <= 255 && String(Number(part)) === part);
        const fields = ["id", "source_scope", "identity_basis", "manager_name", "manager_alert_id", "agent_id", "agent_name", "agent_ip", "location", "decoder",
            "rule_id", "native_level", "auth_outcome", "outcome_authority", "user_ref", "src_port", "src_ip", "timestamp", "manager_timestamp", "index", "document_id",
            "source_review", "counts_as_accepted_alert", "incident_verdict"];
        requireValue(isObject(row) && Object.keys(row).length === fields.length && fields.every(key => Object.hasOwn(row, key)) &&
            OBSERVATION_ID.test(row.id) && row.source_scope === "MANAGER_SSH_AUTH_METADATA_ONLY" && row.identity_basis === "MANAGER_EVENT_AND_SOURCE_IDENTITY" &&
            row.manager_name === "soc-wazuh-manager" && typeof row.manager_alert_id === "string" && /^\d{1,20}\.\d{1,20}$/.test(row.manager_alert_id) &&
            row.agent_id === "002" && row.agent_name === "soc-victim" && row.location === "/var/log/auth.log" && row.decoder === "sshd" &&
            Object.hasOwn(AUTHENTICATION_RULES, row.rule_id) && row.native_level === AUTHENTICATION_RULES[row.rule_id].level &&
            row.auth_outcome === AUTHENTICATION_RULES[row.rule_id].outcome &&
            row.outcome_authority === "WAZUH_SSHD_RULE_CLASSIFICATION_NOT_COMPROMISE_VERDICT" &&
            (row.user_ref === null || typeof row.user_ref === "string" && /^user-sha256:[a-f0-9]{64}$/.test(row.user_ref)) &&
            (row.src_port === null || Number.isInteger(row.src_port) && row.src_port >= 0 && row.src_port <= 65535) &&
            (row.src_ip === null || address(row.src_ip)) && (row.agent_ip === null || address(row.agent_ip)) && isTime(row.manager_timestamp) &&
            row.timestamp === null && row.index === null && row.document_id === null && row.source_review === "NOT_VERIFIED" &&
            row.counts_as_accepted_alert === false && row.incident_verdict === "UNRESOLVED");
        return row;
    }
    function validateAuthenticationObservations(data, collection) {
        requireValue(isObject(data) && data.schema_version === 1 && data.scope === "MANAGER_SSH_AUTH_METADATA_ONLY" &&
            ["CONNECTED", "UNAVAILABLE", "STALE"].includes(data.status) && isTime(data.observed_at) &&
            Array.isArray(data.rows) && data.rows.length <= 20 && Array.isArray(data.limitations) && data.limitations.length <= 16 &&
            data.limitations.every(value => isText(value, 4000)) && data.model_calls === 0 && data.actions_created === 0);
        if (data.status !== "CONNECTED") {
            requireValue(data.rows.length === 0 && (data.status === "UNAVAILABLE" ? data.expires_at === null :
                isTime(data.expires_at) && Date.parse(data.expires_at) - Date.parse(data.observed_at) === 60000));
            return data;
        }
        requireValue(isTime(data.expires_at) && Date.parse(data.expires_at) - Date.parse(data.observed_at) === 60000 &&
            Date.parse(data.observed_at) === Date.parse(collection.observed_at_utc) &&
            Date.parse(data.expires_at) === Date.parse(collection.expires_at_utc) && collection.status === "AVAILABLE");
        data.rows.forEach(row => validateAuthenticationObservationRow(row));
        requireValue(new Set(data.rows.map(row => row.id)).size === data.rows.length &&
            new Set(data.rows.map(row => row.manager_alert_id)).size === data.rows.length);
        data.rows.forEach(row => requireValue(Date.parse(data.observed_at) - Date.parse(row.manager_timestamp) >= 0 &&
            Date.parse(data.observed_at) - Date.parse(row.manager_timestamp) <= 900000 && collection.rows.filter(item => item.channel === "ALERT_METADATA" &&
                item.manager_alert_id === row.manager_alert_id && item.agent_id === row.agent_id && item.agent_name === row.agent_name &&
                item.rule_id === row.rule_id && item.rule_level === row.native_level && item.time_scope === "RECENT" &&
                item.timestamp_utc !== null && Date.parse(item.timestamp_utc) === Date.parse(row.manager_timestamp)).length === 1));
        return data;
    }
    function validateCollectionLogs(data) {
        requireValue(isObject(data) && data.schema_version === 1 && data.scope === "LOCAL_WAZUH_COLLECTION_LOGS_ONLY" &&
            ["AVAILABLE", "PARTIAL", "UNAVAILABLE"].includes(data.status) && isTime(data.observed_at_utc) && isTime(data.expires_at_utc) &&
            Date.parse(data.expires_at_utc) - Date.parse(data.observed_at_utc) === 60000 && data.model_calls === 0 && data.actions_created === 0 &&
            Array.isArray(data.components) && data.components.length === 3 && Array.isArray(data.agents) && data.agents.length <= 128 &&
            Array.isArray(data.rows) && data.rows.length <= 40 && Array.isArray(data.sources) && data.sources.length === 4 &&
            Array.isArray(data.limitations) && data.limitations.length <= 16 && data.limitations.every(value => isText(value, 4000)));
        const nullable = (value, maximum) => value === null || isText(value, maximum);
        requireValue(new Set(data.components.map(item => item.name)).size === 3);
        data.components.forEach(item => requireValue(isObject(item) && COLLECTION_COMPONENTS.includes(item.name) &&
            nullable(item.image, 512) && nullable(item.status, 512) && (item.running === null || typeof item.running === "boolean") &&
            (item.started_at_utc === null || isTime(item.started_at_utc))));
        data.agents.forEach(item => requireValue(isObject(item) && isText(item.id, 8) && isText(item.name, 128) && isText(item.status, 64)));
        requireValue(new Set(data.rows.map(item => item.id)).size === data.rows.length);
        data.rows.forEach(item => requireValue(isObject(item) && HASH.test(item.id) && ["ALERT_METADATA", "MANAGER_OPERATIONAL"].includes(item.channel) &&
            nullable(item.timestamp_text, 128) && (item.timestamp_utc === null || isTime(item.timestamp_utc)) &&
            ["RECENT", "HISTORICAL", "TIME_UNVERIFIED"].includes(item.time_scope) &&
            (item.time_scope === "TIME_UNVERIFIED" || item.timestamp_utc !== null) &&
            (item.time_scope !== "RECENT" || Date.parse(data.observed_at_utc) - Date.parse(item.timestamp_utc) >= 0 &&
                Date.parse(data.observed_at_utc) - Date.parse(item.timestamp_utc) <= 900000) &&
            (item.time_scope !== "HISTORICAL" || Date.parse(data.observed_at_utc) - Date.parse(item.timestamp_utc) > 900000) &&
            nullable(item.agent_id, 8) && nullable(item.agent_name, 128) && nullable(item.rule_id, 128) &&
            (item.rule_level === null || Number.isSafeInteger(item.rule_level) && item.rule_level >= 0 && item.rule_level <= 100) &&
            nullable(item.component, 128) && nullable(item.level, 128) && nullable(item.message, 4096) && typeof item.message_withheld === "boolean" &&
            (!item.message_withheld || item.message === null) && item.source_review === "NOT_VERIFIED" && item.counts_as_accepted_alert === false));
        data.rows.forEach(item => requireValue(item.manager_alert_id === undefined || item.manager_alert_id === null ||
            isText(item.manager_alert_id, 128) && item.manager_alert_id.length > 0));
        requireValue(new Set(data.sources.map(item => item.channel)).size === 4);
        data.sources.forEach(item => requireValue(isObject(item) && COLLECTION_SOURCES.includes(item.channel) &&
            ["AVAILABLE", "ABSENT", "UNAVAILABLE"].includes(item.status) &&
            (item.bytes === null || Number.isSafeInteger(item.bytes) && item.bytes >= 0 && item.bytes <= 131072) &&
            Number.isSafeInteger(item.returned) && item.returned >= 0 && item.returned <= 128));
        let serviceView;
        try { serviceView = validateServiceObservations(data.service_observations, data); }
        catch { serviceView = unavailableServiceObservations(); }
        let authenticationView;
        try {
            authenticationView = validateAuthenticationObservations(data.authentication_observations, data);
            requireValue(!authenticationView.rows.some(row => serviceView.rows.some(other => other.id === row.id)));
        } catch { authenticationView = unavailableAuthenticationObservations(); }
        return {...data, service_observations: null, serviceView, authentication_observations: null, authenticationView};
    }
    function collectionLogTable(headers, rows) {
        const table = node("table", {className: "data-table"}), head = node("tr"), body = node("tbody");
        headers.forEach(title => head.append(node("th", {scope: "col", text: title})));
        table.append(node("thead", {}, head), body); rows.forEach(row => body.append(row));
        return node("div", {className: "table-scroll"}, table);
    }
    function renderCollectionLogs() {
        const target = byId("collection-logs-root"); if (!target) return;
        const view = state.collectionLogs, data = view.data;
        target.setAttribute("aria-busy", String(view.loading)); target.replaceChildren();
        if (view.error) target.append(node("p", {className: "ai-draft-error", role: "alert", text: view.error}));
        if (view.loading) { target.append(node("p", {className: "panel-placeholder", text: "Manager의 제한된 로컬 로그와 실행·에이전트 관측을 읽고 있습니다."})); return; }
        if (!data) { target.append(node("p", {className: "panel-placeholder", text: view.expired ?
            "자료 유효시간 60초가 지나 로그와 상태 표시를 비웠습니다. 수집 로그 조회를 눌러 다시 확인하세요." :
            "수집 로그 조회를 누르면 실제 Manager 로컬 자료를 읽습니다. 자동 조회·재시도는 없습니다."})); return; }
        const sourceNames = {CONTAINER_STATE: "컴포넌트 실행 관측", ALERT_METADATA: "수신 경보 메타데이터", MANAGER_OPERATIONAL: "운영 로그", AGENT_STATE: "에이전트 상태 관측"};
        target.append(node("div", {className: "collection-log-context"},
            node("span", {className: "quiet-badge", text: "Manager 로컬 읽기 · 원천 실측 미확인"}),
            node("p", {className: "packet-note", text: `조회 시도 관측 ${formattedTime(data.observed_at_utc)} KST · 유효기한 ${formattedTime(data.expires_at_utc)} KST`}),
            node("p", {className: "packet-note", text: data.status === "AVAILABLE" ? "선언한 로컬 읽기 범위의 자료를 받았습니다." : data.status === "PARTIAL" ?
                "일부 읽기 원천은 확인하지 못했습니다. 아래 원천별 상태를 확인하세요." : "로컬 읽기 자료를 확인하지 못했습니다. 수집 경로 정상이나 경보 0건으로 해석하지 않습니다."}),
            node("p", {className: "packet-note", text: "실행 중 표시는 Running 관측입니다. 서비스 건강·탐지 성공·PASS 판정이 아닙니다. 수신 메타데이터를 실측 경보·사건·AI 판단으로 승격하지 않습니다."})));
        const sourceRows = data.sources.map(item => node("tr", {}, node("td", {text: sourceNames[item.channel]}),
            node("td", {text: {AVAILABLE: "읽기 자료 반환", ABSENT: "해당 원천 자료 없음", UNAVAILABLE: "읽기 미확인"}[item.status]}),
            node("td", {text: item.bytes === null ? "미확인" : `${item.bytes} B · 이번 제한 읽기`}),
            node("td", {text: `${item.returned}개 반환 · 위협 집계 아님`})));
        target.append(collectionLogTable(["읽기 원천", "확인 범위", "반환 바이트", "반환 기록"], sourceRows));
        const components = data.components.map(item => node("tr", {}, node("td", {text: item.name}), node("td", {className: "mono", text: item.image || "이미지 미확인"}),
            node("td", {}, node("strong", {text: item.running === null ? "실행 상태 미확인" : item.running ? "Running · 실행 중" : "Stopped · 실행 안 됨"}),
                node("span", {className: "cell-subline", text: item.status || "원 상태 미확인"})),
            node("td", {text: item.started_at_utc ? `${formattedTime(item.started_at_utc)} KST` : "시작 시각 미확인"})));
        target.append(node("div", {className: "section-heading"}, node("h3", {text: "컴포넌트 실행 관측"})), collectionLogTable(["컴포넌트", "이미지", "실행 관측", "시작 시각"], components));
        target.append(node("div", {className: "section-heading"}, node("h3", {text: "에이전트 연결 관측"})));
        target.append(node("p", {className: "packet-note collection-log-context", text: "ID 000은 Manager 로컬 기록입니다. VM 에이전트 연결과 구분하며 정상 VM 대수로 집계하지 않습니다."}));
        if (data.agents.length) target.append(collectionLogTable(["ID", "에이전트", "원 연결 상태"], data.agents.map(item =>
            node("tr", {}, node("td", {className: "mono", text: item.id}), node("td", {text: item.name}), node("td", {text: item.status})))));
        else target.append(node("p", {className: "panel-placeholder", text: data.sources.find(item => item.channel === "AGENT_STATE")?.status === "AVAILABLE" ?
            "이번 제한 읽기에서 반환된 에이전트 기록이 없습니다. 전체 수집 경로의 성공 판정은 아닙니다." : "에이전트 연결 상태를 확인하지 못했습니다."}));
        const filter = node("select", {id: "collection-log-channel", "data-collection-channel": "true", "aria-label": "표시 채널"});
        for (const [key, label] of Object.entries(COLLECTION_CHANNELS)) filter.append(node("option", {value: key, text: label})); filter.value = view.filter;
        target.append(node("div", {className: "section-heading"}, node("div", {}, node("h3", {text: "로그 기록"}),
            node("p", {text: "운영 메시지와 수신 경보 메타데이터의 범위를 나눠 읽습니다."})),
            node("label", {className: "collection-log-filter", for: "collection-log-channel"}, node("span", {text: "표시 채널"}), filter)));
        const rows = data.rows.filter(item => view.filter === "ALL" || item.channel === view.filter);
        if (!rows.length) target.append(node("p", {className: "panel-placeholder", text: "선택한 채널의 반환 기록이 없습니다. 미수집·미확인과 전체 무경보 판정을 구분하세요."}));
        else target.append(collectionLogTable(["기록 시각·범위", "채널", "수집 주체", "규칙·원 수준", "기록 내용", "조사 업무"], rows.map(item => {
            const time = node("td", {}, node("span", {text: item.timestamp_utc ? `${formattedTime(item.timestamp_utc)} KST` : item.timestamp_text || "원천 시각 없음"}),
                node("span", {className: "cell-subline", text: {RECENT: "최근 15분의 원천 시각", HISTORICAL: "최근 구간 밖 원천 시각 · 현재 사건 아님", TIME_UNVERIFIED: "시각 기준 미확인"}[item.time_scope]}));
            const actor = item.agent_name ? `${item.agent_name}${item.agent_id ? ` / ${item.agent_id}` : ""}` : item.component || "수집 주체 미확인";
            const rule = [item.rule_id === null ? null : `규칙 ${item.rule_id}`, item.rule_level === null ? null : `Wazuh 수준 ${item.rule_level}`, item.level].filter(Boolean).join(" · ") || "원 수준 없음";
            const service = item.channel === "ALERT_METADATA" && data.serviceView?.status === "CONNECTED" ?
                data.serviceView.rows.find(row => row.manager_alert_id === item.manager_alert_id) : null;
            const authentication = item.channel === "ALERT_METADATA" && data.authenticationView?.status === "CONNECTED" ?
                data.authenticationView.rows.find(row => row.manager_alert_id === item.manager_alert_id) : null;
            const investigation = node("td");
            if (authentication) {
                const button = node("button", {type: "button", className: "ed-button", "data-work-register-observation": authentication.id, text: "인증 로그 조사 접수"});
                button.disabled = !authenticationRegistrationAvailable({subject_type: "observation", subject_id: authentication.id, origin: "unverified"});
                investigation.append(button, node("span", {className: "cell-subline", text: `${AUTHENTICATION_CORRELATIONS.has(authentication.rule_id) ? "반복 실패 상관" : authentication.auth_outcome === "SUCCESS" ? "성공" : "실패"} 분류 · Wazuh · 침해 판정 아님`}));
            } else if (service) {
                const button = node("button", {type: "button", className: "ed-button", "data-work-register-observation": service.id, text: "서비스 로그 조사 접수"});
                button.disabled = !serviceRegistrationAvailable({subject_type: "observation", subject_id: service.id, origin: "unverified"});
                investigation.append(button, node("span", {className: "cell-subline", text: `${service.http_method} · HTTP ${service.http_status} · 원천 미검토`}));
            } else investigation.append(node("span", {className: "cell-subline", text: "이 기록의 조사 접수 경로 없음"}));
            return node("tr", {}, time, node("td", {text: COLLECTION_CHANNELS[item.channel]}), node("td", {text: actor}), node("td", {text: rule}),
                node("td", {className: "collection-log-message", text: item.message_withheld ? "원 메시지 비공개 · 메타데이터만 표시" : item.message || "표시할 운영 메시지 없음"}), investigation);
        })));
        target.append(node("p", {className: "packet-note", text: data.serviceView?.status === "CONNECTED" ?
            "Agent002의 선택 웹 정보성 로그만 별도 조사 업무로 접수합니다. Manager 원천 식별자이며 Indexer 문서·패킷·자산 신원·침해의 확인이 아닙니다. 유효시간 만료 후 새 접수는 막고 저장된 업무는 보존합니다." :
            "선택 웹 서비스 로그의 접수 근거를 현재 확인하지 못했습니다. 수집 로그 표시와 별도이며, 다른 기록을 같은 원천으로 추정해 접수하지 않습니다."}));
        target.append(node("p", {className: "packet-note", text: data.authenticationView?.status === "CONNECTED" ?
            "Agent002의 auth.log/sshd에서 선택한 인증 분류 metadata만 별도 접수합니다. 성공·실패는 Wazuh 분류이며 침해·정탐·브루트포스 판정이 아닙니다. 원문 계정 대신 원천 내 SHA 참조만 보존하고 기존 업무는 수집 만료 후에도 유지합니다." :
            "선택 인증 로그의 접수 근거는 현재 미확인입니다. 웹 서비스 로그·Sensor 수신과 별도이며 다른 원천이나 연결 정보에서 인증 결과를 추정하지 않습니다."}));
        target.append(node("ul", {className: "intelligence-list collection-log-limitations"}, ...data.limitations.map(value => node("li", {text: value}))));
    }
    function cancelCollectionLogsRead() {
        const view = state.collectionLogs; view.controller?.abort(); ++view.epoch; view.loading = false;
    }
    function expireCollectionLogs(epoch) {
        const view = state.collectionLogs; if (epoch !== view.expiryEpoch) return;
        view.data = null; view.expired = true; view.expiryTimer = null; view.expiryDeadline = null;
        invalidateReceivedRegistration("SERVICE");
        invalidateReceivedRegistration("AUTHENTICATION");
        if (state.view === "collection") renderCollectionLogs();
        renderOperationsDashboard();
        if (state.view === "work") renderInvestigationWork();
    }
    async function loadCollectionLogs() {
        if (!["collection", "overview"].includes(state.view) || state.collectionLogs.loading) return;
        cancelOperationsRefresh();
        const view = state.collectionLogs; cancelCollectionLogsRead(); clearTimeout(view.expiryTimer); view.expiryTimer = null;
        const expiryEpoch = ++view.expiryEpoch;
        const epoch = view.epoch, controller = new AbortController(), requestedAt = performance.now(); view.controller = controller;
        view.data = null; view.expiryDeadline = null; view.loading = true; view.error = null; view.expired = false;
        invalidateReceivedRegistration("SERVICE"); invalidateReceivedRegistration("AUTHENTICATION"); renderCollectionLogs(); renderOperationsDashboard();
        const timeout = setTimeout(() => controller.abort("timeout"), 15000);
        const current = () => ["collection", "overview"].includes(state.view) && epoch === view.epoch;
        try {
            const response = await fetch("/api/console/collection-logs", {method: "GET", headers: {Accept: "application/json"},
                cache: "no-store", credentials: "same-origin", redirect: "error", signal: controller.signal});
            if (!response.ok) throw new ViewError("Manager 로컬 읽기 요청을 확인하지 못했습니다. 수동으로 다시 조회하세요.");
            const length = response.headers.get("Content-Length"); requireValue(length === null || /^\d+$/.test(length) && Number(length) <= 1000000);
            const raw = await response.text(); requireValue(raw.length <= 1000000);
            let parsed; try { parsed = JSON.parse(raw); } catch { throw new ViewError("수집 로그 응답 형식을 확인하지 못했습니다."); }
            const data = validateCollectionLogs(parsed);
            if (!current() || controller.signal.aborted) return;
            const remaining = 60000 - Math.max(0, performance.now() - requestedAt);
            if (remaining <= 0) { expireCollectionLogs(expiryEpoch); return; }
            view.data = data; view.expiryDeadline = performance.now() + remaining; view.expiryTimer = setTimeout(() => expireCollectionLogs(expiryEpoch), remaining);
        } catch (error) {
            if (!current() || controller.signal.aborted && controller.signal.reason !== "timeout") return;
            view.data = null; view.error = error instanceof ViewError ? error.message : "수집 로그를 확인하지 못했습니다. 예시 값이나 이전 자료로 대체하지 않습니다.";
        } finally { clearTimeout(timeout); if (current()) { view.loading = false; if (state.view === "overview" && (view.error || view.data?.status === "UNAVAILABLE")) operationsAuto = false; renderCollectionLogs(); renderOperationsDashboard(); if (!view.error && view.data?.status !== "UNAVAILABLE") scheduleOperationsRefresh(); } }
    }
    const ELK_RUNTIME_SCOPE = "LOCAL_ELK_COLLECTOR_RUNTIME_ONLY";
    const ELK_RUNTIME_IMAGES = {
        "soc-elasticsearch-81920": "docker.elastic.co/elasticsearch/elasticsearch:8.19.20@sha256:e4797708584bd0df7c746b33a6640d243018a0ae8c8b088391c6f4675a3bef52",
        "soc-kibana-81920": "docker.elastic.co/kibana/kibana:8.19.20@sha256:bdbe9b2af8d999919475effb0d65c00e993f2898dd13aebe98c76882c53bb13b",
        "soc-logstash-81920": "docker.elastic.co/logstash/logstash:8.19.20@sha256:9b4c730b154c3137f88b3fb45fbaca23225d627c88f2501d0f3490b0797075aa"};
    const ELK_RUNTIME_PIPELINES = ["wazuh-alert-metadata-ingress", "wazuh-alert-metadata-sink"];
    const ELK_RUNTIME_OUTPUTS = ["reviewed_wazuh_create_only", "reviewed_wazuh_digest_error_create_only"];
    function elkRuntimeKeys(value, keys) {
        requireValue(isObject(value) && Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key)));
    }
    function elkRuntimeCounters(value, keys) {
        elkRuntimeKeys(value, keys);
        requireValue(keys.every(key => value[key] === null || Number.isSafeInteger(value[key]) && value[key] >= 0));
    }
    function validateElkRuntime(data) {
        elkRuntimeKeys(data, ["schema_version", "scope", "status", "observed_at_utc", "expires_at_utc", "components", "logstash", "limitations", "model_calls", "actions_created"]);
        requireValue(data.schema_version === 1 && data.scope === ELK_RUNTIME_SCOPE &&
            ["AVAILABLE", "PARTIAL", "NOT_CONFIGURED", "UNAVAILABLE"].includes(data.status) && data.model_calls === 0 && data.actions_created === 0 &&
            Array.isArray(data.components) && Array.isArray(data.limitations) && data.limitations.length <= 16 &&
            data.limitations.every(item => isText(item, 1024) && item.length > 0));
        const stats = data.logstash;
        elkRuntimeKeys(stats, ["status", "pipelines", "outputs", "error_counts_status"]);
        requireValue(["AVAILABLE", "UNAVAILABLE"].includes(stats.status) && stats.error_counts_status === "NOT_COLLECTED" &&
            Array.isArray(stats.pipelines) && Array.isArray(stats.outputs));
        if (["NOT_CONFIGURED", "UNAVAILABLE"].includes(data.status)) {
            requireValue(data.observed_at_utc === null && data.expires_at_utc === null && data.components.length === 0 &&
                stats.status === "UNAVAILABLE" && stats.pipelines.length === 0 && stats.outputs.length === 0);
            return data;
        }
        requireValue(isElkTime(data.observed_at_utc) && isElkTime(data.expires_at_utc) &&
            Date.parse(data.expires_at_utc) > Date.parse(data.observed_at_utc) &&
            Date.parse(data.expires_at_utc) - Date.parse(data.observed_at_utc) <= 60000 && data.components.length === 3);
        const componentNames = Object.keys(ELK_RUNTIME_IMAGES), ids = new Set();
        data.components.forEach((item, index) => {
            elkRuntimeKeys(item, ["name", "container_id", "image", "running", "status", "started_at_utc"]);
            requireValue(item.name === componentNames[index] && HASH.test(item.container_id) && !ids.has(item.container_id) &&
                item.image === ELK_RUNTIME_IMAGES[item.name] && typeof item.running === "boolean" &&
                ["created", "running", "paused", "restarting", "removing", "exited", "dead"].includes(item.status) && isElkTime(item.started_at_utc));
            ids.add(item.container_id);
        });
        if (data.status === "PARTIAL") {
            requireValue(stats.status === "UNAVAILABLE" && stats.pipelines.length === 0 && stats.outputs.length === 0);
            return data;
        }
        requireValue(stats.status === "AVAILABLE" && stats.pipelines.length === 2 && stats.outputs.length === 2);
        stats.pipelines.forEach((item, index) => {
            elkRuntimeKeys(item, ["id", "events", "queue"]);
            requireValue(item.id === ELK_RUNTIME_PIPELINES[index]);
            elkRuntimeCounters(item.events, ["in", "out", "filtered", "duration_in_millis", "queue_push_duration_in_millis"]);
            const queue = item.queue, numbers = ["events_count", "queue_size_in_bytes", "max_queue_size_in_bytes"];
            elkRuntimeKeys(queue, ["type", "measurement_status", ...numbers]);
            requireValue(["memory", "persisted"].includes(queue.type) && ["AVAILABLE", "NOT_MEASURED"].includes(queue.measurement_status));
            requireValue(numbers.every(key => queue[key] === null || Number.isSafeInteger(queue[key]) && queue[key] >= 0));
            const measured = numbers.some(key => queue[key] !== null);
            requireValue((queue.measurement_status === "AVAILABLE") === measured &&
                (queue.type !== "memory" || !measured && queue.measurement_status === "NOT_MEASURED"));
        });
        stats.outputs.forEach((item, index) => {
            elkRuntimeKeys(item, ["id", "events", "documents", "bulk_requests"]);
            requireValue(item.id === ELK_RUNTIME_OUTPUTS[index]);
            elkRuntimeCounters(item.events, ["in", "out", "duration_in_millis"]);
            elkRuntimeCounters(item.documents, ["successes", "non_retryable_failures", "retryable_failures", "dlq_routed"]);
            const bulk = item.bulk_requests;
            elkRuntimeKeys(bulk, ["successes", "with_errors", "failures", "responses"]);
            elkRuntimeCounters({successes: bulk.successes, with_errors: bulk.with_errors, failures: bulk.failures}, ["successes", "with_errors", "failures"]);
            requireValue(bulk.responses === null || isObject(bulk.responses) && Object.keys(bulk.responses).length <= 32 &&
                Object.entries(bulk.responses).every(([code, count]) => /^[1-5][0-9]{2}$/.test(code) && (count === null || Number.isSafeInteger(count) && count >= 0)));
        });
        return data;
    }
    function cancelElkRuntimeRead() {
        const view = state.elkRuntime; view.controller?.abort(); ++view.epoch; view.loading = false;
    }
    function expireElkRuntime(epoch) {
        const view = state.elkRuntime; if (epoch !== view.expiryEpoch) return;
        view.data = null; view.expiryTimer = null; view.expiryDeadline = null; view.expired = true;
        if (state.view === "collection") renderElkRuntime();
    }
    function renderElkRuntime() {
        const root = byId("elk-runtime-root"); if (!root) return;
        const view = state.elkRuntime, load = byId("elk-runtime-load"); if (load) load.disabled = view.loading;
        if (view.expiryDeadline !== null && performance.now() >= view.expiryDeadline) {
            view.data = null; view.expiryDeadline = null; view.expired = true;
        }
        root.replaceChildren(); root.setAttribute("aria-busy", String(view.loading));
        const note = "프로세스·누계의 관측 가능 여부입니다. Running·AVAILABLE을 수집 정상 PASS로 해석하지 않으며 ES cluster 상태·원천 경보·조사/승인과 별개입니다.";
        root.append(node("p", {className: "panel-placeholder", text: note}));
        if (view.loading) { root.append(node("p", {text: "고정된 ELK 수집기의 프로세스·누계만 명시 조회합니다."})); return; }
        const data = view.data;
        if (!data) { root.append(node("p", {text: view.error || (view.expired ? "상태 관측의 유효시간이 지났습니다. 이전 숫자를 제거했습니다. 다시 명시 조회하세요." : "수집기 상태 미확인 · 기본 구성은 비활성입니다. 조회 버튼으로만 확인하며 자동 기동·이벤트 조회를 하지 않습니다.")})); return; }
        if (["NOT_CONFIGURED", "UNAVAILABLE"].includes(data.status)) {
            root.append(node("p", {text: data.status === "NOT_CONFIGURED" ? "미구성(NOT_CONFIGURED) · 수집기 상태 조회가 명시 구성되지 않았습니다. 가동 여부·누계는 미확인입니다." :
                "관측 불가(UNAVAILABLE) · 프로세스·누계를 확인하지 못했습니다. 중단·오류0·정상 상태로 추정하지 않습니다."}));
            return;
        }
        const value = number => number === null ? "미계측" : countFormat.format(number),
            table = headings => { const result = node("table", {className: "data-table"}), head = node("tr"); headings.forEach(label => head.append(node("th", {scope: "col", text: label}))); result.append(node("thead", {}, head)); return result; };
        root.append(node("p", {text: `${data.status === "AVAILABLE" ? "관측 가능(AVAILABLE)" : "부분 관측(PARTIAL)"} · 관측 ${data.observed_at_utc} · 만료 ${data.expires_at_utc} · 자동 갱신 없음`}),
            node("p", {text: "누계는 관측한 Logstash 실행 수명 범위입니다. 재시작 시 비교 기준이 달라지며 고유 문서·전체 오류·무손실을 증명하지 않습니다."}));
        const components = table(["고정 구성요소", "프로세스 관측", "시작 시각"]), componentBody = node("tbody");
        data.components.forEach(item => componentBody.append(node("tr", {}, node("td", {text: item.name}),
            node("td", {text: `${item.running ? "Running" : "Not running"} · ${item.status}`}), node("td", {text: item.started_at_utc}))));
        components.append(componentBody); root.append(node("div", {className: "table-scroll"}, components));
        if (data.logstash.status !== "AVAILABLE") { root.append(node("p", {text: "Logstash pipeline·출력 누계 미확보 · 프로세스 관측과 분리하며0으로 표시하지 않습니다."})); return; }
        const pipelines = table(["Pipeline", "입력 누계", "출력 누계", "필터 누계", "처리/큐 대기 누계(ms)", "큐 관측"]), pipelineBody = node("tbody");
        data.logstash.pipelines.forEach(item => {
            const q = item.queue, queue = q.measurement_status === "NOT_MEASURED" ? `${q.type} · 수량·크기 미계측` :
                `${q.type} · 대기 ${value(q.events_count)}건 · 크기 ${value(q.queue_size_in_bytes)} B · 설정 상한 ${value(q.max_queue_size_in_bytes)} B`;
            pipelineBody.append(node("tr", {}, node("td", {text: item.id}), node("td", {text: value(item.events.in)}), node("td", {text: value(item.events.out)}),
                node("td", {text: value(item.events.filtered)}), node("td", {text: `${value(item.events.duration_in_millis)} / ${value(item.events.queue_push_duration_in_millis)}`}), node("td", {text: queue})));
        });
        pipelines.append(pipelineBody); root.append(node("h3", {text: "Pipeline·큐 누계"}), node("div", {className: "table-scroll"}, pipelines));
        const outputs = table(["출력 경로", "ES 문서 응답 성공 누계", "재시도 불가 응답 누계", "재시도 응답 누계", "DLQ 전달 누계"]), outputBody = node("tbody");
        data.logstash.outputs.forEach((item, index) => outputBody.append(node("tr", {}, node("td", {text: index === 0 ? "경보 metadata 출력" : "오류 metadata 출력 · 원천 경보 아님"}),
            ...["successes", "non_retryable_failures", "retryable_failures", "dlq_routed"].map(key => node("td", {text: value(item.documents[key])})))));
        outputs.append(outputBody); root.append(node("h3", {text: "문서 응답 누계 · 전체 오류 수 아님"}), node("div", {className: "table-scroll"}, outputs),
            node("p", {text: "오류 metadata 출력의 성공 누계는 오류 기록 응답 수이며 탐지·정상 경보 수가 아닙니다. 재시도 불가에는 중복409가 포함될 수 있고 DLQ 전달은 실제 보관 완료 증명이 아닙니다. 전체 오류 수는 수집하지 않았습니다."}));
        root.append(node("ul", {className: "intelligence-list"}, ...data.limitations.map(item => node("li", {text: item}))));
    }
    async function loadElkRuntime() {
        const view = state.elkRuntime; if (state.view !== "collection" || view.loading) return;
        cancelElkRuntimeRead(); clearTimeout(view.expiryTimer); const expiryEpoch = ++view.expiryEpoch, epoch = view.epoch,
            controller = new AbortController(), requestedAt = performance.now();
        view.controller = controller; view.data = null; view.expiryTimer = null; view.expiryDeadline = null;
        view.loading = true; view.error = null; view.expired = false; renderElkRuntime();
        const timeout = setTimeout(() => controller.abort("timeout"), 15000), current = () => state.view === "collection" && epoch === view.epoch;
        try {
            const response = await fetch("/api/elk/collector-runtime", {method: "GET", headers: {Accept: "application/json"}, cache: "no-store", credentials: "same-origin", redirect: "error", signal: controller.signal});
            requireValue([200, 503].includes(response.status));
            const length = response.headers.get("Content-Length"); requireValue(length === null || /^\d+$/.test(length) && Number(length) <= 131072);
            const raw = await response.text(); requireValue(raw.length <= 131072);
            const data = validateElkRuntime(JSON.parse(raw));
            requireValue((response.status === 503) === ["NOT_CONFIGURED", "UNAVAILABLE"].includes(data.status));
            if (!current() || controller.signal.aborted) return;
            if (data.expires_at_utc !== null) {
                const remaining = Math.min(60000, Date.parse(data.expires_at_utc) - Date.parse(data.observed_at_utc)) - Math.max(0, performance.now() - requestedAt);
                if (remaining <= 0) { expireElkRuntime(expiryEpoch); return; }
                view.expiryDeadline = performance.now() + remaining; view.expiryTimer = setTimeout(() => expireElkRuntime(expiryEpoch), remaining);
            }
            view.data = data;
        } catch {
            if (!current() || controller.signal.aborted && controller.signal.reason !== "timeout") return;
            view.data = null; view.error = "수집기 상태 조회를 확인하지 못했습니다. 이전 숫자를 제거했으며 오류0·정상으로 대체하지 않습니다.";
        } finally { clearTimeout(timeout); if (current()) { view.loading = false; renderElkRuntime(); } }
    }
    const ELK_SCOPE = "ELK_WAZUH_ALERT_METADATA_ONLY";
    const ELK_PROVENANCE = {NOT_VERIFIED: "미확인 선언 · NOT_VERIFIED", LIVE_MEASURED: "실시간 실측 선언 · 승인과 별도", HISTORICAL_MEASURED: "보존 실측 선언 · 현재 상태 아님", SYNTHETIC: "합성 자료"};
    const ELK_NATIVE_KEYS = ["source_scope", "identity_basis", "index", "document_id", "event_id", "source_binding_id", "profile_sha256", "source_record_sha256", "source_declared_provenance", "ingest_mode", "timestamp", "manager_timestamp", "elk_ingested_at", "manager_alert_id", "agent_id", "agent_name", "manager_name", "rule_id", "native_level", "src_ip", "dst_ip", "src_port", "dst_port", "protocol", "sid", "rev", "signature", "signature_withheld", "source_review", "counts_as_accepted_alert", "incident_verdict"];
    const ELK_EVENT_KEYS = ["id", "index", "timestamp", "received_at", "event_id", "module", "dataset", "action", "severity", "native_level", "rule_name", "rule_id", "source_ip", "source_port", "destination_ip", "destination_port", "protocol", "mitre_technique", "host", "agent_id", "agent_name", "manager_name", "source_record_sha256", "source_record_bytes", "source_binding_id", "profile_sha256", "ingest_mode", "provenance", "source_review", "counts_as_accepted_alert", "incident_verdict"];
    const isElkTime = value => isText(value, 40) && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|\+00:?00)$/.test(value) && Number.isFinite(Date.parse(value));
    const elkIndex = value => isText(value, 128) && /^\.ds-logs-wazuh\.alert-default-\d{4}\.\d{2}\.\d{2}-\d{6}$/.test(value);
    const elkIP = value => value === null || typeof value === "string" && /^\d{1,3}(?:\.\d{1,3}){3}$/.test(value) && value.split(".").every(part => Number(part) <= 255 && String(Number(part)) === part);
    function elkTimeEqual(left, right) {
        const key = value => { if (!isElkTime(value)) return null; const [base, fraction = ""] = value.replace(/(?:Z|\+00:?00)$/, "").split("."); return `${base}.${fraction.padEnd(9, "0")}`; };
        return key(left) !== null && key(left) === key(right);
    }
    function elkSelectedWindow(start, end) {
        const invalid = () => { throw new ViewError("시작·종료 시각을 모두 UTC로 입력하세요. 유효한 날짜·초 단위(소수점 최대6자리)이며, 종료가 시작보다 늦고 기간이15분 이하여야 합니다."); };
        if (typeof start !== "string" || typeof end !== "string") return invalid();
        start = start.trim(); end = end.trim();
        if (!start && !end) return null;
        const parse = value => {
            const match = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,6}))?(?:Z|\+00:00)$/.exec(value);
            if (!match || Number(value.slice(0, 4)) < 1) return invalid();
            const milliseconds = Date.parse(`${match[1]}Z`);
            if (!Number.isFinite(milliseconds) || new Date(milliseconds).toISOString().slice(0, 19) !== match[1]) return invalid();
            return {value: value.replace(/\+00:00$/, "Z"), micros: BigInt(milliseconds) * 1000n + BigInt((match[2] || "").padEnd(6, "0"))};
        };
        const from = parse(start), to = parse(end), duration = to.micros - from.micros;
        if (duration <= 0n || duration > 900000000n) return invalid();
        return {start: from.value, end: to.value};
    }
    function setElkLogSelection(field, value) {
        if (!["start", "end", "agentId", "ruleId"].includes(field) || !isText(value, 128) || state.elkLogs[field] === value) return;
        cancelElkLogsRead(); clearElkLogs(); state.elkLogs[field] = value;
        state.elkLogs.error = null; renderElkLogs();
    }
    function elkSelectedIdentifiers(agentId, ruleId) {
        if (typeof agentId !== "string" || typeof ruleId !== "string" ||
            agentId !== "" && !/^[0-9]{1,8}$/.test(agentId) || ruleId !== "" && !/^[0-9]{1,10}$/.test(ruleId)) {
            throw new ViewError("Agent ID는 숫자1~8자리, 규칙 ID는 숫자1~10자리만 입력하세요.");
        }
        return {agent_id: agentId || null, rule_id: ruleId || null};
    }
    function parseElkCollectionLink(hash) {
        requireValue(typeof hash === "string" && hash.startsWith("#collection?") && hash.length <= 1024);
        const params = new URLSearchParams(hash.slice("#collection?".length)),
            allowed = ["start", "end", "provenance", "agent_id", "rule_id"];
        requireValue([...params.keys()].every(key => allowed.includes(key) && params.getAll(key).length === 1) &&
            ["start", "end", "provenance"].every(key => params.has(key)) && Object.hasOwn(ELK_PROVENANCE, params.get("provenance")));
        const window = elkSelectedWindow(params.get("start"), params.get("end"));
        requireValue(window !== null);
        const agentId = params.get("agent_id") ?? "", ruleId = params.get("rule_id") ?? "";
        requireValue((!params.has("agent_id") || agentId !== "") && (!params.has("rule_id") || ruleId !== ""));
        elkSelectedIdentifiers(agentId, ruleId);
        return {start: window.start, end: window.end, provenance: params.get("provenance"), agentId, ruleId};
    }
    function applyElkCollectionLink(hash) {
        cancelElkLogsRead(); clearElkLogs();
        try {
            Object.assign(state.elkLogs, parseElkCollectionLink(hash));
            state.elkLogs.error = "조사 링크의 기간·출처·필터를 입력했습니다. 내용을 확인한 뒤 ELK 자료 조회를 명시 실행하세요.";
            for (const [id, field] of [["elk-start-utc", "start"], ["elk-end-utc", "end"], ["elk-provenance", "provenance"], ["elk-agent-id", "agentId"], ["elk-rule-id", "ruleId"]]) byId(id).value = state.elkLogs[field];
        } catch (_) {
            state.elkLogs.error = "조사 링크의 기간·출처·필터를 확인하지 못했습니다. 기존 입력을 유지했고 조회·접수는 실행하지 않았습니다.";
        }
        renderElkLogs();
    }
    function kibanaElkLink(data, discover = false) {
        requireValue(Object.hasOwn(ELK_PROVENANCE, data.provenance) && data.query?.time_field === "event.ingested" &&
            isElkTime(data.query.start) && isElkTime(data.query.end));
        const selected = elkSelectedIdentifiers(data.query.agent_id ?? "", data.query.rule_id ?? ""),
            prefix = `soc-wazuh-received-${data.provenance.toLowerCase().replaceAll("_", "-")}`,
            phrases = [["wazuh.agent.id", selected.agent_id], ["rule.id", selected.rule_id]].filter(([, value]) => value !== null)
                .map(([field, value]) => `(meta:(disabled:!f,index:'${prefix}-view',key:'${field}',negate:!f,params:(query:'${value}'),type:phrase),query:(match_phrase:('${field}':'${value}')))`);
        // Only fixed field names, typed digit strings and the strict UTC grammar enter Rison.
        // https://www.elastic.co/blog/how-to-embed-kibana-dashboards
        const globalState = `(filters:!(${phrases.join(",")}),refreshInterval:(pause:!t,value:0),time:(from:'${data.query.start}',to:'${data.query.end}'))`;
        // Explicit app state prevents a prior Discover/dashboard KQL or local
        // filter from silently narrowing this source/time selection.
        const applicationState = `(filters:!(),query:(language:kuery,query:'aegis.provenance : "${data.provenance}"')${discover ? `,dataSource:(dataViewId:'${prefix}-view',type:dataView),sort:!(!(event.ingested,desc))` : ""})`;
        return `https://localhost:5602/s/soc-lab-live/app/${discover ? "discover" : "dashboards"}#/view/${prefix}${discover ? "-recent" : ""}?_g=${encodeURIComponent(globalState)}&_a=${encodeURIComponent(applicationState)}`;
    }
    function validateElkCoordinates(value) {
        requireValue(isObject(value) && Object.keys(value).length === 4 && value.contract === "SURICATA_ALERT_COORDINATES_V1" &&
            ["contract", "timestamp", "sid", "rev"].every(key => Object.hasOwn(value, key)) &&
            (value.timestamp === null || isElkTime(value.timestamp)) &&
            [value.sid, value.rev].every(number => number === null || Number.isSafeInteger(number) && number >= 1 && number <= 4294967295) &&
            [value.timestamp, value.sid, value.rev].some(item => item !== null));
        return value;
    }
    function validateElkObservationRow(row) {
        const coordinates = isObject(row) && Object.hasOwn(row, "detection_coordinates_contract");
        requireValue(isObject(row) && Object.keys(row).length === ELK_NATIVE_KEYS.length + 1 + (coordinates ? 1 : 0) &&
            [...ELK_NATIVE_KEYS, "id"].every(key => Object.hasOwn(row, key)) && OBSERVATION_ID.test(row.id) && row.source_scope === ELK_SCOPE &&
            row.identity_basis === "ELASTICSEARCH_DOCUMENT_AND_SOURCE_RECORD_HASH" && elkIndex(row.index) &&
            HASH.test(row.document_id) && row.document_id === row.event_id && HASH.test(row.source_record_sha256) && HASH.test(row.profile_sha256) &&
            isText(row.source_binding_id, 128) && /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/.test(row.source_binding_id) &&
            Object.hasOwn(ELK_PROVENANCE, row.source_declared_provenance) && ["ONLINE", "OFFLINE_REPLAY"].includes(row.ingest_mode) &&
            row.manager_alert_id === null && row.signature === null && row.signature_withheld === false &&
            isElkTime(row.manager_timestamp) && isElkTime(row.elk_ingested_at) && /^\d{1,8}$/.test(row.agent_id) &&
            (row.agent_name === null || isText(row.agent_name, 128)) && isText(row.manager_name, 128) && row.manager_name.length > 0 &&
            /^\d{1,10}$/.test(row.rule_id) && Number.isInteger(row.native_level) && row.native_level >= 0 && row.native_level <= 16 &&
            elkIP(row.src_ip) && elkIP(row.dst_ip) && [row.src_port, row.dst_port].every(port => port === null || Number.isInteger(port) && port >= 0 && port <= 65535) &&
            (row.protocol === null || isText(row.protocol, 16)) && row.source_review === "NOT_VERIFIED" && row.counts_as_accepted_alert === false && row.incident_verdict === "UNRESOLVED");
        if (coordinates) validateElkCoordinates({contract: row.detection_coordinates_contract, timestamp: row.timestamp, sid: row.sid, rev: row.rev});
        else requireValue(row.timestamp === null && row.sid === null && row.rev === null);
        return row;
    }
    function validateElkLogs(data, provenance) {
        requireValue(isObject(data) && data.scope === "EXPLICIT_ELK_METADATA_READ_ONLY" && data.status === "CONNECTED" && data.error === null &&
            data.runtime_verified === false && data.source_review === "NOT_VERIFIED" && data.counts_as_accepted_alert === false && data.actions_created === 0 &&
            isElkTime(data.observed_at_utc) && data.provenance === provenance && Object.hasOwn(ELK_PROVENANCE, provenance) &&
            Number.isSafeInteger(data.total) && data.total >= 0 && Number.isInteger(data.count) && data.count >= 0 && data.count <= 100 &&
            Array.isArray(data.events) && data.events.length === data.count && data.total >= data.count);
        const query = data.query;
        requireValue(isObject(query) && query.provenance === provenance && query.time_field === "event.ingested" && isElkTime(query.start) && isElkTime(query.end) &&
            Date.parse(query.end) > Date.parse(query.start) && Date.parse(query.end) - Date.parse(query.start) <= 900000 &&
            Number.isInteger(query.limit) && query.limit >= 1 && query.limit <= 100 && data.count <= query.limit &&
            Array.isArray(query.indices) && query.indices.length > 0 && query.indices.length <= 8 && new Set(query.indices).size === query.indices.length && query.indices.every(elkIndex));
        const identifiers = elkSelectedIdentifiers(query.agent_id ?? "", query.rule_id ?? "");
        requireValue((!Object.hasOwn(query, "agent_id") || identifiers.agent_id !== null) && (!Object.hasOwn(query, "rule_id") || identifiers.rule_id !== null));
        const events = new Map();
        data.events.forEach(event => {
            const coordinates = isObject(event) && Object.hasOwn(event, "suricata");
            requireValue(isObject(event) && Object.keys(event).length === ELK_EVENT_KEYS.length + (coordinates ? 1 : 0) && ELK_EVENT_KEYS.every(key => Object.hasOwn(event, key)) &&
                isText(event.id, 128) && event.id.length > 0 && query.indices.includes(event.index) && !events.has(`${event.index}/${event.id}`) &&
                event.provenance === provenance && event.source_review === "NOT_VERIFIED" && event.counts_as_accepted_alert === false && event.incident_verdict === "UNRESOLVED" &&
                (event.timestamp === null || isElkTime(event.timestamp)) && isElkTime(event.received_at) && Date.parse(event.received_at) >= Date.parse(query.start) && Date.parse(event.received_at) <= Date.parse(query.end) &&
                (event.native_level === null || Number.isInteger(event.native_level) && event.native_level >= 0 && event.native_level <= 16) &&
                event.severity === null && event.rule_name === null && event.mitre_technique === null && event.host === null &&
                [event.source_ip, event.destination_ip].every(elkIP) && [event.source_port, event.destination_port].every(port => port === null || Number.isInteger(port) && port >= 0 && port <= 65535));
            requireValue((identifiers.agent_id === null || event.agent_id === identifiers.agent_id) &&
                (identifiers.rule_id === null || event.rule_id === identifiers.rule_id));
            ["agent_id", "agent_name", "manager_name", "rule_id", "protocol", "event_id", "source_record_sha256", "source_binding_id", "profile_sha256", "ingest_mode", "module", "dataset", "action"].forEach(key => requireValue(event[key] === null || isText(event[key], 128)));
            if (coordinates) validateElkCoordinates(event.suricata);
            events.set(`${event.index}/${event.id}`, event);
        });
        const intake = data.investigation_observations;
        requireValue(isObject(intake) && intake.schema_version === 1 && intake.scope === ELK_SCOPE && intake.status === "CONNECTED" &&
            intake.observed_at === data.observed_at_utc && isElkTime(intake.expires_at) && Date.parse(intake.expires_at) > Date.parse(intake.observed_at) &&
            Date.parse(intake.expires_at) - Date.parse(intake.observed_at) <= 60000 && Array.isArray(intake.rows) && intake.rows.length <= data.count &&
            Number.isInteger(intake.omitted_unbound_rows) && intake.omitted_unbound_rows >= 0 && intake.omitted_unbound_rows + intake.rows.length === data.count &&
            intake.model_calls === 0 && intake.actions_created === 0 && new Set(intake.rows.map(row => row.id)).size === intake.rows.length);
        intake.rows.forEach(row => {
            validateElkObservationRow(row); const event = events.get(`${row.index}/${row.document_id}`); requireValue(event && row.source_declared_provenance === provenance);
            const mappings = {event_id: "event_id", source_binding_id: "source_binding_id", profile_sha256: "profile_sha256", source_record_sha256: "source_record_sha256", ingest_mode: "ingest_mode", manager_timestamp: "timestamp", elk_ingested_at: "received_at", agent_id: "agent_id", agent_name: "agent_name", manager_name: "manager_name", rule_id: "rule_id", native_level: "native_level", src_ip: "source_ip", dst_ip: "destination_ip", src_port: "source_port", dst_port: "destination_port", protocol: "protocol"};
            requireValue(Object.entries(mappings).every(([key, field]) => row[key] === event[field]));
            requireValue((row.detection_coordinates_contract ?? null) === (event.suricata?.contract ?? null));
            if (event.suricata) requireValue(["timestamp", "sid", "rev"].every(key => row[key] === event.suricata[key]));
        });
        if (data.current_correlation) validateElkCorrelation(data.current_correlation, data);
        return data;
    }
    function validateElkCorrelation(value, data) {
        requireValue(isObject(value) && value.schema_version === 1 && value.scope === "CURRENT_ELK_OBSERVATION_GROUPS_AND_CORRELATION_CANDIDATES" &&
            ["CONNECTED", "UNAVAILABLE"].includes(value.status) && value.window_seconds === 900 && value.source_time_basis === "SOURCE_EVENT_TIMESTAMP_ONLY" &&
            value.model_calls === 0 && value.actions_created === 0 && value.runtime_verified === false && value.source_review === "NOT_VERIFIED" &&
            value.counts_as_accepted_alert === false && value.incident_verdict === "UNRESOLVED" &&
            [value.activity_groups, value.candidates, value.excluded].every(rows => Array.isArray(rows) && rows.length <= 100) &&
            Array.isArray(value.limitations) && value.limitations.every(item => isText(item, 1000)));
        if (value.status !== "CONNECTED") {
            requireValue(value.activity_groups.length === 0 && value.candidates.length === 0 && value.excluded.length === 0 && isText(value.reason_code, 80));
            return value;
        }
        const receipt = data.investigation_observations, rows = new Map(receipt.rows.map(row => [row.id, row])), seen = new Set(), groups = new Map(), candidates = new Map();
        requireValue(value.reason_code === null && HASH.test(value.snapshot_sha256) && value.observed_at === receipt.observed_at && value.expires_at === receipt.expires_at && data.total === data.count && receipt.omitted_unbound_rows === 0);
        value.activity_groups.forEach(group => {
            requireValue(isObject(group) && /^elk-group-[a-f0-9]{64}$/.test(group.group_id) && !groups.has(group.group_id) &&
                group.source_review === "NOT_VERIFIED" && group.counts_as_accepted_alert === false && group.incident_verdict === "UNRESOLVED" &&
                ["UNKNOWN", "SYNTHETIC"].includes(group.data_provenance) && Array.isArray(group.member_observation_ids) && group.member_observation_ids.length > 0 &&
                Array.isArray(group.candidate_ids) && group.candidate_ids.length <= 1 && isElkTime(group.source_time_start) && isElkTime(group.source_time_end));
            group.member_observation_ids.forEach(id => {
                const row = rows.get(id); requireValue(row && !seen.has(id) && row.detection_coordinates_contract === "SURICATA_ALERT_COORDINATES_V1" && row.timestamp !== null && row.sid !== null &&
                    row.src_ip === group.src_ip && row.dst_ip === group.dst_ip && row.src_ip !== null && row.dst_ip !== null &&
                    ["source_binding_id", "profile_sha256", "agent_id", "manager_name", "source_declared_provenance"].every(key => row[key] === group[key]) &&
                    group.data_provenance === (row.source_declared_provenance === "SYNTHETIC" ? "SYNTHETIC" : "UNKNOWN") &&
                    Date.parse(row.timestamp) <= Date.parse(value.observed_at) && Date.parse(value.observed_at) - Date.parse(row.timestamp) <= 900000);
                seen.add(id);
            }); groups.set(group.group_id, group);
        });
        value.candidates.forEach(candidate => {
            const group = groups.get(candidate.group_id);
            requireValue(group && /^elk-corr-[a-f0-9]{64}$/.test(candidate.candidate_id) && !candidates.has(candidate.candidate_id) && group.candidate_ids.includes(candidate.candidate_id) &&
                candidate.src_ip === group.src_ip && candidate.dst_ip === group.dst_ip && candidate.data_provenance === group.data_provenance &&
                candidate.source_review === "NOT_VERIFIED" && candidate.counts_as_accepted_alert === false && candidate.incident_verdict === "UNRESOLVED" &&
                candidate.activity_status === "SUSPICIOUS_ATTEMPT" && candidate.highest_severity === null && Array.isArray(candidate.stages) && candidate.stages.length >= 2 &&
                new Set(candidate.stages).size === candidate.stages.length && candidate.stages.every(stage => ["1. Reconnaissance", "2. Initial Access / Exploitation", "3. Command & Control / Execution", "4. Exfiltration"].includes(stage)) &&
                Array.isArray(candidate.member_observation_ids) && candidate.member_observation_ids.length >= 2 && new Set(candidate.member_observation_ids).size === candidate.member_observation_ids.length && candidate.member_observation_ids.every(id => group.member_observation_ids.includes(id)));
            candidates.set(candidate.candidate_id, candidate);
        });
        groups.forEach(group => requireValue(group.candidate_ids.every(id => candidates.has(id))));
        value.excluded.forEach(row => {
            requireValue(rows.has(row.observation_id) && !seen.has(row.observation_id) && ["SOURCE_COORDINATES_MISSING", "SOURCE_TIMESTAMP_MISSING", "SOURCE_TIMESTAMP_INVALID", "SOURCE_TIMESTAMP_PRECISION_UNSUPPORTED", "SOURCE_TIMESTAMP_OUTSIDE_CURRENT_WINDOW", "SOURCE_ADDRESS_MISSING", "SOURCE_SID_MISSING"].includes(row.reason_code));seen.add(row.observation_id);
        });requireValue(seen.size === rows.size);return value;
    }
    function renderElkCorrelation(root, data) {
        const value = data.current_correlation;
        if (!value) return;
        const panel = node("section", {className: "ed-panel", "aria-label": "ELK 관측 묶음"}, node("h3", {text: "함께 살펴볼 ELK 관측"}),
            node("p", {text: "같은 주소·수집 범위의 묶음입니다. 같은 사건·현재 자산 신원·침해로 확정하지 않습니다."}));
        root.append(panel);
        if (value.status !== "CONNECTED") {panel.append(node("p", {text: `현재 묶음 미제공 · ${value.reason_code}. 원 문서는 아래에서 확인할 수 있습니다.`}));return;}
        panel.append(node("p", {text: `관측 묶음 ${value.activity_groups.length}개 · 다단계 상관 후보 ${value.candidates.length}개 · 좌표/시간 조건 제외 ${value.excluded.length}건`}),
            node("p", {text: "원천 시각 기준 최근 15분 · 심각도 미제공 · 원천 미검토 · 침해 미판정"}));
        const rows = new Map(data.investigation_observations.rows.map(row => [row.id, row]));
        value.activity_groups.forEach(group => {
            const card = node("details", {className: "correlation-candidate"}, node("summary", {text: `${group.src_ip} → ${group.dst_ip} · ${group.member_observation_ids.length}건 · ${group.candidate_ids.length ? "규칙 기반 상관 후보 있음" : "다단계 조건 미충족"}`}),
                node("p", {text: `${group.source_time_start} ~ ${group.source_time_end} · Agent ${group.agent_id} · 선언 ${ELK_PROVENANCE[group.source_declared_provenance]} / 분석 ${group.data_provenance}`}));
            group.candidate_ids.forEach(id => card.append(node("p", {text: `규칙 분류: ${value.candidates.find(item => item.candidate_id === id).stages.join(" → ")} · 성공·침해 미확인`})));
            group.member_observation_ids.forEach(id => {const row = rows.get(id);card.append(node("div", {className: "correlation-member"},
                node("p", {text: `${row.timestamp} · SID ${row.sid} / rev ${row.rev ?? "미제공"} · ${row.src_port ?? "?"} → ${row.dst_port ?? "?"}`}),
                node("p", {text: `원 레코드 SHA-256: ${row.source_record_sha256}`}),
                node("button", {type: "button", className: "ed-button", "data-work-register-observation": id, text: "이 원관측 조사 접수"})));});
            const status = state.elkLogs.workStatus, view = state.elkLogs;
            if (elkSelectionFresh() && status?.summary && !status.loading && !status.error && status.selectionEpoch === view.epoch && status.expiryEpoch === view.expiryEpoch && status.workListEpoch === state.work.listEpoch) {
                const matched = status.summary.matches.filter(match => group.member_observation_ids.includes(match.subject_id));
                matched.forEach(match => card.append(node("button", {type: "button", className: "ed-button", "data-work-action": "open", "data-work-id": match.work_id,
                    text: `등록 업무·비교 열기 · ${match.work_id} · 개정 ${match.revision}`})));
            }
            card.append(node("p", {text: "각 원관측을 명시 등록한 뒤 조사 타임라인에서 비교 업무를 선택·저장하세요. 저장한 개정만 보고서와 AI 준비 근거에 연결하며 자동 접수·같은 사건 확정은 없습니다."}));
            panel.append(card);
        });
        if (value.excluded.length) panel.append(node("details", {}, node("summary", {text: "묶음 제외 사유"}), ...value.excluded.map(row => node("p", {text: `${row.observation_id} · ${row.reason_code}`}))));
    }
    function elkRegistrationAvailable(subject) {
        const view = state.elkLogs;
        return subject?.subject_type === "observation" && subject.origin === "unverified" && OBSERVATION_ID.test(subject.subject_id) &&
            !view.loading && !view.error && !view.expired && view.expiryDeadline !== null && performance.now() < view.expiryDeadline &&
            view.data?.investigation_observations.rows.some(row => row.id === subject.subject_id);
    }
    function cancelElkLogsRead() { const view = state.elkLogs; view.controller?.abort(); ++view.epoch; view.loading = false; }
    function clearElkLogs(expired = false) {
        const view = state.elkLogs; clearTimeout(view.expiryTimer); view.expiryTimer = null; view.expiryDeadline = null; view.data = null; view.expired = expired;
        view.workStatusController?.abort(); ++view.workStatusEpoch; view.workStatus = null;
        ++view.expiryEpoch; invalidateReceivedRegistration("ELK");
    }
    function expireElkLogs(epoch) {
        if (epoch !== state.elkLogs.expiryEpoch) return;
        clearElkLogs(true); renderElkLogs(); if (state.view === "work") renderInvestigationWork();
    }
    function elkSelectionFresh() {
        const view = state.elkLogs;
        return state.view === "collection" && view.data !== null && !view.loading && !view.error && !view.expired &&
            Number.isFinite(view.expiryDeadline) && performance.now() < view.expiryDeadline;
    }
    function summarizeElkWorkStatus(data, list) {
        validateWorkList(list);
        const counts = {not_registered: 0, NEW: 0, IN_PROGRESS: 0, WAITING: 0, CLOSED: 0, unconfirmed: 0}, matches = [];
        for (const selected of data.investigation_observations.rows) {
            const candidates = list.works.filter(work => work.context.subject_type === "observation" && work.context.subject_id === selected.id &&
                work.context.origin === "unverified");
            const exact = candidates.filter(work => {
                const context = work.context, native = context.native_facts.observation;
                return context.source_origin === "NOT_VERIFIED" && work.source_binding_status === "CURRENT" &&
                    work.current_context_sha256 === context.source_context_sha256 &&
                    ELK_NATIVE_KEYS.every(key => native[key] === selected[key]);
            });
            if (exact.length === 1 && candidates.length === 1) {
                const work = exact[0]; ++counts[work.status];
                matches.push({subject_id: selected.id, work_id: work.work_id, revision: work.revision, status: work.status});
            } else if (candidates.length === 0) ++counts.not_registered;
            else ++counts.unconfirmed;
        }
        return {selected_count: data.count, selection_total: data.total, eligible_count: data.investigation_observations.rows.length,
            unbound_count: data.investigation_observations.omitted_unbound_rows, counts, matches};
    }
    async function loadElkWorkStatus() {
        if (!elkSelectionFresh() || state.elkLogs.workStatus?.loading) return;
        const view = state.elkLogs, selected = view.data, selectionEpoch = view.epoch, expiryEpoch = view.expiryEpoch,
            workListEpoch = state.work.listEpoch, epoch = ++view.workStatusEpoch, controller = new AbortController();
        view.workStatusController?.abort(); view.workStatusController = controller;
        view.workStatus = {selectionEpoch, expiryEpoch, workListEpoch, loading: true, summary: null, error: null};
        const current = () => epoch === view.workStatusEpoch && view.data === selected && selectionEpoch === view.epoch &&
            expiryEpoch === view.expiryEpoch && workListEpoch === state.work.listEpoch && !controller.signal.aborted && elkSelectionFresh();
        renderElkLogs();
        try {
            const list = await fetchWorkJSON("", "GET", controller);
            if (!current()) return;
            view.workStatus.summary = summarizeElkWorkStatus(selected, list);
        } catch {
            if (!current()) return;
            view.workStatus.error = "업무 원장과의 대조를 확인하지 못했습니다. 미접수·업무 상태 수는 미확인이며0으로 대체하지 않습니다.";
        } finally {
            if (epoch === view.workStatusEpoch) { if (view.workStatus) view.workStatus.loading = false; renderElkLogs(); }
        }
    }
    function renderElkWorkStatus(root) {
        const view = state.elkLogs, status = view.workStatus, fresh = elkSelectionFresh(),
            current = fresh && status?.selectionEpoch === view.epoch && status.expiryEpoch === view.expiryEpoch && status.workListEpoch === state.work.listEpoch;
        const panel = node("section", {className: "iw-section", "aria-label": "선택 ELK 자료의 조사 업무 상태"});
        const load = node("button", {type: "button", className: "ed-button", "data-action": "elk-work-status-load", text: "선택 자료 조사 상태 조회"});
        load.disabled = !fresh || Boolean(current && status.loading);
        panel.append(node("h3", {text: "선택 자료의 조사 처리 현황"}),
            node("p", {text: "같은 원천·문서·해시와 정확히 연결된 로컬 업무의 조회 시점 상태입니다. 고유 탐지·침해·실측 승인 경보 수가 아닙니다."}),
            load);
        if (!current || !status.summary) {
            panel.append(node("p", {className: "panel-placeholder", text: current && status.loading ? "선택 자료를 업무 원장과 대조합니다." :
                current && status.error ? status.error : "조사 상태 미확인 · 신선한 ELK 조회 후 업무 상태를 명시 조회하세요. 이전 업무 수를 현재 값으로 표시하지 않습니다."}));
        } else {
            const summary = status.summary, c = summary.counts;
            panel.append(node("p", {text: `선택 반환 ${summary.selected_count}건 / 같은 조회 전체 ${summary.selection_total}건 · 정확한 접수 근거 ${summary.eligible_count}건 · 접수 근거 미확보 ${summary.unbound_count}건`}),
                node("p", {text: `미접수 ${c.not_registered}건 · 신규(NEW) ${c.NEW}건 · 조사중(IN_PROGRESS) ${c.IN_PROGRESS}건 · 대기(WAITING) ${c.WAITING}건 · 종료(CLOSED) ${c.CLOSED}건 · 결속 대조 미확인 ${c.unconfirmed}건`}));
            if (summary.selection_total > summary.selected_count) panel.append(node("p", {text: "반환된 선택 자료에 한정한 업무 수입니다. 조회 전체나 미표시 자료로 확대하지 않습니다."}));
            for (const match of summary.matches) panel.append(node("button", {type: "button", className: "ed-button", "data-work-action": "open",
                "data-work-id": match.work_id, text: `${WORK_STATUSES.includes(match.status) ? match.status : "미확인"} · 업무 ${match.work_id} · 개정 ${match.revision}`}));
        }
        root.append(panel);
    }
    function renderElkLogs() {
        const root = byId("elk-logs-root"); if (!root) return;
        const view = state.elkLogs; root.replaceChildren(); root.setAttribute("aria-busy", String(view.loading));
        if (view.loading) { root.append(node("p", {className: "panel-placeholder", text: "선택한 출처의 ELK metadata를 조회합니다."})); return; }
        if (!view.data) { root.append(node("p", {className: "panel-placeholder", text: view.error || (view.expired ? "선택 자료의 60초 유효시간이 지났습니다. 현재 수치·접수 가능 여부는 미확인입니다. 다시 명시 조회하세요." : "현재 ELK 조회는 미확인입니다. 선택 출처로 명시 조회하며 미구성·정지·실패를0건으로 바꾸지 않습니다.")})); return; }
        const data = view.data, query = data.query;
        root.append(node("p", {className: "panel-placeholder", text: `${ELK_PROVENANCE[data.provenance]} · 수신 metadata 문서 ${data.total}개 중 ${data.count}행. 실측 승인 경보·고유 사건·침해 집계가 아닙니다.`}),
            node("p", {text: `ELK 수신 시각 기준 · ${query.start} ~ ${query.end} · 최대 ${query.limit}행 · 자동 갱신 없음`}),
            node("p", {text: `정확한 선택 필터: Agent ID ${query.agent_id ?? "전체"} · 규칙 ID ${query.rule_id ?? "전체"} · Agent ID는 현재 자산 신원 증명이 아닙니다.`}),
            node("p", {text: `정확한 조회 대상: ${query.indices.join(", ")}`}),
            node("p", {}, node("a", {href: kibanaElkLink(data), target: "_blank", rel: "noopener noreferrer", text: "같은 기간·출처의 Kibana 6패널 열기"}),
                node("span", {text: " · "}), node("a", {href: kibanaElkLink(data, true), target: "_blank", rel: "noopener noreferrer", text: "같은 기간·필터의 Discover 열기"}),
                node("span", {text: " · 선택한 수신 기간·Agent/규칙 필터를 전달합니다. Kibana 기동·접속 성공을 확인한 것은 아닙니다."})),
            node("p", {text: "Manager 기록 시각과 EVE 원천 기록 시각을 구분합니다. 선택 좌표가 있는 문서에만 SID/rev를 표시합니다. 원문·원 Manager ID·자유 서명·PCAP·실측 승인·침해 판정은 별도입니다."}));
        renderElkWorkStatus(root);
        renderElkCorrelation(root, data);
        const table = node("table", {className: "data-table"}), head = node("tr");
        ["Manager 기록 / ELK 수신", "Agent", "Wazuh 규칙 / 원 level", "주소", "문서·해시", "조사"].forEach(label => head.append(node("th", {scope: "col", text: label})));
        table.append(node("thead", {}, head)); const body = node("tbody");
        data.events.forEach(event => {
            const received = data.investigation_observations.rows.find(row => row.document_id === event.id && row.index === event.index);
            const metadata = node("details", {}, node("summary", {text: "선택 metadata 보기"}), node("p", {text: `문서 ID: ${event.id}`}), node("p", {text: `원 레코드 SHA-256: ${event.source_record_sha256 || "미제공"}`}), node("p", {text: `선언 출처: ${ELK_PROVENANCE[event.provenance]}`}));
            if (event.suricata) metadata.append(node("p", {text: `EVE 원천 기록 시각: ${event.suricata.timestamp ?? "미제공"} · SID ${event.suricata.sid ?? "미제공"} / rev ${event.suricata.rev ?? "미제공"} · 프로토콜 ${event.protocol ?? "미제공"}`}),
                node("p", {text: "원천 metadata 좌표이며 실제 원 패킷·자산 신원·침해를 인증하지 않습니다."}));
            const action = received ? node("button", {type: "button", className: "ed-button", "data-work-register-observation": received.id, text: "ELK 자료 조사 접수"}) : node("span", {text: "결속 근거 미확인 · 접수 불가"});
            body.append(node("tr", {}, node("td", {}, node("p", {text: event.timestamp || "Manager 기록 시각 미제공"}), node("p", {text: event.received_at})),
                node("td", {text: `${event.agent_id || "ID 미제공"} · ${event.agent_name || "이름 미제공"}`}),
                node("td", {text: `${event.rule_id || "규칙 미제공"} · Wazuh level ${event.native_level === null ? "미제공" : event.native_level}`}),
                node("td", {text: `${event.source_ip || "미제공"} → ${event.destination_ip || "미제공"}`}), node("td", {}, metadata), node("td", {}, action)));
        });
        if (!data.events.length) body.append(node("tr", {}, node("td", {colspan: "6", text: "이 정확한 출처·기간에서 반환된 문서가 없습니다. 전체 수집 정상이나 안전을 뜻하지 않습니다."})));
        table.append(body); root.append(node("div", {className: "table-scroll"}, table));
    }
    async function loadElkLogs() {
        const view = state.elkLogs; if (state.view !== "collection" || view.loading) return;
        let window, identifiers;
        try { window = elkSelectedWindow(view.start, view.end); identifiers = elkSelectedIdentifiers(view.agentId, view.ruleId); }
        catch (error) { cancelElkLogsRead(); clearElkLogs(); view.error = error instanceof ViewError ? error.message : "UTC 조회 기간을 확인하세요."; renderElkLogs(); return; }
        cancelElkLogsRead(); clearElkLogs(); const controller = new AbortController(), epoch = ++view.epoch, expiryEpoch = ++view.expiryEpoch;
        const selected = view.provenance, selectedStart = view.start, selectedEnd = view.end, selectedAgent = view.agentId, selectedRule = view.ruleId, requestedAt = performance.now(),
            current = () => epoch === view.epoch && state.view === "collection" && selected === view.provenance && selectedStart === view.start && selectedEnd === view.end && selectedAgent === view.agentId && selectedRule === view.ruleId;
        view.controller = controller; view.loading = true; view.error = null; renderElkLogs();
        try {
            const params = new URLSearchParams({limit: "50", provenance: selected, time_field: "event.ingested"});
            if (window) { params.set("start", window.start); params.set("end", window.end); }
            if (identifiers.agent_id !== null) params.set("agent_id", identifiers.agent_id);
            if (identifiers.rule_id !== null) params.set("rule_id", identifiers.rule_id);
            const data = validateElkLogs(await fetchJSON(`/api/elk/events?${params}`, controller), selected);
            if (window) requireValue(elkTimeEqual(data.query.start, window.start) && elkTimeEqual(data.query.end, window.end));
            requireValue((data.query.agent_id ?? null) === identifiers.agent_id && (data.query.rule_id ?? null) === identifiers.rule_id);
            if (!current() || controller.signal.aborted) return;
            const remaining = Math.min(60000, Date.parse(data.investigation_observations.expires_at) - Date.parse(data.observed_at_utc)) - Math.max(0, performance.now() - requestedAt);
            if (remaining <= 0) { expireElkLogs(expiryEpoch); return; }
            view.data = data; view.expiryDeadline = performance.now() + remaining; view.expiryTimer = setTimeout(() => expireElkLogs(expiryEpoch), remaining);
        } catch {
            if (!current() || controller.signal.aborted && controller.signal.reason !== "timeout") return;
            clearElkLogs(); view.error = "ELK 조회를 확인하지 못했습니다. 현재 수치·접수 가능 여부는 미확인이며 예시·이전 값으로 대체하지 않습니다.";
        } finally { if (current()) { view.loading = false; renderElkLogs(); } }
    }
    const WORK_SCOPE = "LOCAL_INVESTIGATION_WORK_ONLY";
    const WORK_ID = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;
    const WORK_STATUSES = ["NEW", "IN_PROGRESS", "WAITING", "CLOSED"];
    const WORK_CRITICALITY = ["UNKNOWN", "STANDARD", "IMPORTANT", "CRITICAL"];
    const WORK_EXPOSURE = ["UNKNOWN", "INTERNAL", "EXTERNAL"];
    const WORK_LEVELS = ["SOURCE_REVIEW", "CONTEXT_REVIEW", "HIGH", "URGENT", "NORMAL", "ROUTINE"];
    const WORK_QUESTION_STATUSES = ["NOT_STARTED", "IN_PROGRESS", "EVIDENCE_RECORDED", "UNKNOWN"];
    function workAuthority(data) {
        const a = data.authority;
        requireValue(data.scope === WORK_SCOPE && isObject(a) && a.principal_trust === "LOCAL_SELF_REPORTED" &&
            a.scope === "INVESTIGATION_WORK_ONLY" && a.actions_created === 0 && Array.isArray(a.approval_requests) &&
            a.approval_requests.length === 0 && a.case_verdict_changed === false && a.knowledge_promoted === false);
    }
    function workRefs(value) { requireValue(Array.isArray(value) && value.length <= 128 && value.every(item => isText(item, 512) && item.length > 0)); }
    function validateWorkContext(c, expected = null) {
        requireValue(isObject(c) && ["case", "asset", "observation"].includes(c.subject_type) && CASE_ID.test(c.subject_id) &&
            ["measured", "unverified", "synthetic"].includes(c.origin) && (c.subject_type !== "case" || c.origin === "measured") &&
            [HISTORY, "NOT_VERIFIED", "SYNTHETIC", "MIXED"].includes(c.source_origin) && isText(c.title, 256) && c.title.length > 0 &&
            HASH.test(c.source_context_sha256) && isObject(c.native_facts) && Array.isArray(c.signals) && c.signals.length <= 128 &&
            (c.observed_at === null || (c.subject_type === "observation" && c.native_facts.observation?.source_scope === ELK_SCOPE ? isElkTime(c.observed_at) : isTime(c.observed_at))));
        workRefs(c.evidence_refs); c.signals.forEach(signal => { requireValue(isObject(signal) && isText(signal.kind, 80)); workRefs(signal.refs); });
        if (c.subject_type === "observation") {
            const facts = c.native_facts, observation = facts.observation;
            requireValue(OBSERVATION_ID.test(c.subject_id) && c.origin === "unverified" && c.source_origin === "NOT_VERIFIED" &&
                facts.source_review === "NOT_VERIFIED" && facts.counts_as_accepted_alert === false && facts.incident_verdict === "UNRESOLVED" &&
                isTime(facts.observed_at_utc) && isObject(observation) && !Object.hasOwn(observation, "id") &&
                (observation.signature_withheld === undefined || typeof observation.signature_withheld === "boolean" && (!observation.signature_withheld || observation.signature === null)));
            const projected = {...observation, id: c.subject_id};
            if (observation.source_scope === ELK_SCOPE) {
                requireValue(c.signals.length === 0 && c.evidence_refs.length === 1 && c.evidence_refs[0] === c.subject_id && c.observed_at === observation.timestamp);
                validateElkObservationRow(projected);
            } else if (observation.source_scope === "MANAGER_SSH_AUTH_METADATA_ONLY") {
                requireValue(c.signals.length === 0 && c.evidence_refs.length === 1 && c.evidence_refs[0] === c.subject_id);
                validateAuthenticationObservationRow(projected);
            } else if (observation.identity_basis === "MANAGER_EVENT_AND_SOURCE_IDENTITY") {
                requireValue(c.signals.length === 0 && c.evidence_refs.length === 1 && c.evidence_refs[0] === c.subject_id);
                validateServiceObservationRow(projected);
            } else if (["AI_DECEPTION_CANARY_LEAK", "AI_DECEPTION_CANARY_CHECKED"].includes(observation.signature) && HASH.test(facts.canary_sha256)) {
                const keys = ["manager_alert_id", "manager_timestamp", "rule_id", "native_level", "signature", "timestamp",
                    "synthetic_marker_present", "unknown_marker_present", "source_review", "counts_as_accepted_alert"];
                requireValue(Object.keys(observation).length === keys.length && keys.every(key => Object.hasOwn(observation, key)) &&
                    /^\d{1,20}\.\d{1,20}$/.test(observation.manager_alert_id) && isTime(observation.manager_timestamp) &&
                    observation.rule_id === (observation.signature === "AI_DECEPTION_CANARY_CHECKED" ? "100135" : "100136") &&
                    observation.native_level === (observation.signature === "AI_DECEPTION_CANARY_CHECKED" ? 3 : 10) && observation.timestamp === null &&
                    typeof observation.synthetic_marker_present === "boolean" && typeof observation.unknown_marker_present === "boolean" &&
                    observation.source_review === "NOT_VERIFIED" && observation.counts_as_accepted_alert === false &&
                    [true, false, null].includes(facts.model_executed) && c.signals.length === 0 &&
                    c.evidence_refs.length === 1 && c.evidence_refs[0] === c.subject_id);
            } else {
                delete projected.signature_withheld;
                validateReceivedRow(projected);
            }
        }
        if (expected) requireValue(["subject_type", "subject_id", "origin"].every(key => c[key] === expected[key])); return c;
    }
    function validateWorkPriority(p) {
        requireValue(isObject(p) && p.version === "WORK_PRIORITY_V1" && WORK_LEVELS.includes(p.level) && p.context_authority === "LOCAL_SELF_REPORTED" &&
            Array.isArray(p.reasons) && p.reasons.length <= 64 && Array.isArray(p.missing_criteria) && p.missing_criteria.length <= 64 && p.missing_criteria.every(value => isText(value, 512)));
        p.reasons.forEach(reason => { requireValue(isObject(reason) && isText(reason.code, 128) && isText(reason.text, 2000)); workRefs(reason.evidence_refs); });
    }
    function validateWorkRow(row, view = false) {
        requireValue(isObject(row) && WORK_ID.test(row.work_id) && Number.isSafeInteger(row.revision) && row.revision > 0 && WORK_STATUSES.includes(row.status) &&
            isText(row.actor, 80) && row.actor.trim().length > 0 && isText(row.reason, 2000) && row.reason.trim().length > 0 &&
            WORK_CRITICALITY.includes(row.manual_criticality) && WORK_EXPOSURE.includes(row.exposure));
        for (const key of ["assignee", "next_action", "closure_summary", "context_reason"]) requireValue(row[key] === null || isText(row[key], key === "assignee" ? 80 : 2000));
        requireValue(isTime(row.recorded_at_utc ?? row.updated_at_utc)); validateWorkContext(row.context); validateWorkPriority(row.priority);
        if (view) { requireValue(["CURRENT", "STALE", "UNAVAILABLE"].includes(row.source_binding_status) && (row.current_context_sha256 === null || HASH.test(row.current_context_sha256)));
            validateWorkPriority(row.recorded_priority); if (row.source_binding_status !== "CURRENT") requireValue(row.priority.level === "SOURCE_REVIEW"); }
        return row;
    }
    function validateWorkList(data) {
        workAuthority(data); requireValue(data.store_status === "AVAILABLE" && typeof data.writable === "boolean" && data.priority_policy_version === "WORK_PRIORITY_V1" &&
            Array.isArray(data.works) && data.works.length <= 1000 && isObject(data.counts)); data.works.forEach(row => validateWorkRow(row, true));
        requireValue(new Set(data.works.map(row => row.work_id)).size === data.works.length);
        for (const [key, status] of [["new", "NEW"], ["in_progress", "IN_PROGRESS"], ["waiting", "WAITING"], ["closed", "CLOSED"]]) requireValue(data.counts[key] === data.works.filter(row => row.status === status).length);
        requireValue(data.counts.total === data.works.length);
        if (data.followup_summary !== undefined && data.followup_summary !== null) {
            try { validateWorkFollowupSummary(data.followup_summary, data.works); }
            catch { return {...data, followup_summary: null, followupSummaryError: true}; }
        }
        return data;
    }
    function validateWorkFollowupSummary(summary, works) {
        requireValue(isObject(summary) && summary.scope === "LOCAL_INVESTIGATION_FOLLOWUP_ONLY" &&
            summary.candidate_scope === "RETAINED_OBSERVATION_CANDIDATES_ONLY" && ["AVAILABLE", "NOT_CONFIGURED", "PARTIAL"].includes(summary.candidates_status) &&
            summary.question_scope === "SAVED_ANSWERS_NOT_CURRENT_REVIEW_ATTESTATION" &&
            summary.candidate_binding_scope === "STORED_PROPOSALS_NOT_CURRENT_REVIEW_ATTESTATION" && summary.active_work_only === true &&
            summary.actions_created === 0 && isObject(summary.question_counts) &&
            ["saved", "not_started", "in_progress", "evidence_recorded", "unknown"].every(key => isCount(summary.question_counts[key])) &&
            summary.question_counts.saved === summary.question_counts.not_started + summary.question_counts.in_progress + summary.question_counts.evidence_recorded + summary.question_counts.unknown &&
            (summary.candidate_count === null || isCount(summary.candidate_count)) && Array.isArray(summary.unresolved_work_ids) && Array.isArray(summary.proposal_work_ids));
        const known = new Set(works.filter(work => work.status !== "CLOSED").map(work => work.work_id));
        for (const ids of [summary.unresolved_work_ids, summary.proposal_work_ids]) requireValue(ids.length <= works.length &&
            new Set(ids).size === ids.length && ids.every(id => WORK_ID.test(id) && known.has(id)));
        requireValue(summary.unresolved_work_ids.length <= summary.question_counts.not_started + summary.question_counts.in_progress + summary.question_counts.unknown &&
            (summary.candidate_count === null || summary.proposal_work_ids.length <= summary.candidate_count) &&
            (summary.candidates_status !== "AVAILABLE" || summary.candidate_count !== null) &&
            (summary.candidates_status !== "NOT_CONFIGURED" || summary.candidate_count === null && summary.proposal_work_ids.length === 0) &&
            summary.proposal_work_ids.every(id => works.some(work => work.work_id === id && work.context.subject_type === "observation" && work.context.origin === "unverified")));
    }
    function validateWorkDetail(data, id = null, subject = null) {
        workAuthority(data); requireValue(data.store_status === "AVAILABLE" && typeof data.writable === "boolean"); validateWorkRow(data.work, true);
        if (id) requireValue(data.work.work_id === id); if (subject) validateWorkContext(data.work.context, subject);
        requireValue(Array.isArray(data.history) && data.history.length > 0 && data.history.length <= 1000);
        data.history.forEach((row, index) => {
            validateWorkRow(row); validateWorkContext(row.context, data.work.context);
            requireValue(row.work_id === data.work.work_id && row.revision === index + 1 && row.context.source_context_sha256 === data.work.context.source_context_sha256);
        });
        requireValue(data.history.length === data.work.revision); return data;
    }
    function newWorkForm(row = null, actor = "") { return {actor, reason: "", status: row?.status || "NEW", assignee: row?.assignee || "", next_action: row?.next_action || "",
        closure_summary: row?.closure_summary || "", manual_criticality: row?.manual_criticality || "UNKNOWN", exposure: row?.exposure || "UNKNOWN", context_reason: row?.context_reason || ""}; }
    function resetWorkHandoff() {
        const work = state.work; work.handoffController?.abort(); ++work.handoffEpoch;
        work.handoff = null; work.handoffLoading = false; work.handoffError = null;
    }
    function resetWorkObservation() {
        resetWorkObservationFeedback();
        const work = state.work; work.observationController?.abort(); ++work.observationEpoch;
        work.observationController = null; work.observationIntel = null;
    }
    function resetWorkObservationFeedback() {
        const work = state.work; work.feedbackController?.abort(); ++work.feedbackEpoch;
        work.feedbackController = null; work.observationFeedback = null;
    }
    function workObservationFeedbackCurrent(id, epoch) {
        const work = state.work, view = work.observationFeedback, row = work.detail?.work;
        return state.view === "work" && epoch === work.feedbackEpoch && !work.detailLoading && !work.saving && work.selected === id &&
            row?.work_id === id && row.context.subject_type === "observation" && row.context.origin === "unverified" &&
            view?.workId === id && view.workRevision === row.revision && view.sourceSha === row.context.source_context_sha256;
    }
    function unsavedWorkObservationContext(row) {
        const form = state.work.editForm;
        if (!form) return false;
        const original = newWorkForm(row, form.actor);
        return ["status", "assignee", "next_action", "closure_summary", "manual_criticality", "exposure", "context_reason"].some(key =>
            String(form[key] ?? "").trim() !== String(original[key] ?? "").trim());
    }
    async function fetchWorkObservationFeedback(id, method, controller, payload = null) {
        requireValue(WORK_ID.test(id) && ["GET", "POST"].includes(method));
        const timeout = setTimeout(() => controller.abort("timeout"), 15000);
        try {
            const options = {method, headers: {Accept: "application/json"}, cache: "no-store", credentials: "same-origin", redirect: "error", signal: controller.signal};
            if (method === "POST") { options.headers["Content-Type"] = "application/json"; options.headers["X-Aegis-Review"] = "local"; options.body = JSON.stringify(payload); }
            const response = await fetch(`/api/console/investigation-work/${id}/improvements`, options);
            if (!response.ok) {
                const error = new ViewError(response.status === 409 ? "업무 개정이나 검토·답변 근거가 바뀌었습니다. 입력을 유지한 채 후보 근거를 다시 조회하세요." : response.status === 422 ? "후보 입력 범위를 확인하세요." :
                    response.status === 401 || response.status === 403 ? "이 경로에서 후보를 작성할 권한을 확인하지 못했습니다." : "개선 후보의 근거·저장소를 확인하지 못했습니다. 업무와 이전 기록은 유지됩니다.");
                error.status = response.status; throw error;
            }
            const length = response.headers.get("Content-Length"); requireValue(length === null || /^\d+$/.test(length) && Number(length) <= 700000);
            const body = await response.text(); requireValue(body.length <= 700000);
            try { return JSON.parse(body); } catch { throw new ViewError("개선 후보 응답 형식을 확인하지 못했습니다."); }
        } catch (error) {
            if (controller.signal.aborted && controller.signal.reason !== "timeout") throw error;
            if (error instanceof ViewError) throw error;
            throw new ViewError("개선 후보 요청 결과를 확인하지 못했습니다. 입력을 유지하며 자동으로 재요청하지 않습니다.");
        } finally { clearTimeout(timeout); }
    }
    const RECORD_INQUIRY_CONTRACT = "READ_ONLY_RECORD_INQUIRY_V1";
    function observationQuestionInquiry(question) {
        const inquiry = question.investigation;
        if (inquiry === undefined) return null;
        requireValue(isObject(inquiry) && Object.keys(inquiry).length === (["RECORD_PLAN_SELECTION_V1", "RECORD_PLAN_SELECTION_V2", "RECORD_PLAN_SELECTION_V3"].includes(inquiry.contract) ? 5 : 4) &&
            ["contract", "record_type", "correlate_by", "purpose"].every(key => Object.hasOwn(inquiry, key)) &&
            [RECORD_INQUIRY_CONTRACT, "RECORD_PLAN_SELECTION_V1", "RECORD_PLAN_SELECTION_V2", "RECORD_PLAN_SELECTION_V3"].includes(inquiry.contract));
        for (const key of ["record_type", "correlate_by", "purpose"]) requireValue(
            isText(inquiry[key], 160) && inquiry[key].length >= 6 && inquiry[key] === inquiry[key].trim() &&
            /[가-힣]/.test(inquiry[key]) && /^[가-힣A-Za-z0-9 .,:?/_()+-]+$/.test(inquiry[key]));
        if (["RECORD_PLAN_SELECTION_V1", "RECORD_PLAN_SELECTION_V2", "RECORD_PLAN_SELECTION_V3"].includes(inquiry.contract)) {
            const selected = inquiry.selection;
            requireValue(isObject(selected) && Object.keys(selected).length === (inquiry.contract === "RECORD_PLAN_SELECTION_V3" ? 8 : inquiry.contract === "RECORD_PLAN_SELECTION_V2" ? 6 : 5) &&
                ["plan_id", "plan_sha256", "guide", "record_availability", "reference_gaps"].every(k => Object.hasOwn(selected, k)) &&
                /^P[1-4]$/.test(selected.plan_id) && HASH.test(selected.plan_sha256) &&
                selected.record_availability === "NOT_VERIFIED" && isObject(selected.guide) &&
                selected.guide.scope === "APPLICATION_AUTHORED_GUIDANCE_NOT_EVENT_EVIDENCE" &&
                isObject(selected.reference_gaps) && Object.keys(selected.reference_gaps).every(k => question.evidence_refs.includes(k)));
            if (["RECORD_PLAN_SELECTION_V2", "RECORD_PLAN_SELECTION_V3"].includes(inquiry.contract)) requireValue(question.question === selected.question);
            if (inquiry.contract === "RECORD_PLAN_SELECTION_V3") {
                requireValue(Array.isArray(selected.reason_options) && selected.reason_options.length >= 1 && selected.reason_options.length <= 3 &&
                    Array.isArray(selected.reason_ids) && selected.reason_ids.length >= 1 && selected.reason_ids.length <= 2 &&
                    new Set(selected.reason_ids).size === selected.reason_ids.length);
                const allowed = selected.reason_options.map(o => {
                    requireValue(isObject(o) && Object.keys(o).length === 6 && /^P[1-4]B[1-3]$/.test(o.id) &&
                        question.evidence_refs.includes(o.reference_id) && isText(o.text, 160) &&
                        ["NOT_VERIFIED", "NOT_ESTABLISHED", "NOT_PROVIDED"].includes(o.state));
                    return o.id;
                });
                requireValue(selected.reason_ids.every(id => allowed.includes(id)));
                const text = selected.reason_options.filter(o => selected.reason_ids.includes(o.id)).map(o => o.text).join(" ");
                requireValue(question.reason === `근거: ${text}`);
            }
        } else requireValue(question.reason === inquiry.purpose);
        return inquiry;
    }
    function planGapText(gaps) {
        const names = {timestamp: "원천 발생 시각", manager_timestamp: "Manager 기록 시각", elk_ingested_at: "ELK 수신 시각", manager_alert_id: "원 경보 ID", agent_id: "Agent ID", src_ip: "출발지 주소", dst_ip: "목적지 주소", src_port: "출발지 포트", dst_port: "목적지 포트", protocol: "프로토콜", sid: "SID", rev: "규칙 개정", event_coordinates: "사건 좌표"};
        return Object.entries(gaps).map(([ref, value]) => `${ref}: ` + (Array.isArray(value) ? value : [value]).map((row, i) =>
            (Array.isArray(value) ? `관측 ${i + 1} · ` : "") + Object.entries(row).filter(([, status]) => status !== "PROVIDED_METADATA").map(([key]) => names[key] || key).join(", ")).join(" / ") + " 미제공").join("; ");
    }
    function modelQuestionDetailNodes(question, className = "", legacyPrefix = "") {
        const inquiry = observationQuestionInquiry(question);
        if (inquiry === null) return [node("p", {className, text: legacyPrefix + question.reason})];
        const detail = [["기록 종류", "record_type"], ["연결 기준", "correlate_by"], ["확인 목적", "purpose"]].map(
            ([label, key]) => node("p", {className, text: `${label} · ${inquiry.selection ? "앱 작성 미실행 절차" : "모델 원문"}: ${inquiry[key]}`}));
        if (inquiry.selection) detail.push(node("p", {className, text: `모델 선택 ${inquiry.selection.plan_id} · ${inquiry.contract === "RECORD_PLAN_SELECTION_V3" ? "선택 근거에서 앱이 변환한 이유" : "이유"}: ${question.reason}`}),
            node("p", {className, text: `근거별 제공 여부 · 수집 확인 아님: ${planGapText(inquiry.selection.reference_gaps)}`}));
        return detail;
    }
    function sameQuestionInquiry(first, second) {
        if (first === undefined || second === undefined) return first === second;
        const equal = (a, b) => a === b || (isObject(a) && isObject(b) && Object.keys(a).length === Object.keys(b).length &&
            Object.keys(a).every(k => Object.hasOwn(b, k) && equal(a[k], b[k]))) ||
            (Array.isArray(a) && Array.isArray(b) && a.length === b.length && a.every((v, i) => equal(v, b[i])));
        return equal(first, second);
    }
    function validateObservationFeedbackQuestions(questions) {
        requireValue(Array.isArray(questions) && questions.length <= 8 && new Set(questions.map(item => item?.question_id)).size === questions.length);
        questions.forEach(item => {
            requireValue(isObject(item) && HASH.test(item.question_id) && isText(item.question, 1000) && item.question.trim().length > 0 &&
                isText(item.reason, 1000) && item.reason.trim().length > 0 && WORK_QUESTION_STATUSES.includes(item.status) &&
                (item.answer === null || isText(item.answer, 2000)));
            observationQuestionInquiry(item);
            workRefs(item.evidence_refs); workRefs(item.answer_evidence_refs);
            requireValue(item.evidence_refs.length > 0 && item.evidence_refs.length <= 16 && item.answer_evidence_refs.length <= 16 &&
                new Set(item.evidence_refs).size === item.evidence_refs.length && new Set(item.answer_evidence_refs).size === item.answer_evidence_refs.length &&
                item.answer_evidence_refs.every(ref => item.evidence_refs.includes(ref)));
            if (item.status === "NOT_STARTED") requireValue(item.answer === null && item.answer_evidence_refs.length === 0);
            if (item.status === "UNKNOWN") requireValue(typeof item.answer === "string" && item.answer.trim().length > 0);
            if (item.status === "EVIDENCE_RECORDED") requireValue(typeof item.answer === "string" && item.answer.trim().length > 0 && item.answer_evidence_refs.length > 0);
        });
    }
    function observationFeedbackAnswersReady(questions) {
        return questions.length === 2 && questions.every(item => ["UNKNOWN", "EVIDENCE_RECORDED"].includes(item.status) && typeof item.answer === "string" && item.answer.trim().length > 0);
    }
    function validatePublishedObservationFollowup(value, data, row) {
        if (value === undefined || value === null) return;
        requireValue(isObject(value) && value.schema_version === 1 && value.scope === "PUBLISHED_OBSERVATION_FOLLOWUP_PROCEDURE_ONLY" &&
            value.status === "AVAILABLE" && value.publication_status === "PUBLISHED_PROCEDURE_TEXT_ONLY" &&
            value.work_id === row.work_id && value.work_id === "50b41d07-a8ae-4058-805e-4ccac64b38cb" &&
            value.candidate_id === "d8e9953aed589c3febec8e6b1129c12b90b52b6db4941c351e6d0d6c92f3c1fa" &&
            ["CURRENT", "STALE", "UNAVAILABLE"].includes(value.candidate_binding_status) &&
            isObject(value.original_playbook) && value.original_playbook.path === OBSERVATION_PLAYBOOK &&
            value.original_playbook.route_id === OBSERVATION_PLAYBOOK_ROUTE && value.original_playbook.sha256 === OBSERVATION_SECTION_REFERENCE_SHA &&
            isObject(value.published_playbook) && value.published_playbook.path === "playbooks/supplements/04_observation_evidence_scope_2026-11-29.md" &&
            value.published_playbook.route_id === "04-observation-evidence-scope" &&
            value.published_playbook.sha256 === "95dc534e00c49daa1f91d1cfe080e2e18a20d4716422e99c837e833856d11ede" && value.published_playbook.bytes === 6955 &&
            isObject(value.review) && value.review.reviewer === "Codex" && value.review.principal_trust === "LOCAL_SELF_REPORTED" &&
            value.review.scope === "PROCEDURE_TEXT_REVIEW_AND_PUBLICATION_ONLY" && value.review.authenticated_approval === false &&
            value.source_origin === "NOT_VERIFIED" && value.source_review === "NOT_VERIFIED" && value.current_identity === "UNKNOWN" &&
            value.incident_verdict === "UNRESOLVED" && value.effectiveness === "UNKNOWN" && value.candidate_status === "PROPOSAL_ONLY" &&
            value.candidate_applied === false && value.knowledge_promoted === false && value.rule_changes === false && value.new_evidence_created === false &&
            value.actions_created === 0 && value.model_calls === 0 && Array.isArray(value.approval_requests) && value.approval_requests.length === 0 &&
            Array.isArray(value.limitations) && value.limitations.length <= 8 && value.limitations.every(item => isText(item, 1000)));
        const candidate = data.candidates.find(item => item.record.candidate_id === value.candidate_id);
        requireValue(candidate && candidate.record.work_id === value.work_id && candidate.binding_status === value.candidate_binding_status &&
            candidate.record.playbook.sha256 === value.original_playbook.sha256);
    }
    function validateWorkObservationFeedback(data, row) {
        requireValue(isObject(data) && data.schema_version === 1 && data.scope === "OBSERVATION_INVESTIGATION_FEEDBACK_ONLY" &&
            row.context.subject_type === "observation" && row.context.origin === "unverified" && data.work_id === row.work_id && data.work_revision === row.revision &&
            data.observation_id === row.context.subject_id && data.source_context_sha256 === row.context.source_context_sha256 && data.source_origin === "NOT_VERIFIED" &&
            ["AVAILABLE", "NOT_ACCEPTED", "UNAVAILABLE", "STALE", "NOT_CONFIGURED"].includes(data.basis_status) &&
            (data.basis_sha256 === null || HASH.test(data.basis_sha256)) && typeof data.candidate_writable === "boolean" &&
            Array.isArray(data.allowed_kinds) && data.allowed_kinds.length <= 1 && data.allowed_kinds.every(kind => kind === "PLAYBOOK_UPDATE") &&
            Array.isArray(data.candidates) && data.candidates.length <= 128 && data.actions_created === 0 &&
            Array.isArray(data.approval_requests) && data.approval_requests.length === 0 &&
            isObject(data.playbook) && data.playbook.path === OBSERVATION_PLAYBOOK && data.playbook.route_id === OBSERVATION_PLAYBOOK_ROUTE &&
            (data.playbook.sha256 === null || HASH.test(data.playbook.sha256)));
        validateObservationFeedbackQuestions(data.questions);
        if (data.basis_status === "AVAILABLE") requireValue(HASH.test(data.basis_sha256) && HASH.test(data.playbook.sha256) && observationFeedbackAnswersReady(data.questions));
        if (data.candidate_writable) requireValue(data.basis_status === "AVAILABLE" && row.status !== "CLOSED" && data.allowed_kinds.length === 1);
        if (data.playbook.sha256 === null) requireValue(data.basis_status === "UNAVAILABLE" && data.candidate_writable === false);
        requireValue(new Set(data.candidates.map(item => item?.record?.candidate_id)).size === data.candidates.length);
        data.candidates.forEach(item => {
            const record = item.record;
            requireValue(isObject(item) && ["CURRENT", "STALE", "UNAVAILABLE"].includes(item.binding_status) && isObject(record) &&
                record.schema_version === 1 && record.scope === "REVIEWED_OBSERVATION_IMPROVEMENT_CANDIDATE" && record.source_origin === "NOT_VERIFIED" &&
                record.work_id === row.work_id && record.observation_id === row.context.subject_id && Number.isSafeInteger(record.work_revision) &&
                record.work_revision > 0 && record.work_revision <= row.revision && HASH.test(record.candidate_id) && isTime(record.created_at_utc) &&
                record.kind === "PLAYBOOK_UPDATE" && record.status === "PROPOSAL_ONLY" && record.applied === false && record.actions_created === 0 &&
                record.case_verdict_changed === false && record.knowledge_promoted === false && record.counts_as_accepted_alert === false && record.incident_verdict === "UNRESOLVED" &&
                Array.isArray(record.approval_requests) && record.approval_requests.length === 0 && REVIEW_ID.test(record.review_id) &&
                record.reviewer_trust === "LOCAL_SELF_REPORTED" && isText(record.reviewer, 80) && record.reviewer.trim().length > 0 &&
                ["source_context_sha256", "basis_sha256", "intelligence_context_sha256", "draft_sha256", "input_sha256", "runtime_proof_sha256", "review_entry_sha256", "question_basis_sha256", "answers_sha256", "references_sha256"].every(key => HASH.test(record[key])) &&
                ["lesson", "proposed_change", "expected_result"].every(key => isText(record[key], 2000) && record[key].trim().length > 0) &&
                isObject(record.playbook) && record.playbook.path === OBSERVATION_PLAYBOOK && record.playbook.route_id === OBSERVATION_PLAYBOOK_ROUTE && HASH.test(record.playbook.sha256));
            validateObservationFeedbackQuestions(record.questions); requireValue(observationFeedbackAnswersReady(record.questions));
            if (item.binding_status === "CURRENT") requireValue(data.basis_status === "AVAILABLE" && record.work_revision === row.revision &&
                record.source_context_sha256 === data.source_context_sha256 && record.basis_sha256 === data.basis_sha256 && record.playbook.sha256 === data.playbook.sha256 &&
                record.questions.length === data.questions.length && record.questions.every((question, index) => {
                    const current = data.questions[index];
                    return ["question_id", "question", "reason", "status", "answer"].every(key => question[key] === current[key]) &&
                        sameQuestionInquiry(question.investigation, current.investigation) &&
                        JSON.stringify(question.evidence_refs) === JSON.stringify(current.evidence_refs) && JSON.stringify(question.answer_evidence_refs) === JSON.stringify(current.answer_evidence_refs);
                }));
        });
        validatePublishedObservationFollowup(data.published_followup, data, row);
        return data;
    }
    async function loadWorkObservationFeedback() {
        const work = state.work, row = work.detail?.work;
        if (state.view !== "work" || !row || row.context.subject_type !== "observation" || work.detailLoading || work.saving || work.feedbackMutations.has(row.work_id)) return;
        const previous = work.observationFeedback;
        const retained = previous?.workId === row.work_id && previous.workRevision === row.revision && previous.sourceSha === row.context.source_context_sha256 ? previous.data : null;
        resetWorkObservationFeedback(); const controller = new AbortController(), epoch = work.feedbackEpoch;
        work.feedbackController = controller; work.observationFeedback = {workId: row.work_id, workRevision: row.revision, sourceSha: row.context.source_context_sha256,
            data: retained, loading: true, error: null, notice: null, needsRefresh: true}; renderInvestigationWork();
        try {
            const data = await fetchWorkObservationFeedback(row.work_id, "GET", controller);
            if (!workObservationFeedbackCurrent(row.work_id, epoch) || controller.signal.aborted) return;
            work.observationFeedback.data = validateWorkObservationFeedback(data, row); work.observationFeedback.needsRefresh = false;
        } catch (error) {
            if (!workObservationFeedbackCurrent(row.work_id, epoch) || controller.signal.aborted && controller.signal.reason !== "timeout") return;
            work.observationFeedback.error = error instanceof ViewError ? error.message : "검토 답변과 후보 근거를 확인하지 못했습니다.";
        } finally { if (workObservationFeedbackCurrent(row.work_id, epoch)) { work.observationFeedback.loading = false; renderInvestigationWork(); } }
    }
    async function createWorkObservationFeedback() {
        const work = state.work, row = work.detail?.work, view = work.observationFeedback, epoch = work.feedbackEpoch;
        if (!row || !view?.data || !workObservationFeedbackCurrent(row.work_id, epoch) || view.loading || view.needsRefresh || work.needsRefresh || work.feedbackMutations.has(row.work_id) ||
                work.observationMutations.has(row.work_id) || !view.data.candidate_writable || row.status === "CLOSED") return;
        if (work.questionsDirty || work.recordChecksDirty || unsavedWorkObservationContext(row)) {
            view.error = "미저장 업무 본문·질문 답변을 보존했습니다. 먼저 해당 입력을 저장하거나 명시적으로 버린 뒤 개선 후보를 작성하세요."; renderInvestigationWork(); return;
        }
        try { validateWorkObservationFeedback(view.data, row); }
        catch { view.needsRefresh = true; view.error = "후보의 업무·근거 연결을 다시 조회하세요."; renderInvestigationWork(); return; }
        const payload = {expected_revision: row.revision, basis_sha256: view.data.basis_sha256, kind: "PLAYBOOK_UPDATE"};
        const controller = new AbortController(); work.feedbackController?.abort(); work.feedbackController = controller;
        work.feedbackMutations.add(row.work_id); view.error = null; view.notice = "검토 답변에 연결된 미적용 후보를 보존하고 있습니다."; renderInvestigationWork();
        try {
            const data = await fetchWorkObservationFeedback(row.work_id, "POST", controller, payload);
            if (!workObservationFeedbackCurrent(row.work_id, epoch) || controller.signal.aborted) return;
            view.data = validateWorkObservationFeedback(data, row); view.needsRefresh = false;
            work.list = null;
            view.notice = "개선 후보를 보존했습니다. PROPOSAL_ONLY·미적용 상태이며 규칙·플레이북·대응 조치는 실행하지 않았습니다.";
        } catch (error) {
            if (!workObservationFeedbackCurrent(row.work_id, epoch) || controller.signal.aborted && controller.signal.reason !== "timeout") return;
            view.error = error instanceof ViewError ? error.message : "후보 저장 결과를 확인하지 못했습니다."; view.notice = null; view.needsRefresh = true;
        } finally { work.feedbackMutations.delete(row.work_id); if (workObservationFeedbackCurrent(row.work_id, epoch)) renderInvestigationWork(); }
    }
    function renderObservationCandidateSnapshot(record, bindingStatus, currentPlaybook) {
        const section = node("section", {className: "observation-intelligence-section", "aria-label": "후보 작성 당시 동결 질문과 답"},
            node("h5", {text: "후보 작성 당시 검토 대조"}),
            node("p", {className: "iw-caption", text: `후보 당시 개정 ${record.work_revision} · 현재 결속 표시 ${bindingStatus}. 후보에 동결된 질문·답이며 현재 질문이나 새 조사 결과가 아닙니다.`}),
            node("p", {text: "원 후보의 세부 대상 문단: 미지정. 아래는 앱의 검토 대상 제안이며 원 후보의 지정·적용 기록이 아닙니다."}),
            node("p", {className: "artifact-hash", text: `${record.playbook.path} · 후보 문서 SHA-256 ${record.playbook.sha256}`}));
        if (record.playbook.sha256 === OBSERVATION_SECTION_REFERENCE_SHA) section.append(
            node("p", {className: "iw-caption", text: "앱의 검토 대상 제안 · 이 SHA의 보존 문서 제목 기준"}),
            node("ul", {className: "iw-priority-reasons"}, node("li", {text: "3. 저장된 답에서 PLAYBOOK_UPDATE 후보까지"}), node("li", {text: "4. 향후 비교 기준"})));
        else section.append(node("p", {className: "iw-caption", text: "문단 제안 미제공 · 확인한 보존 문서 SHA와 달라 같은 문단 제목을 추정하지 않습니다."}));
        if (currentPlaybook.sha256 === record.playbook.sha256) section.append(node("p", {},
            node("a", {href: `/api/console/playbooks/${OBSERVATION_PLAYBOOK_ROUTE}?sha256=${record.playbook.sha256}`,
                download: "04_observation_reviewed_followup.md", text: "후보에 결속된 보충문서 내려받기"})));
        else section.append(node("p", {className: "iw-caption", text: "현재 문서와 후보 핀의 일치를 확인하지 못해 동일 원문 다운로드 링크를 제공하지 않습니다."}));
        const table = node("table", {className: "iw-table"}), header = node("tr", {}), body = node("tbody", {});
        ["후보 당시 질문·이유", "저장 상태", "동결된 답", "기존 질문 근거 / 답변 인용"].forEach(text => header.append(node("th", {scope: "col", text})));
        record.questions.forEach(question => body.append(node("tr", {},
            node("td", {}, question.target ? node("p", {className: "iw-caption", text: `조사 대상: ${question.target.label}${question.target.field ? ` · ${question.target.field} = ${question.target.address}` : ""}`}) : null, node("p", {text: question.question}), ...modelQuestionDetailNodes(question, "iw-caption", "이유: "), node("p", {className: "artifact-hash", text: `질문 ID ${question.question_id}`})),
            node("td", {text: question.status === "UNKNOWN" ? "UNKNOWN · 미확인 사유 보존" : "EVIDENCE_RECORDED · 검증 성공 아님"}),
            node("td", {text: question.answer || "미기록"}),
            node("td", {}, node("p", {text: question.evidence_refs.join(" · ")}), node("p", {className: "iw-caption", text: `답변 인용: ${question.answer_evidence_refs.join(" · ") || "없음"}`})))));
        table.append(node("thead", {}, header), body); section.append(node("div", {className: "iw-table-wrap"}, table),
            node("p", {className: "iw-caption", text: "UNKNOWN은 당시 답에 적힌 미확인 사유이며 절차 문서화 자체의 금지가 아닙니다. EVIDENCE_RECORDED도 검증 성공이 아닙니다."}),
            node("p", {className: "iw-authority", text: "판정·승인 보류 범위: 이 자료만으로 현재 자산 신원·실제 침해·운영 효과를 확정하거나 조치를 승인하지 않습니다. 원 후보·검토·핀 문서와 PROPOSAL_ONLY·applied=false·원천 NOT_VERIFIED·침해 UNRESOLVED·조치0을 유지합니다."}));
        return section;
    }
    function renderWorkObservationFeedback() {
        const target = byId("work-observation-feedback"), work = state.work, row = work.detail?.work;
        if (!target || !row || row.context.subject_type !== "observation") return;
        const view = work.observationFeedback?.workId === row.work_id && work.observationFeedback.workRevision === row.revision &&
            work.observationFeedback.sourceSha === row.context.source_context_sha256 ? work.observationFeedback : null;
        const pending = work.feedbackMutations.has(row.work_id), busy = pending || view?.loading || work.saving || work.detailLoading;
        const load = node("button", {type: "button", className: "iw-button", "data-work-action": "observation-feedback-load", text: view?.data ? "답변·후보 근거 다시 조회" : "검토 답변과 후보 열기"}); load.disabled = !!busy;
        const create = node("button", {type: "button", className: "iw-button iw-primary", "data-work-action": "observation-feedback-create", text: pending ? "후보 보존 중" : "플레이북 개선 후보 작성"});
        create.disabled = !!busy || !view?.data?.candidate_writable || !!view?.needsRefresh || work.needsRefresh || row.status === "CLOSED" || work.observationMutations.has(row.work_id);
        target.setAttribute("aria-busy", String(!!busy));
        target.replaceChildren(node("h3", {text: "검토 답변과 개선 후보"}), node("p", {className: "iw-caption", text: "로컬 채택된 관측 AI 질문의 저장 답변을 플레이북 제안으로 연결합니다. UNKNOWN 사유도 조사 한계로 보존하며 확인 완료·실측 승인·운영 적용으로 승격하지 않습니다."}),
            node("div", {className: "iw-actions"}, load, create));
        if (view?.loading) target.append(node("p", {className: "iw-caption", role: "status", text: "저장 질문과 검토·후보 근거를 읽고 있습니다. 모델을 호출하거나 후보를 만들지 않습니다."}));
        if (view?.notice) target.append(node("p", {className: "iw-caption", role: "status", text: view.notice}));
        if (view?.error) target.append(node("p", {className: "iw-notice is-error", role: "status", text: view.error}));
        if (!view?.data) return;
        const data = view.data, labels = {AVAILABLE: "저장 답변·채택 근거 연결", NOT_ACCEPTED: "채택 근거 미확인", UNAVAILABLE: "후보 근거 확인 불가", STALE: "근거 변경 · 읽기 전용", NOT_CONFIGURED: "후보 저장 연결 없음"};
        target.append(node("p", {className: "iw-caption", text: `${view.needsRefresh ? "이전 조회 · 현재 근거 재조회 필요" : labels[data.basis_status]} · 업무 개정 ${data.work_revision} · 원천 NOT_VERIFIED · 현재 수신 연결과 별도`}),
            node("p", {className: "artifact-hash", text: `원천 맥락 ${data.source_context_sha256} · 후보 근거 ${data.basis_sha256 || "미확인"}`}));
        if (row.status === "CLOSED") target.append(node("p", {className: "iw-notice", text: "종료 업무의 답변·후보는 읽기 전용입니다. 새 후보 작성은 업무를 사유와 함께 명시적으로 재개하고 다시 조회한 뒤 진행하세요."}));
        const questions = node("section", {className: "observation-intelligence-section"}, node("h4", {text: "저장된 조사 답변"}));
        if (!data.questions.length) questions.append(node("p", {className: "iw-caption", text: "이 근거에 연결된 저장 질문을 확인하지 못했습니다. 조사가 끝났다는 뜻은 아닙니다."}));
        data.questions.forEach(question => questions.append(node("article", {className: "observation-context-card"}, node("h5", {text: question.question}),
            ...(question.investigation === undefined ? [] : modelQuestionDetailNodes(question, "iw-caption")),
            node("p", {className: "iw-caption", text: {NOT_STARTED: "미조사", IN_PROGRESS: "조사 중", EVIDENCE_RECORDED: "근거 기록 · 검증 성공 아님", UNKNOWN: "미확인 · 사유 보존"}[question.status]}),
            node("p", {text: question.answer || "답변 미기록"}), node("p", {className: "iw-caption", text: `기존 질문 근거: ${question.evidence_refs.join(" · ")} / 답변 인용: ${question.answer_evidence_refs.join(" · ") || "없음"}`}))));
        target.append(questions);
        if (HASH.test(data.playbook.sha256)) target.append(node("p", {className: "artifact-hash"}, node("a", {href: `/api/console/playbooks/${OBSERVATION_PLAYBOOK_ROUTE}?sha256=${data.playbook.sha256}`, download: "04_observation_reviewed_followup.md", text: "고정 플레이북 보충 문서 내려받기"}),
            node("span", {text: ` · SHA-256 ${data.playbook.sha256}`})));
        const candidates = node("section", {className: "observation-intelligence-section"}, node("h4", {text: "미적용 개선 후보"}));
        if (!data.candidates.length) candidates.append(node("p", {className: "iw-caption", text: "이 업무 조회에서 보존 후보를 받지 못했습니다. 자동으로 작성하지 않습니다."}));
        data.candidates.forEach(item => {
            const record = item.record, current = !view.needsRefresh && item.binding_status === "CURRENT";
            const card = node("article", {className: "improvement-record"}, node("div", {className: "improvement-record-heading"}, node("h5", {text: "플레이북 개선 후보"}),
                node("span", {className: `quiet-badge${current ? "" : " is-warning"}`, text: current ? "현재 저장 답변에 연결" : "이전 근거 · 읽기 전용"})),
                node("p", {className: "artifact-hash", text: `후보 ID ${record.candidate_id}`}), node("p", {className: "iw-caption", text: `PROPOSAL_ONLY · applied=false · 생성 당시 개정 ${record.work_revision} · ${formattedTime(record.created_at_utc)} KST`}),
                node("h5", {text: "검토한 조사 교훈"}), node("p", {text: record.lesson}), node("h5", {text: "제안한 변경"}), node("p", {text: record.proposed_change}),
                node("h5", {text: "기대 결과 · 아직 검증하지 않음"}), node("p", {text: record.expected_result}), node("p", {className: "iw-caption", text: `검토자 표시명 ${record.reviewer} · 자체 기재 로컬 검토 · 원천 NOT_VERIFIED · 침해 판정 UNRESOLVED`}),
                node("p", {className: "artifact-hash", text: `후보 근거 ${record.basis_sha256} · 저장 답변 ${record.answers_sha256} · 검토 ${record.review_id}`}));
            card.append(renderObservationCandidateSnapshot(record, item.binding_status, data.playbook));
            candidates.append(card);
        });
        target.append(candidates);
        if (data.published_followup) {
            const publication = data.published_followup, document = publication.published_playbook;
            target.append(node("section", {className: "observation-intelligence-section", "aria-label": "게시된 수동 조사 보충"},
                node("h4", {text: "조사에 사용할 새 보충 절차"}),
                node("p", {text: "정보성 기록·자산 후보·과거 사건·직접 확인 근거를 나누고, 미확인 이유와 다음 수동 조사를 기록하는 절차입니다."}),
                node("p", {className: "iw-caption", text: "Codex · 자체 기재 로컬 절차 검토·게시. 인증된 사람/운영 승인이나 원 후보 적용 기록이 아닙니다."}),
                node("p", {className: "iw-caption", text: "원 후보 PROPOSAL_ONLY · applied=false · 원천 NOT_VERIFIED · 신원/효과 UNKNOWN · 침해 UNRESOLVED"}),
                node("p", {className: "artifact-hash"}, node("a", {
                    href: `/api/console/playbooks/04-observation-evidence-scope?sha256=${document.sha256}`,
                    download: "04_observation_evidence_scope_2026-11-29.md", text: "게시된 수동 조사 보충 내려받기"}),
                    node("span", {text: ` · SHA-256 ${document.sha256}`})),
                node("p", {className: "iw-caption", text: "원 후보의 문서와 동결 답은 그대로 보존했습니다. 규칙·지식·조치 적용은 별도입니다."})));
        }
        const report = node("button", {type: "button", className: "iw-button", "data-work-action": "report", "data-work-id": row.work_id, text: "업무·질문·후보 보고서 내려받기"}); report.disabled = !!busy;
        target.append(node("div", {className: "iw-actions"}, report), node("p", {className: "iw-authority", text: "후보 작성·로컬 검토와 운영 적용은 별도입니다. 모델 재실행·규칙 변경·차단·조치 요청은 만들지 않습니다. 이전 후보와 원 판정·검토 이력은 유지됩니다."}));
    }
    function workObservationCurrent(id, epoch) {
        const work = state.work, view = work.observationIntel, row = work.detail?.work;
        return state.view === "work" && epoch === work.observationEpoch && !work.detailLoading && !work.saving &&
            work.selected === id && row?.work_id === id && row.context.subject_type === "observation" && row.context.origin === "unverified" &&
            view?.workId === id && view.workRevision === row.revision && view.sourceSha === row.context.source_context_sha256;
    }
    async function fetchWorkObservationJSON(id, suffix, method, controller, payload = null) {
        requireValue(WORK_ID.test(id) && ["/intelligence", "/ai-briefing", "/ai-briefing/review", "/ai-briefing/knowledge"].includes(suffix) &&
            ["GET", "POST"].includes(method) && (suffix !== "/intelligence" || method === "GET"));
        const timeout = setTimeout(() => controller.abort("timeout"), method === "POST" && suffix === "/ai-briefing" ? 330000 : 15000);
        try {
            const options = {method, headers: {Accept: "application/json"}, cache: "no-store", credentials: "same-origin", redirect: "error", signal: controller.signal};
            if (method === "POST") { options.headers["Content-Type"] = "application/json"; options.headers["X-Aegis-Review"] = "local"; options.body = JSON.stringify(payload ?? {}); }
            const response = await fetch(`/api/console/investigation-work/${id}${suffix}`, options);
            if (!response.ok) {
                if (method === "POST" && suffix === "/ai-briefing") {
                    const blocked = await dispatchInspectionError(response); if (blocked) throw blocked;
                }
                let outputRejected = false, questionDiagnostic = null;
                if (response.status === 503 && suffix === "/ai-briefing" && method === "POST") {
                    const length = response.headers.get("Content-Length");
                    if (length === null || /^\d+$/.test(length) && Number(length) <= 16384) {
                        const body = await response.text();
                        if (body.length <= 16384) {
                            let failure = null;
                            try { failure = JSON.parse(body); } catch { /* Only fixed, structured failure metadata is recognized. */ }
                            const observation = failure?.generation_observation;
                            const diagnostic = observation?.question_diagnostic;
                            const diagnosticReasons = ["TARGET_BINDING_INVALID", "QUESTION_SHAPE_INVALID", "QUESTION_TEXT_INVALID", "REASON_TEXT_INVALID", "EVIDENCE_BINDING_INVALID",
                                "QUESTION_WHITESPACE_INVALID", "QUESTION_ENDING_INVALID", "READ_MATERIAL_MISSING", "QUERY_VERB_MISSING", "FORMAL_ORDER_INVALID",
                                "UNREFERENCED_ALIAS", "ACTION_REQUEST_FORBIDDEN", "CANDIDATE_ROLE_INVALID", "CANDIDATE_ADDRESS_INVALID", "EVIDENCE_ROLE_INVALID",
                                "ADDRESS_NOT_PROVIDED", "TIME_NOT_PROVIDED_OR_ROLE_INVALID", "UNSUPPORTED_HTTP_REQUEST_CLAIM", "UNSUPPORTED_ENDPOINT_ROLE", "SOURCE_GROUNDING_INVALID",
                                "QUESTION_LENGTH_INVALID", "QUESTION_HANGUL_MISSING", "QUESTION_FOREIGN_SCRIPT_INVALID", "QUESTION_CHARSET_INVALID", "QUESTION_SANITIZER_REJECTED",
                                "REASON_LENGTH_INVALID", "REASON_HANGUL_MISSING", "REASON_FOREIGN_SCRIPT_INVALID", "REASON_CHARSET_INVALID", "REASON_SANITIZER_REJECTED", "REASON_PATTERN_INVALID",
                                "CANDIDATE_FIELD_ROLE_MISSING", "CANDIDATE_FIELD_ROLE_CONFLICT"];
                            const diagnosticValid = diagnostic === undefined || isObject(diagnostic) && Object.keys(diagnostic).length === 4 &&
                                diagnostic.schema_version === 1 && diagnostic.scope === "OBSERVATION_QUESTION_VALIDATION_ONLY" &&
                                ["CONTEXT_QUESTION", "EVIDENCE_QUESTION"].includes(diagnostic.question_slot) && diagnosticReasons.includes(diagnostic.reason_code) &&
                                observation.reason_code === `OBSERVATION_V2_${diagnostic.question_slot}_${diagnostic.reason_code}`;
                            outputRejected = isObject(failure) && failure.error === "OBSERVATION_BRIEFING_GENERATION_UNAVAILABLE" &&
                                isObject(observation) && Object.keys(observation).length === (diagnostic === undefined ? 7 : 8) && diagnosticValid &&
                                observation.execution_outcome === "COMPLETED_OUTPUT_REJECTED" && observation.generate_request_dispatched === true &&
                                observation.generate_response_received === true && observation.model_executed === true && observation.fallback_used === false &&
                                observation.post_request_identity_rechecked === true && typeof observation.reason_code === "string" &&
                                /^[A-Z][A-Z0-9_]{0,127}$/.test(observation.reason_code);
                            if (outputRejected && diagnostic !== undefined) questionDiagnostic = diagnostic;
                        }
                    }
                }
                const error = new ViewError(outputRejected ? "모델 응답의 근거 검증에 실패해 새 초안을 저장하지 않았습니다. 응답 해시·실행 기록과 이전 초안·검토는 보존됩니다. 거부된 출력 원문은 저장하지 않습니다." :
                    response.status === 409 ? "업무 맥락·초안·검토 상태가 바뀌었거나 처리 중입니다. 입력을 유지한 채 명시적으로 다시 조회하세요." :
                    response.status === 401 || response.status === 403 ? "이 경로에서 생성·검토할 권한을 확인하지 못했습니다." :
                        response.status === 422 ? "검토 결과·표시명·사유와 입력 범위를 확인하세요." : "관측 인텔리전스 경로를 확인하지 못했습니다. 업무 원본은 유지됩니다.");
                if (questionDiagnostic) error.message += `${questionDiagnostic.question_slot === "CONTEXT_QUESTION" ? " 첫째" : " 둘째"} 조사 질문의 형식·근거 역할을 확인하지 못했습니다. 원문을 표시하거나 질문을 자동으로 고치지 않습니다.`;
                error.status = response.status; throw error;
            }
            const length = response.headers.get("Content-Length"); requireValue(length === null || /^\d+$/.test(length) && Number(length) <= 700000);
            const body = await response.text(); requireValue(body.length <= 700000);
            try { return JSON.parse(body); } catch { throw new ViewError("관측 인텔리전스 응답 형식을 확인하지 못했습니다."); }
        } catch (error) {
            if (controller.signal.aborted && controller.signal.reason !== "timeout") throw error;
            if (controller.signal.reason === "timeout") throw new ViewError("요청 시간이 초과되었습니다. 생성은 서버에서 계속될 수 있으므로 자동으로 재요청하지 않습니다. 상태를 명시적으로 조회하세요.");
            if (error instanceof ViewError) throw error;
            throw new ViewError("요청 결과를 확인하지 못했습니다. 업무 원본과 입력은 유지되며 자동 재시도하지 않습니다.");
        } finally { clearTimeout(timeout); }
    }
    function validateWorkObservationIntelligence(data, row) {
        requireValue(isObject(data) && row.context.subject_type === "observation" && row.context.origin === "unverified" &&
            data.schema_version === 1 && data.scope === "OBSERVATION_INVESTIGATION_INTELLIGENCE_ONLY" &&
            ["AVAILABLE", "PARTIAL"].includes(data.status) && data.work_id === row.work_id && data.work_revision === row.revision &&
            data.observation_id === row.context.subject_id &&
            data.observation_context_sha256 === row.context.source_context_sha256 && HASH.test(data.context_sha256) && isTime(data.generated_at_utc) &&
            data.source_review === "NOT_VERIFIED" && data.counts_as_accepted_alert === false && data.incident_verdict === "UNRESOLVED" &&
            data.model_calls === 0 && data.actions_created === 0 && Array.isArray(data.approval_requests) && data.approval_requests.length === 0 &&
            Array.isArray(data.assets) && data.assets.length <= 8 && Array.isArray(data.related_cases) && data.related_cases.length <= 3 &&
            Array.isArray(data.references) && data.references.length > 0 && data.references.length <= 32 &&
            Array.isArray(data.source_status) && data.source_status.length <= 64 && Array.isArray(data.unknowns) && data.unknowns.length <= 16 &&
            Array.isArray(data.next_questions) && data.next_questions.length <= 8);
        const references = new Map(), kinds = ["SELECTED_OBSERVATION", "REGISTERED_ASSET_CONTEXT", "RELATED_HISTORICAL_CASE", "EXTERNAL_KEV_REFERENCE", "RELATED_REGISTERED_OBSERVATIONS"];
        data.references.forEach(ref => {
            requireValue(isObject(ref) && /^(?:O1|T1|[ARK][1-9][0-9]?)$/.test(ref.id) && !references.has(ref.id) &&
                kinds.includes(ref.kind) && isText(ref.label, 256) && ref.label.length > 0 && HASH.test(ref.sha256) &&
                isText(ref.hash_scope, 128) && ref.hash_scope.length > 0 && isText(ref.text, 2048));
            if (ref.kind === "SELECTED_OBSERVATION") requireValue(ref.id === "O1");
            if (ref.id === "T1" || ref.kind === "RELATED_REGISTERED_OBSERVATIONS") requireValue(ref.id === "T1" && ref.kind === "RELATED_REGISTERED_OBSERVATIONS");
            references.set(ref.id, ref);
        });
        requireValue(references.get("O1")?.kind === "SELECTED_OBSERVATION");
        const refs = (values, required = true) => requireValue(Array.isArray(values) && values.length <= 32 && (!required || values.length > 0) &&
            new Set(values).size === values.length && values.every(value => typeof value === "string" && references.has(value)));
        const nullable = (value, max = 128) => value === null || isText(value, max), observation = data.observation;
        const native = row.context.native_facts.observation, service = native.source_scope === "MANAGER_WEB_ACCESS_METADATA_ONLY",
            authentication = native.source_scope === "MANAGER_SSH_AUTH_METADATA_ONLY", elk = native.source_scope === ELK_SCOPE;
        const canary = ["AI_DECEPTION_CANARY_LEAK", "AI_DECEPTION_CANARY_CHECKED"].includes(native.signature) && HASH.test(row.context.native_facts.canary_sha256);
        requireValue(isObject(observation) && observation.subject_id === row.context.subject_id &&
            (elk ? ELK_NATIVE_KEYS.filter(key => key !== "manager_timestamp").every(key => observation[key] === native[key]) && elkTimeEqual(observation.manager_timestamp, native.manager_timestamp) :
            authentication ? ["source_scope", "identity_basis", "manager_name", "manager_alert_id", "agent_id", "agent_name", "agent_ip", "location", "decoder",
                "rule_id", "native_level", "auth_outcome", "outcome_authority", "user_ref", "src_ip", "src_port", "timestamp", "manager_timestamp", "index", "document_id",
                "source_review", "counts_as_accepted_alert", "incident_verdict"].every(key => observation[key] === native[key]) :
                service ? ["source_scope", "identity_basis", "manager_name", "manager_alert_id", "agent_id", "agent_name", "agent_ip", "location", "decoder",
                "rule_id", "native_level", "http_method", "http_status", "src_ip", "timestamp", "manager_timestamp", "index", "document_id",
                "source_review", "counts_as_accepted_alert", "incident_verdict"].every(key => observation[key] === native[key]) :
                canary ? observation.source_scope === "RETAINED_GATEWAY_CANARY_METADATA_ONLY" && observation.index === null && observation.document_id === null &&
                    observation.agent_id === null && observation.agent_name === null && observation.manager_alert_id === native.manager_alert_id &&
                    observation.rule_id === native.rule_id && observation.native_level === native.native_level && observation.signature === native.signature &&
                    observation.canary_sha256 === row.context.native_facts.canary_sha256 && observation.model_executed === row.context.native_facts.model_executed &&
                    [true, false, null].includes(observation.model_executed) &&
                    Date.parse(observation.manager_timestamp) === Date.parse(native.manager_timestamp) :
                ["index", "document_id", "manager_alert_id"].every(key => isText(observation[key], 512) && observation[key].length > 0 && observation[key] === native[key])) &&
            (observation.timestamp === null || (elk ? isElkTime(observation.timestamp) : isTime(observation.timestamp))) && (observation.manager_timestamp === null || (elk ? isElkTime(observation.manager_timestamp) : isTime(observation.manager_timestamp))) &&
            isTime(observation.received_at_utc) && observation.source_review === "NOT_VERIFIED" && observation.counts_as_accepted_alert === false &&
            observation.incident_verdict === "UNRESOLVED" && typeof observation.signature_withheld === "boolean" &&
            (!observation.signature_withheld || observation.signature === null) && nullable(observation.signature, 2048) &&
            ["agent_id", "agent_name", "rule_id", "src_ip", "dst_ip", "protocol"].every(key => nullable(observation[key])) &&
            ["sid", "rev"].every(key => nullable(observation[key]) || Number.isSafeInteger(observation[key]) && observation[key] >= 0 && observation[key] <= 4294967295) &&
            ["synthetic_marker_present", "unknown_marker_present"].every(key => observation[key] === undefined || observation[key] === null || typeof observation[key] === "boolean") &&
            (observation.native_level === null || Number.isSafeInteger(observation.native_level) && observation.native_level >= 0 && observation.native_level <= 16) &&
            ["src_port", "dst_port"].every(key => observation[key] === null || Number.isSafeInteger(observation[key]) && observation[key] >= 0 && observation[key] <= 65535) &&
            Array.isArray(observation.reference_ids) && observation.reference_ids.length === 1 && observation.reference_ids[0] === "O1");
        requireValue(new Set(data.assets.map(asset => asset.asset_id)).size === data.assets.length);
        data.assets.forEach(asset => {
            requireValue(isObject(asset) && ASSET_ID.test(asset.asset_id) && isText(asset.label, 256) &&
                [HISTORY, "NOT_VERIFIED", "SYNTHETIC", "MIXED"].includes(asset.origin) && HASH.test(asset.source_context_sha256) &&
                asset.status === "REGISTERED_CONTEXT_ONLY" && asset.match_basis === "REGISTERED_SOC_ADDRESS_CANDIDATE_NOT_CURRENT_IDENTITY_PROOF" &&
                Array.isArray(asset.matched_addresses) && asset.matched_addresses.length > 0 && asset.matched_addresses.length <= 16 &&
                Array.isArray(asset.vulnerability_findings) && asset.vulnerability_findings.length <= 16 &&
                Array.isArray(asset.cves) && asset.cves.length <= 32 && asset.cves.every(cve => /^CVE-\d{4}-\d{4,}$/.test(cve)) &&
                isObject(asset.kev) && ["SOURCE_NOT_PROVIDED", "AVAILABLE", "UNAVAILABLE"].includes(asset.kev.status) && Array.isArray(asset.kev.rows) && asset.kev.rows.length <= 32);
            refs(asset.reference_ids); refs(asset.kev.reference_ids, false);
            asset.matched_addresses.forEach(match => requireValue(isObject(match) && (service || authentication ? ["src_ip", "dst_ip", "agent_ip"] : ["src_ip", "dst_ip"]).includes(match.observation_field) &&
                isText(match.address, 128) && match.address === observation[match.observation_field]));
            asset.vulnerability_findings.forEach(finding => {
                requireValue(isObject(finding) && ["finding_id", "vulnerability_id", "severity", "vulnerability_verdict", "manual_verdict", "origin"].every(key => nullable(finding[key], 256)));
                refs(finding.reference_ids);
            });
            asset.kev.rows.forEach(item => requireValue(isObject(item) && /^CVE-\d{4}-\d{4,}$/.test(item.cve_id) &&
                ["IN_CATALOG", "NOT_LISTED_IN_THIS_SNAPSHOT"].includes(item.catalog_membership)));
        });
        data.related_cases.forEach(item => {
            requireValue(isObject(item) && CASE_ID.test(item.case_id) && isText(item.title, 256) && isTime(item.observed_at) && item.origin === HISTORY &&
                ["TRUE_POSITIVE", "FALSE_POSITIVE", "BENIGN", "UNRESOLVED"].includes(item.verdict) && nullable(item.classification_verdict, 128) && nullable(item.evidence_id, 128) &&
                item.scope === "HISTORICAL_REFERENCE_NOT_CURRENT_ATTRIBUTION" && Array.isArray(item.asset_ids) && item.asset_ids.length <= 8 && item.asset_ids.every(id => ASSET_ID.test(id)));
            refs(item.reference_ids);
        });
        if (data.retained_observation_comparison !== undefined) {
            const comparison = data.retained_observation_comparison, stored = row.investigation_timeline;
            requireValue(isObject(comparison) && comparison.scope === "RETAINED_REGISTERED_OBSERVATIONS_ONLY" && references.get("T1")?.kind === "RELATED_REGISTERED_OBSERVATIONS" &&
                isObject(stored) && comparison.selection_sha256 === stored.selection_sha256 && HASH.test(comparison.selection_sha256) &&
                comparison.analyst_assessment_included === false && comparison.current_sources_requeried === false && Array.isArray(comparison.members) && comparison.members.length >= 1 && comparison.members.length <= 8);
            const seen = new Set(); comparison.members.forEach(member => {
                const source = stored.selected.find(item => item.work_id === member.work_id);
                requireValue(source && source.subject_type === "observation" && !seen.has(member.work_id) && member.current_source_status === "NOT_RECHECKED" && member.same_incident === "NOT_ESTABLISHED" &&
                    ["work_id", "work_revision", "entry_sha256", "source_context_sha256", "subject_id", "origin", "source_origin", "source_timestamp", "manager_timestamp"].every(key => source[key] === member[key]) &&
                    isObject(member.metadata) && Object.entries(member.metadata).every(([key, value]) => ["source_scope", "agent_id", "rule_id", "sid", "rev", "src_ip", "dst_ip", "src_port", "dst_port", "protocol"].includes(key) && value === source.metadata[key]));seen.add(member.work_id);
            });
        } else requireValue(!references.has("T1"));
        data.source_status.forEach(item => requireValue(isObject(item) && ["OBSERVATION", "ASSET_BINDING", "VULNERABILITY", "KEV", "RELATED_CASES"].includes(item.source) &&
            (item.asset_id === null || ASSET_ID.test(item.asset_id)) && ["AVAILABLE", "SOURCE_NOT_PROVIDED", "UNAVAILABLE"].includes(item.status) && isText(item.reason, 256)));
        [...data.unknowns, ...data.next_questions].forEach(item => { requireValue(isObject(item) && isText(item.id, 64) && isText(item.text, 1024)); refs(item.reference_ids, false); });
        return {...data, referenceMap: references};
    }
    const OBSERVATION_KNOWLEDGE_ID = "auth-observation-boundary-v1";
    function validateObservationKnowledge(data, row) {
        const keys = ["schema_version", "scope", "work_id", "work_revision", "source_context_sha256", "selection_sha256",
            "selected_publication_id", "selection_status", "publication_id", "publication_status", "document_id", "document_sha256",
            "review", "validity", "writable", "authenticated_approval", "model_calls", "actions_created", "approval_requests"];
        requireValue(isObject(data) && Object.keys(data).length === keys.length && keys.every(key => Object.hasOwn(data, key)) &&
            data.schema_version === 1 && data.scope === "EXPLICIT_OBSERVATION_KNOWLEDGE_SELECTION_ONLY" &&
            data.work_id === row.work_id && data.work_revision === row.revision && data.source_context_sha256 === row.context.source_context_sha256 &&
            HASH.test(data.selection_sha256) && data.publication_id === OBSERVATION_KNOWLEDGE_ID && data.document_id === "auth-observation-boundary" &&
            [null, OBSERVATION_KNOWLEDGE_ID].includes(data.selected_publication_id) && ["NOT_SELECTED", "SELECTED", "STALE"].includes(data.selection_status) &&
            ["AVAILABLE", "NOT_APPLICABLE", "VALIDITY_NOT_CONFIGURED", "REVIEW_REQUIRED", "NOT_YET_VALID", "EXPIRED", "UNAVAILABLE"].includes(data.publication_status) &&
            (data.document_sha256 === null || HASH.test(data.document_sha256)) && typeof data.writable === "boolean" &&
            data.authenticated_approval === false && data.model_calls === 0 && data.actions_created === 0 && Array.isArray(data.approval_requests) && !data.approval_requests.length);
        requireValue(data.selected_publication_id === null ? data.selection_status === "NOT_SELECTED" : data.selection_status !== "NOT_SELECTED");
        if (row.status === "CLOSED") requireValue(data.writable === false);
        if (data.review !== null) requireValue(isObject(data.review) && Object.keys(data.review).length === 6 &&
            ["CANDIDATE", "APPROVED", "REJECTED"].includes(data.review.status) && isText(data.review.reviewer, 256) &&
            isText(data.review.review_reference, 256) && data.review.principal_trust === "LOCAL_SELF_REPORTED" &&
            data.review.authenticated_approval === false && (data.review.reviewed_at === null || isTime(data.review.reviewed_at)));
        if (data.validity !== null) requireValue(isObject(data.validity) && Object.keys(data.validity).length === 3 &&
            ["UNSET", "USER_EXPLICIT_FOR_THIS_PUBLICATION"].includes(data.validity.decision_basis) &&
            ["valid_from", "valid_until"].every(key => data.validity[key] === null || isTime(data.validity[key])));
        if (data.publication_status === "AVAILABLE") requireValue(HASH.test(data.document_sha256) && data.review?.status === "APPROVED" &&
            isTime(data.review.reviewed_at) && data.validity?.decision_basis === "USER_EXPLICIT_FOR_THIS_PUBLICATION" &&
            isTime(data.validity.valid_from) && isTime(data.validity.valid_until) && Date.parse(data.validity.valid_from) < Date.parse(data.validity.valid_until));
        return data;
    }
    async function requestWorkObservationKnowledge(mode = "read") {
        const work = state.work, row = work.detail?.work, view = work.observationIntel, epoch = work.observationEpoch;
        if (!["read", "select", "clear"].includes(mode) || !row || !view?.data || !workObservationCurrent(row.work_id, epoch) ||
            view.loading || view.ai.loading || work.observationMutations.has(row.work_id) || work.feedbackMutations.has(row.work_id)) return;
        const ai = view.ai, knowledge = ai.knowledgeView ||= {data: ai.data?.knowledgeSelection ?? null, loading: false, error: null};
        if (knowledge.loading) return;
        const write = mode !== "read";
        if (write && (!knowledge.data?.writable || row.status === "CLOSED" || work.needsRefresh)) return;
        if (write && (work.questionsDirty || work.recordChecksDirty || work.timeline?.dirty || unsavedWorkObservationContext(row) ||
                ["decision", "reason", "corrected_summary"].some(key => ai.form[key]?.trim()))) {
            knowledge.error = "작성 중인 업무·질문·검토 의견을 유지했습니다. 저장하거나 해당 입력을 직접 정리한 뒤 참고 교훈을 선택하세요.";
            renderInvestigationWork(); return;
        }
        if (mode === "select" && knowledge.data.publication_status !== "AVAILABLE") return;
        const controller = new AbortController(), expected = knowledge.data;
        knowledge.loading = true; knowledge.error = null;
        if (write) {
            work.observationMutations.add(row.work_id); ai.data = null; ai.error = null;
            ai.notice = "참고 교훈의 선택을 저장하고 있습니다. 결과가 확인되기 전에는 이전 AI 검토를 현재 입력의 검토로 표시하지 않습니다.";
            if (work.questions) {
                cancelWorkQuestionsRead(); work.questions.checklist.writable = false;
                work.questionsError = "교훈 선택이 처리 중입니다. 기존 질문 답변은 읽기 전용으로 보존하며 현재 입력으로 자동 이월하지 않습니다.";
            }
        }
        renderInvestigationWork();
        try {
            const payload = write ? {expected_revision: row.revision, expected_selection_sha256: expected.selection_sha256,
                publication_id: mode === "clear" ? null : OBSERVATION_KNOWLEDGE_ID} : null;
            const result = await fetchWorkObservationJSON(row.work_id, "/ai-briefing/knowledge", write ? "POST" : "GET", controller, payload);
            if (!workObservationCurrent(row.work_id, epoch) || controller.signal.aborted || view.ai !== ai) return;
            knowledge.data = validateObservationKnowledge(result, row);
            if (write) {
                ai.data = null;
                ai.notice = "참고 교훈 선택을 저장했습니다. 모델을 호출하지 않았으며 이전 초안·검토는 이전 입력의 기록으로 보존합니다.";
                if (work.questions) {
                    cancelWorkQuestionsRead(); work.questions.checklist.writable = false;
                    work.questionsError = "교훈 선택으로 AI 입력이 바뀌었습니다. 기존 질문 답변은 읽기 전용으로 보존하며 새 입력의 채택 질문으로 자동 이월하지 않습니다.";
                }
                resetWorkObservationFeedback();
                const briefing = await fetchWorkObservationJSON(row.work_id, "/ai-briefing", "GET", controller);
                if (!workObservationCurrent(row.work_id, epoch) || controller.signal.aborted || view.ai !== ai) return;
                ai.data = validateWorkObservationBriefing(briefing, row, view.data);
                ai.error = null;
            }
        } catch (error) {
            if (!workObservationCurrent(row.work_id, epoch) || view.ai !== ai) return;
            knowledge.error = error instanceof ViewError ? error.message : "교훈 선택 상태를 확인하지 못했습니다. 입력을 유지하며 자동으로 다시 저장하지 않습니다.";
            if (write && error.status === 409) knowledge.data = null;
        } finally {
            if (write) work.observationMutations.delete(row.work_id);
            if (workObservationCurrent(row.work_id, epoch) && view.ai === ai) { knowledge.loading = false; renderInvestigationWork(); }
        }
    }
    function renderObservationKnowledge(target, row, view, busy) {
        const ai = view.ai, knowledge = ai.knowledgeView, selected = knowledge?.data ?? ai.data?.knowledgeSelection;
        if (view.data?.observation.source_scope !== "MANAGER_SSH_AUTH_METADATA_ONLY" || view.data.observation.rule_id !== "5760") return;
        const section = node("section", {className: "ai-review-record"}, node("h5", {text: "검토된 인증 교훈 · 업무별 선택"}),
            node("p", {className: "iw-caption", text: "과거 교훈을 새 AI 입력에 참고로 포함합니다. 선택은 모델 호출·기존 검토 수정·원천 승인·운영 승인과 별도입니다."}));
        const read = node("button", {type: "button", className: "iw-button", "data-work-action": "observation-knowledge-read", text: "등록 상태·선택 조회"}); read.disabled = busy;
        section.append(read);
        if (knowledge?.loading) section.append(node("p", {role: "status", text: "교훈의 기간과 선택 상태를 확인하고 있습니다."}));
        if (knowledge?.error) section.append(node("p", {className: "iw-notice is-error", role: "status", text: knowledge.error}));
        if (selected) {
            const labels = {AVAILABLE: "참고 가능", EXPIRED: "유효기간 만료", NOT_YET_VALID: "등록 시작 전", REVIEW_REQUIRED: "검토 미완료",
                VALIDITY_NOT_CONFIGURED: "기간 미설정", NOT_APPLICABLE: "이 관측에 해당하지 않음", UNAVAILABLE: "자료 확인 불가"};
            section.append(node("p", {text: `SSH 인증 관측의 분류·시각·신원 경계 · ${labels[selected.publication_status]} · ${selected.selected_publication_id ? "이 업무에 선택됨" : "선택하지 않음"}`}),
                node("p", {className: "iw-caption", text: "문안 검토: LOCAL_SELF_REPORTED · 현재 관측의 신원·침해나 조치 승인을 증명하지 않습니다."}));
            if (selected.validity?.valid_from && selected.validity.valid_until) section.append(node("p", {className: "iw-caption", text:
                `등록 유효기간 ${formattedTime(selected.validity.valid_from)} ~ ${formattedTime(selected.validity.valid_until)} KST · 자동 갱신 없음`}));
            if (selected.selection_status === "STALE") section.append(node("p", {className: "iw-notice", text: "등록 자료나 원천 연결이 달라졌습니다. 기존 선택·초안을 현재 근거로 사용하지 않으며 자동으로 다른 지식으로 바꾸지 않습니다."}));
            const select = node("button", {type: "button", className: "iw-button", "data-work-action": "observation-knowledge-select", text: "이 교훈을 AI 입력에 선택"});
            select.disabled = busy || !selected.writable || selected.publication_status !== "AVAILABLE" || row.status === "CLOSED" ||
                selected.selected_publication_id !== null && selected.selection_status === "SELECTED";
            const clear = node("button", {type: "button", className: "iw-button", "data-work-action": "observation-knowledge-clear", text: "참고 선택 해제"});
            clear.disabled = busy || !selected.writable || selected.selected_publication_id === null || row.status === "CLOSED";
            section.append(node("div", {className: "iw-actions"}, select, clear));
        }
        target.append(section);
    }
    function validateWorkObservationBriefing(data, row, intelligence) {
        requireValue(isObject(data) && data.work_id === row.work_id && data.work_revision === row.revision && data.case_id === row.context.subject_id &&
            data.source_context_sha256 === row.context.source_context_sha256 && data.intelligence_context_sha256 === intelligence.context_sha256 &&
            ["ready", "generating", "unavailable", "draft"].includes(data.status) && typeof data.generation_available === "boolean" && typeof data.review_writable === "boolean" &&
            (data.error === null || isText(data.error, 128)));
        const inspectionTarget = {subject_type: "observation", subject_id: row.context.subject_id, work_id: row.work_id};
        const knowledge = data.knowledge_selection === undefined ? null : validateObservationKnowledge(data.knowledge_selection, row);
        const inputChanged = ["OBSERVATION_CACHED_INPUT_CHANGED", "OBSERVATION_SELECTED_KNOWLEDGE_UNAVAILABLE"].includes(data.error), generationFailed = data.error === "OBSERVATION_PREVIOUS_GENERATION_FAILED";
        if (inputChanged || generationFailed) requireValue(data.status === "unavailable" && data.briefing_draft === null);
        if (data.briefing_draft === null) {
            requireValue(data.status !== "draft");
            const result = withDispatchInspection({draft: null, review: null, writable: data.review_writable, generationAvailable: data.generation_available, status: data.status, failed: data.error !== null, inputChanged, generationFailed}, data, inspectionTarget);
            return knowledge === null ? result : {...result, knowledgeSelection: knowledge};
        }
        const draft = data.briefing_draft, briefing = draft.briefing, references = new Map();
        const compactGrounding = ["OBS_SOURCE_GROUNDING_V1", "OBS_SOURCE_GROUNDING_V2"].includes(draft?.context_summary?.grounding_policy);
        requireValue(isObject(draft) && draft.kind === "AI_OBSERVATION_INVESTIGATION_BRIEFING" && draft.case_id === row.context.subject_id &&
            draft.work_id === row.work_id && draft.source_context_sha256 === row.context.source_context_sha256 && draft.intelligence_context_sha256 === intelligence.context_sha256 &&
            draft.source_origin === "NOT_VERIFIED" && draft.status === "DRAFT_NOT_REVIEWED" && draft.model_executed === true && isTime(draft.generated_at_utc) &&
            HASH.test(draft.input_sha256) && HASH.test(draft.draft_sha256) && isObject(draft.runtime_identity) && HASH.test(draft.runtime_identity.proof_sha256) &&
            isObject(draft.model_info) && draft.model_info.model_name === "qwen2.5:7b-instruct-q4_K_M" && draft.actions_created === 0 &&
            Array.isArray(draft.approval_requests) && draft.approval_requests.length === 0 && draft.global_gates === "BLOCKED" &&
            isObject(briefing) && isText(briefing.summary, 1000) && briefing.summary.trim().length >= 12 && Array.isArray(draft.references) &&
            draft.references.length > 0 && draft.references.length <= 34 && typeof draft.review_writable === "boolean" && draft.review_writable === data.review_writable);
        draft.references.forEach(ref => {
            requireValue(isObject(ref) && /^(?:O1|T1|[ARK][1-9][0-9]?|D[12]|H1)$/.test(ref.id) && !references.has(ref.id) && isText(ref.label, 1024) &&
                HASH.test(ref.sha256) && isText(ref.hash_scope, 128) && (ref.text === undefined || isText(ref.text, 2400)));
            const original = intelligence.referenceMap.get(ref.id);
            if (original) requireValue(Object.keys(ref).length === Object.keys(original).length && Object.entries(original).every(([key, value]) => ref[key] === value));
            else if (ref.id === "H1") {
                requireValue(Array.isArray(intelligence.runtime_observations) && intelligence.runtime_observations.length === 1);
                const supplied = intelligence.runtime_observations[0], asset = intelligence.assets.find(asset => asset.asset_id === supplied?.asset_id);
                requireValue(asset !== undefined);
                const runtime = validateAssetRuntimeObservation(supplied, asset.asset_id, asset.source_context_sha256);
                const expected = {id: "H1", kind: "COLLECTION_TIME_HOST_OBSERVATION", label: `수집 시점 호스트 실행 정보 · ${runtime.asset_id}`,
                    sha256: runtime.source_receipt_sha256, hash_scope: "PINNED_COLLECTION_RECEIPT",
                    text: "명시한 VM·SSH·boot·서비스의 수집 시점 자료입니다. 현재 신원·사건 시점 신원·CVE 영향·패치 완료·침해의 증거가 아닙니다."};
                requireValue(Object.keys(ref).length === Object.keys(expected).length && Object.entries(expected).every(([key, value]) => ref[key] === value));
            }
            else {
                requireValue(/^D[12]$/.test(ref.id) && ref.kind === "REVIEWED_KNOWLEDGE" && ref.hash_scope === "REVIEWED_DOCUMENT_BYTES" &&
                    isText(ref.text, 500) && isText(ref.chunk_id, 256) && isText(ref.access_scope, 128));
                if (ref.id === "D1" && knowledge?.selected_publication_id === OBSERVATION_KNOWLEDGE_ID) requireValue(
                    knowledge.selection_status === "SELECTED" && knowledge.publication_status === "AVAILABLE" &&
                    ref.sha256 === knowledge.document_sha256 && ref.access_scope === "explicit-auth-observation-reference" &&
                    ref.use === "PAST_CASE_REFERENCE_NOT_SELECTED_EVENT_PROVENANCE" && isText(ref.source_version, 128) &&
                    ref.text.startsWith("## 한계·읽기 전용 다음 조사\n") && ref.source_case_id === undefined);
                else requireValue(CASE_ID.test(ref.source_case_id));
            }
            references.set(ref.id, ref);
        });
        requireValue(references.get("O1")?.kind === "SELECTED_OBSERVATION");
        const refs = values => requireValue(Array.isArray(values) && values.length > 0 && values.length <= 2 && values.includes("O1") &&
            new Set(values).size === values.length && values.every(value => references.has(value)));
        refs(briefing.summary_refs);
        if (draft.context_summary !== undefined) requireValue(isObject(draft.context_summary));
        if (draft.context_summary?.grounding_policy !== undefined || draft.model_info.grounding_policy !== undefined) requireValue(
            compactGrounding && intelligence.observation.source_scope !== "MANAGER_SSH_AUTH_METADATA_ONLY" &&
            draft.context_summary.summary_method === "SOURCE_DERIVED_SELECTION" && draft.context_summary.context_question_method === undefined &&
            draft.context_summary.questions_method === (draft.context_summary.question_contract === "RECORD_PLAN_SELECTION_V3" ? "MODEL_SELECTED_PLANS_AND_REASON_BASIS" : draft.context_summary.question_contract === "RECORD_PLAN_SELECTION_V2" ? "MODEL_SELECTED_APPLICATION_QUESTIONS" : "MODEL_GENERATED_READ_ONLY_QUESTIONS") &&
            draft.model_info.grounding_policy === draft.context_summary.grounding_policy && draft.model_info.wire_format === "COMPACT_SOURCE_IDS" &&
            draft.model_info.summary_mode === "SOURCE_FACT_ID_SELECTION" && draft.model_info.questions_mode === (draft.context_summary.question_contract === "RECORD_PLAN_SELECTION_V3" ? "SELECTED_APP_PLAN_AND_BASIS" : draft.context_summary.question_contract === "RECORD_PLAN_SELECTION_V2" ? "SELECTED_APP_PLAN_MODEL_REASON" : "GENERATED_READ_ONLY_QUESTIONS") &&
            draft.model_info.output_adapter === "SOURCE_ID_PROJECTION_NO_TEXT_REWRITE");
        const v2Grounding = draft.context_summary?.grounding_policy === "OBS_SOURCE_GROUNDING_V2";
        if (v2Grounding) {
            const aliases = draft.references.map(ref => ref.id);
            const first = aliases.find(id => id.startsWith("A"));
            const second = ["T", "H", "D", "R", "K"].map(prefix => aliases.find(id => id.startsWith(prefix))).find(Boolean);
            const included = new Set(["O1", first, second, ...aliases.filter(id => /^D[12]$/.test(id))].filter(Boolean));
            const expectedIncluded = aliases.filter(id => included.has(id)), expectedOmitted = aliases.filter(id => !included.has(id));
            for (const scope of [draft.context_summary.input_reference_scope, draft.model_info.input_reference_scope]) requireValue(
                isObject(scope) && Object.keys(scope).length === 4 && scope.policy === "OBS_V2_REQUIRED_AND_REGISTERED_KNOWLEDGE_ONLY" &&
                scope.prepared_references_preserved === true && Array.isArray(scope.included_reference_ids) &&
                scope.included_reference_ids.length === expectedIncluded.length && scope.included_reference_ids.every((id, index) => id === expectedIncluded[index]) &&
                Array.isArray(scope.omitted_reference_ids) && scope.omitted_reference_ids.length === expectedOmitted.length &&
                scope.omitted_reference_ids.every((id, index) => id === expectedOmitted[index]));
        } else requireValue(draft.context_summary?.input_reference_scope === undefined && draft.model_info.input_reference_scope === undefined);
        if (draft.context_summary?.summary_method !== undefined) requireValue(
            draft.context_summary.summary_method === "SOURCE_DERIVED_SELECTION" &&
            (compactGrounding || intelligence.observation.source_scope === "MANAGER_SSH_AUTH_METADATA_ONLY") &&
            briefing.summary_refs.length === 1 && briefing.summary_refs[0] === "O1");
        const inquiryContract = draft.context_summary?.question_contract ?? draft.model_info.question_contract;
        if (inquiryContract === "RECORD_PLAN_SELECTION_V3") requireValue(draft.context_summary.reason_rendering ===
            "MODEL_SELECTED_BASIS_APP_RENDERED_REASON" && draft.model_info.reason_rendering === draft.context_summary.reason_rendering);
        if (inquiryContract !== undefined) requireValue(v2Grounding && [RECORD_INQUIRY_CONTRACT, "RECORD_PLAN_SELECTION_V1", "RECORD_PLAN_SELECTION_V2", "RECORD_PLAN_SELECTION_V3"].includes(inquiryContract) &&
            draft.context_summary?.question_contract === inquiryContract && draft.model_info.question_contract === inquiryContract);
        requireValue(Array.isArray(briefing.questions) && briefing.questions.length === 2 && Array.isArray(briefing.unknowns) &&
            briefing.unknowns.length >= 1 && briefing.unknowns.length <= 2 && briefing.unknowns.every(value => isText(value, 1000) && value.trim().length > 0));
        briefing.questions.forEach(item => {
            requireValue(isObject(item) && isText(item.question, 600) && item.question.trim().length > 0 && isText(item.reason, 600) && item.reason.trim().length > 0);
            const inquiry = observationQuestionInquiry(item);
            requireValue(inquiryContract === undefined ? inquiry === null : inquiry !== null);
            refs(item.evidence_refs);
            if (item.target !== undefined) {
                const target = item.target;
                requireValue(isObject(target) && /^[CE][1-9][0-9]?$/.test(target.id) && isText(target.label, 200) &&
                    ["REGISTERED_ADDRESS_CANDIDATE_NOT_CURRENT_IDENTITY", "SOURCE_OBSERVATION_NOT_VERIFIED", "HISTORICAL_REFERENCE_NOT_CURRENT_FACT", "SUPPORTING_REFERENCE_NOT_VERDICT"].includes(target.role) &&
                    isObject(target.reference_sha256s) && Object.keys(target.reference_sha256s).length === item.evidence_refs.length &&
                    item.evidence_refs.every(id => target.reference_sha256s[id] === references.get(id)?.sha256) &&
                    target.source_sha256 === references.get("O1")?.sha256);
                if (target.field !== null) requireValue(["src_ip", "dst_ip", "agent_ip"].includes(target.field) &&
                    target.address === intelligence.observation[target.field] && target.role === "REGISTERED_ADDRESS_CANDIDATE_NOT_CURRENT_IDENTITY");
                else requireValue(target.address === null);
            }
        });
        if (draft.context_summary?.context_question_method !== undefined) requireValue(
            draft.context_summary.context_question_method === "SOURCE_ROLE_SELECTION" &&
            draft.context_summary.summary_method === "SOURCE_DERIVED_SELECTION" &&
            intelligence.observation.source_scope === "MANAGER_SSH_AUTH_METADATA_ONLY" &&
            briefing.questions[0].evidence_refs[0] === "O1" && briefing.questions[0].evidence_refs.every(value =>
                value === "O1" || /^A[1-9][0-9]?$/.test(value) && references.get(value)?.kind === "REGISTERED_ASSET_CONTEXT"));
        if (references.has("H1")) requireValue(briefing.summary_refs.length === 1 && briefing.summary_refs[0] === "O1" &&
            !briefing.questions[0].evidence_refs.includes("H1") &&
            briefing.questions[1].evidence_refs.length === 2 && briefing.questions[1].evidence_refs[0] === "O1" && briefing.questions[1].evidence_refs[1] === "H1");
        const review = draft.review;
        if (review !== null) requireValue(isObject(review) && REVIEW_ID.test(review.review_id) && review.case_id === draft.case_id &&
            review.draft_sha256 === draft.draft_sha256 && review.input_sha256 === draft.input_sha256 && review.runtime_proof_sha256 === draft.runtime_identity.proof_sha256 &&
            ["ACCEPT", "REJECT"].includes(review.decision) && isTime(review.recorded_at_utc) && isText(review.reviewer, 80) && review.reviewer.trim().length > 0 &&
            isText(review.reason, 2000) && review.reason.trim().length > 0 && (review.corrected_summary === null || isText(review.corrected_summary, 1000)) &&
            review.principal_trust === "LOCAL_SELF_REPORTED" && review.scope === "INVESTIGATION_DRAFT_REVIEW_ONLY" &&
            review.actions_created === 0 && review.case_verdict_changed === false && review.knowledge_promoted === false &&
            draft.review_status === (review.decision === "ACCEPT" ? "ACCEPTED" : "REJECTED"));
        else requireValue(draft.review_status === "NOT_REVIEWED");
        const result = withDispatchInspection({draft, review, references, writable: data.review_writable, generationAvailable: data.generation_available, status: data.status, failed: data.error !== null}, data, inspectionTarget);
        return knowledge === null ? result : {...result, knowledgeSelection: knowledge};
    }
    async function loadWorkObservationIntelligence() {
        const work = state.work, row = work.detail?.work;
        if (state.view !== "work" || !row || row.context.subject_type !== "observation" || work.detailLoading || work.saving || work.observationMutations.has(row.work_id) || work.feedbackMutations.has(row.work_id)) return;
        resetWorkObservation(); const controller = new AbortController(), epoch = work.observationEpoch;
        work.observationController = controller;
        work.observationIntel = {workId: row.work_id, workRevision: row.revision, sourceSha: row.context.source_context_sha256, data: null, loading: true, error: null, ai: newBriefingView(row.context.subject_id)};
        renderInvestigationWork();
        try {
            const data = await fetchWorkObservationJSON(row.work_id, "/intelligence", "GET", controller);
            if (!workObservationCurrent(row.work_id, epoch) || controller.signal.aborted) return;
            work.observationIntel.data = validateWorkObservationIntelligence(data, row);
        } catch (error) {
            if (!workObservationCurrent(row.work_id, epoch) || controller.signal.aborted && controller.signal.reason !== "timeout") return;
            work.observationIntel.error = error instanceof ViewError ? error.message : "관측 인텔리전스를 확인하지 못했습니다.";
        } finally { if (workObservationCurrent(row.work_id, epoch)) { work.observationIntel.loading = false; renderInvestigationWork(); } }
    }
    async function requestWorkObservationBriefing(mode = "read") {
        if (!["read", "generate", "review"].includes(mode)) return;
        const work = state.work, row = work.detail?.work, view = work.observationIntel, epoch = work.observationEpoch;
        if (!row || !view?.data || !workObservationCurrent(row.work_id, epoch) || view.loading || work.observationMutations.has(row.work_id) || work.feedbackMutations.has(row.work_id)) return;
        const previous = view.ai, generate = mode === "generate", review = mode === "review";
        if (previous.loading || previous.knowledgeView?.loading || previous.data?.status === "generating" && mode !== "read" || generate && previous.data?.generationAvailable !== true || review && (!previous.data?.draft || !previous.data.writable)) return;
        let payload = null;
        if (review) {
            const form = previous.form;
            if (!["ACCEPT", "REJECT"].includes(form.decision) || !form.reviewer.trim() || !form.reason.trim()) { previous.error = "검토 결과, 표시명과 사유를 모두 입력하세요."; renderInvestigationWork(); return; }
            payload = {draft_sha256: previous.data.draft.draft_sha256, decision: form.decision, reviewer: form.reviewer.trim(), reason: form.reason.trim(),
                corrected_summary: form.corrected_summary.trim() || null, previous_review_id: previous.data.review?.review_id ?? null};
        }
        if (mode !== "read" && (work.questionsDirty || work.recordChecksDirty)) {
            previous.error = "미저장 질문 답변을 유지했습니다. 질문 기록을 저장하거나 명시적으로 버린 뒤 브리핑 생성·검토를 진행하세요.";
            renderInvestigationWork(); return;
        }
        const retainedData = previous.data, retainedQuestions = work.questions,
            retainedResponses = work.questionResponses, retainedQuestionsError = work.questionsError;
        if (mode !== "read") resetWorkQuestions();
        resetWorkObservationFeedback();
        const controller = new AbortController(); work.observationController?.abort(); work.observationController = controller;
        if (mode !== "read") work.observationMutations.add(row.work_id);
        previous.loading = mode === "read"; previous.error = null;
        previous.notice = generate ? "승인 모델로 한국어 조사 초안을 생성하고 있습니다. 수 분이 걸릴 수 있습니다." : review ? "로컬 검토 의견을 저장하고 있습니다." : null;
        if (generate) { previous.data = null; previous.securityInspection = null; }
        renderInvestigationWork();
        try {
            const data = await fetchWorkObservationJSON(row.work_id, review ? "/ai-briefing/review" : "/ai-briefing", mode === "read" ? "GET" : "POST", controller, payload);
            if (!workObservationCurrent(row.work_id, epoch) || controller.signal.aborted) return;
            previous.data = validateWorkObservationBriefing(data, row, view.data);
            if (previous.data.knowledgeSelection) previous.knowledgeView = {data: previous.data.knowledgeSelection, loading: false, error: null};
            const questionBinding = work.questions?.checklist?.binding, draft = previous.data.draft;
            if (questionBinding && (!draft || questionBinding.draft_sha256 !== draft.draft_sha256 ||
                    questionBinding.input_sha256 !== draft.input_sha256 || questionBinding.runtime_proof_sha256 !== draft.runtime_identity.proof_sha256 ||
                    questionBinding.review_id !== previous.data.review?.review_id || previous.data.review?.decision !== "ACCEPT")) {
                cancelWorkQuestionsRead();
                work.questions.checklist.writable = false;
                work.questionsError = "브리핑·검토 기준이 바뀌었습니다. 기존 답변은 읽기 전용으로 보존하며 현재 질문을 명시적으로 다시 조회해야 합니다.";
            }
            previous.notice = generate ? "생성된 초안의 인용과 미확인 내용을 검토하세요. 조사 업무 부록에서 함께 내려받을 수 있습니다." : review ? "검토 의견을 보존했습니다. 원천 판정과 운영 승인은 바뀌지 않습니다." : null;
            if (!review && previous.formDraftSha && previous.data.draft && previous.formDraftSha !== previous.data.draft.draft_sha256 &&
                    ["reason", "corrected_summary", "decision"].some(key => previous.form[key])) {
                previous.form.decision = "";
                previous.notice = "초안이 바뀌었습니다. 작성한 의견은 유지했으니 새 근거와 대조하고 검토 결과를 다시 선택하세요.";
            }
            if (previous.data.draft) previous.formDraftSha = previous.data.draft.draft_sha256;
            if (review) previous.form = {reviewer: payload.reviewer, decision: "", reason: "", corrected_summary: ""};
        } catch (error) {
            if (!workObservationCurrent(row.work_id, epoch) || controller.signal.aborted && controller.signal.reason !== "timeout") return;
            if (generate && retainInspectionView(error, retainedData)) {
                previous.data = retainedData;
                work.questions = retainedQuestions; work.questionResponses = retainedResponses;
                work.questionsError = retainedQuestionsError;
            }
            if (error.securityInspection) previous.securityInspection = error.securityInspection;
            previous.error = error instanceof ViewError ? error.message : "AI 조사 브리핑 요청 결과를 확인하지 못했습니다."; previous.notice = null;
            if (mode === "read" || error.status === 409) previous.data = null;
        } finally {
            if (mode !== "read") work.observationMutations.delete(row.work_id);
            if (workObservationCurrent(row.work_id, epoch)) { previous.loading = false; renderInvestigationWork(); }
        }
    }
    function useWorkObservationGuide(questionId, workId, revision, intelligenceSha) {
        const work = state.work, row = work.detail?.work, view = work.observationIntel;
        if (state.view !== "work" || !row || work.selected !== row.work_id || workId !== row.work_id || !work.editForm) return;
        if (work.saving || work.detailLoading || work.needsRefresh || !work.writable || row.status === "CLOSED" ||
            work.mutations.has(row.work_id) || work.observationMutations.has(row.work_id) || work.feedbackMutations.has(row.work_id)) {
            work.notice = "현재 업무 입력을 유지했습니다. 저장·재조회 상태를 확인하고, 종료 업무는 명시적으로 재개한 뒤 안내를 담으세요.";
            renderInvestigationWork(); return;
        }
        let data, question;
        try {
            requireValue(workObservationCurrent(row.work_id, work.observationEpoch) && !view.loading && view.data &&
                String(row.revision) === revision && HASH.test(intelligenceSha) && view.data.context_sha256 === intelligenceSha);
            data = validateWorkObservationIntelligence(view.data, row);
            requireValue(data.observation.source_scope === "MANAGER_SSH_AUTH_METADATA_ONLY");
            question = data.next_questions.find(item => item.id === questionId);
            requireValue(question && question.reference_ids.every(id => data.referenceMap.has(id)));
        } catch {
            work.notice = "업무 개정이나 고정 안내 맥락이 바뀌었습니다. 기존 입력을 유지하며 같은 업무의 관측 인텔리전스를 다시 조회하세요.";
            renderInvestigationWork(); return;
        }
        const marker = `[고정 조사 안내 ${question.id} / ${data.context_sha256}]`;
        const current = work.editForm.next_action;
        if (typeof current !== "string") return;
        if (current.includes(marker)) {
            work.notice = "같은 고정 안내가 다음 조사 입력에 이미 있습니다. 기존 입력은 유지하며 직접 편집하거나 업무 기록을 저장하세요.";
            renderInvestigationWork(); return;
        }
        const proposal = `${marker}\n${question.text}\n참고 근거: ${question.reference_ids.join(" · ")}\n업무 ${row.work_id} / 개정 ${row.revision} / 원천 맥락 ${row.context.source_context_sha256}\n앱의 고정 안내이며 원천 사실 확정·AI 채택·새 증거 등록·조치 승인이 아닙니다.`;
        const next = current ? `${current}\n\n${proposal}` : proposal;
        if (next.length > 1000) {
            work.notice = "기존 입력을 유지했습니다. 안내를 더하면 다음 조사 행동의 1,000자 한도를 넘으므로 직접 정리하세요.";
            renderInvestigationWork(); return;
        }
        work.editForm.next_action = next;
        work.notice = "다음 조사 행동 입력에만 추가했습니다. 조사 결과·근거·미확인은 기록 사유에 작성하고 업무 기록 저장을 눌러야 보존됩니다. AI 검토·후보·판정·조치 승인은 바뀌지 않습니다.";
        renderInvestigationWork(); byId("iw-edit-next_action")?.focus();
    }
    function renderWorkObservationIntelligence() {
        const target = byId("work-observation-intelligence"), work = state.work, row = work.detail?.work;
        if (!target || !row || row.context.subject_type !== "observation") return;
        const view = work.observationIntel?.workId === row.work_id && work.observationIntel.workRevision === row.revision &&
            work.observationIntel.sourceSha === row.context.source_context_sha256 ? work.observationIntel : null;
        const pending = work.observationMutations.has(row.work_id), busy = pending || !!view?.loading || work.detailLoading || work.saving;
        const load = node("button", {type: "button", className: "iw-button", "data-work-action": "observation-intelligence", text: view?.data ? "관측 인텔리전스 다시 조회" : "관측 인텔리전스 열기"}); load.disabled = busy;
        target.setAttribute("aria-busy", String(busy));
        target.replaceChildren(node("div", {className: "iw-actions"}, node("h3", {text: "관측 인텔리전스"}), load),
            node("p", {className: "iw-caption", text: "등록 당시의 미검토 관측을 조사 맥락과 연결합니다. 현재 수신 연결이나 자산 신원·영향·침해가 확인되었다는 뜻이 아닙니다."}));
        if (row.source_binding_status !== "CURRENT") target.append(node("p", {className: "iw-notice", text: "현재 수신 원천은 재확인이 필요합니다. 이 화면은 보존된 업무 맥락을 읽으며 현재 원천 연결을 주장하지 않습니다."}));
        if (view?.loading) target.append(node("p", {className: "iw-caption", role: "status", text: "보존 업무의 자산·관련 사례·참고 자료를 읽고 있습니다."}));
        if (view?.error) target.append(node("p", {className: "iw-notice is-error", role: "status", text: view.error}));
        if (!view?.data) return;
        const data = view.data, references = data.referenceMap;
        target.append(node("p", {className: "iw-caption", text: `${data.status === "PARTIAL" ? "일부 맥락 미확인" : "제공된 맥락 조회됨"} · 개정 ${data.work_revision} · 조회 ${formattedTime(data.generated_at_utc)} KST · 원천 NOT_VERIFIED / 판정 UNRESOLVED`}),
            node("p", {className: "iw-caption", text: `${data.observation.synthetic_marker_present === true ? "합성 표식 있음" : data.observation.synthetic_marker_present === false ? "합성 표식 미관찰 · 실측 미확인" : "합성 표식 관측 미제공"} · ${data.observation.unknown_marker_present === true ? "미확인 표식 있음" : "원천 미검토"}`}),
            node("p", {className: "artifact-hash", text: `보존 맥락 ${data.observation_context_sha256} · 인텔리전스 맥락 ${data.context_sha256}`}));
        if (data.retained_observation_comparison) {
            const comparison = data.retained_observation_comparison;
            target.append(node("h4", {text: "명시 저장한 관련 관측"}), node("p", {text: "T1 · 선택 당시 개정과 원천 해시입니다. 현재 재조회·같은 사건·인과·침해·분석가 결론은 포함하지 않습니다."}));
            comparison.members.forEach(member => target.append(node("p", {text: `업무 ${member.work_id} · 보존 개정 ${member.work_revision} · ${member.source_timestamp ?? "원천 시각 미제공"} · ${member.source_origin}`}),
                node("p", {className: "artifact-hash", text: `보존 원천 맥락 ${member.source_context_sha256}`}),
                node("button", {type: "button", className: "iw-button", "data-work-action": "open", "data-work-id": member.work_id, text: "관련 업무 현재 기록 열기"})));
        }
        if (data.observation.source_scope === "RETAINED_GATEWAY_CANARY_METADATA_ONLY") target.append(node("p", {className: "iw-caption", text:
            `Canary 출력 경계 · ${data.observation.signature} · SHA-256 ${data.observation.canary_sha256}. 모델 실행 감사 기록 ${data.observation.model_executed === true ? "true" : data.observation.model_executed === false ? "false" : "미제공"}. Agent·주소를 추정하지 않았으며 실제 비밀 유출·침해·현재 모델 상태·조치 승인과 별개입니다.`}));
        if (data.observation.source_scope === "MANAGER_WEB_ACCESS_METADATA_ONLY") target.append(node("p", {className: "iw-caption", text:
            `웹 서비스 metadata ${data.observation.http_method} · HTTP ${data.observation.http_status} · Agent 등록 주소 ${data.observation.agent_ip || "미제공"}. 등록 주소는 통신 목적 IP나 현재 자산 신원의 증명이 아닙니다. Indexer 문서·PCAP·원천 발생 시각은 제공되지 않았습니다.`}));
        if (data.observation.source_scope === "MANAGER_SSH_AUTH_METADATA_ONLY") target.append(node("p", {className: "iw-caption", text:
            `sshd ${AUTHENTICATION_CORRELATIONS.has(data.observation.rule_id) ? "반복 실패 상관" : `인증 ${data.observation.auth_outcome === "SUCCESS" ? "성공" : "실패"}`} 분류 · Wazuh 규칙 ${data.observation.rule_id} · 실제 요청 횟수·침해·정탐·브루트포스 판정 아님. Agent 등록 주소 ${data.observation.agent_ip || "미제공"}는 통신 목적 IP나 현재 자산 신원의 증명이 아닙니다. 계정 원문·원천 발생 시각·Indexer 문서·PCAP은 제공되지 않았습니다.`}));
        let runtimeObservations = [];
        if (data.runtime_observations !== undefined && data.runtime_observations !== null) {
            if (Array.isArray(data.runtime_observations) && data.runtime_observations.length <= 1 && data.runtime_observations.every(note =>
                isObject(note) && data.assets.some(asset => asset.asset_id === note.asset_id))) runtimeObservations = data.runtime_observations;
            else target.append(node("p", {className: "iw-notice", text: "수집 시점 실행 정보의 연결 범위를 확인하지 못했습니다. 이 주석만 미확인으로 남기며 보존 관측·자산·관련 사건은 유지합니다."}));
        }
        const assetSection = node("section", {className: "observation-intelligence-section"}, node("h4", {text: "등록 자산 맥락과 영향 확인"}));
        if (!data.assets.length) assetSection.append(node("p", {className: "iw-caption", text: "연결할 등록 자산 맥락을 확인하지 못했습니다. IP만으로 자산 신원을 확정하지 않습니다."}));
        data.assets.forEach(asset => {
            const card = node("article", {className: "observation-context-card"}, node("h5", {text: asset.label}),
                node("p", {className: "iw-caption", text: `${asset.asset_id} · ${{HISTORICAL_MEASURED: "보존 실측", NOT_VERIFIED: "미확인", SYNTHETIC: "합성", MIXED: "여러 출처"}[asset.origin]}`}),
                node("p", {text: "등록 주소가 일치하는 조사 후보입니다. 현재 자산 신원·현재 버전·현재 영향의 증명이 아닙니다."}),
                node("p", {className: "iw-caption", text: asset.matched_addresses.map(match => `${match.observation_field === "src_ip" ? "출발" : match.observation_field === "agent_ip" ? "Agent 등록 주소" : "목적"} ${match.address}`).join(" · ")}),
                briefingReferenceChips(asset.reference_ids, references));
            card.append(node("button", {type: "button", className: "iw-button", "data-work-observation-asset": asset.asset_id, text: "통합 자산 자료 열기"}));
            if (asset.vulnerability_findings.length) {
                const list = node("ul", {className: "iw-priority-reasons"});
                asset.vulnerability_findings.forEach(finding => list.append(node("li", {}, node("span", {text: `${finding.vulnerability_id || finding.finding_id || "식별자 미제공"} · 원 결과 ${finding.vulnerability_verdict || "미확인"} · 수동 검토 ${finding.manual_verdict || "미확인"} · 출처 ${finding.origin || "미확인"}`}), briefingReferenceChips(finding.reference_ids, references))));
                card.append(node("h5", {text: "보존 취약점 결과"}), list);
            } else card.append(node("p", {className: "iw-caption", text: "취약점 결과 근거 미제공"}));
            if (asset.cves.length) card.append(node("p", {className: "iw-caption", text: `연결된 CVE · ${asset.cves.join(" · ")}`}));
            card.append(node("h5", {text: "CISA KEV 참고"}), node("p", {className: "iw-caption", text: "공개 목록 등재는 이 자산의 실제 영향·노출·침해 판정과 별도입니다."}));
            if (!asset.kev.rows.length) card.append(node("p", {className: "iw-caption", text: "공개 목록 대조 자료 미확인"}));
            asset.kev.rows.forEach(item => card.append(node("p", {text: `${item.cve_id} · ${item.catalog_membership === "IN_CATALOG" ? "이 KEV 사본에 등재" : "이 KEV 사본에서 미등재"}`})));
            if (asset.kev.reference_ids.length) card.append(briefingReferenceChips(asset.kev.reference_ids, references));
            const runtime = renderAssetRuntimeObservation(runtimeObservations.find(note => note.asset_id === asset.asset_id), asset.asset_id, asset.source_context_sha256);
            if (runtime) card.append(runtime);
            assetSection.append(card);
        });
        target.append(assetSection);
        const related = node("section", {className: "observation-intelligence-section"}, node("h4", {text: "관련 보존 사례 · 현재 사건 귀속 아님"}));
        if (!data.related_cases.length) related.append(node("p", {className: "iw-caption", text: "관련 보존 사례 근거 미제공"}));
        data.related_cases.forEach(item => {
            const card = node("article", {className: "observation-context-card"}, node("h5", {text: item.title}), node("p", {className: "iw-caption", text: `${formattedTime(item.observed_at)} KST · 보존 판정 ${item.verdict}`}),
                node("p", {className: "iw-caption", text: "다른 시점의 참고 사례입니다. 해당 사례의 사실·판정을 이 관측으로 전이하지 않습니다."}), briefingReferenceChips(item.reference_ids, references));
            if (state.snapshot?.cases?.some(value => value.id === item.case_id)) card.append(node("button", {type: "button", className: "iw-button", "data-case-id": item.case_id, text: "보존 사례 조사 열기"}));
            related.append(card);
        });
        target.append(related);
        for (const [heading, items] of [["아직 모르는 점", data.unknowns], ["다음 조사 질문", data.next_questions]]) {
            const manualGuide = heading === "다음 조사 질문" && data.observation.source_scope === "MANAGER_SSH_AUTH_METADATA_ONLY";
            const section = node("section", {className: "observation-intelligence-section"}, node("h4", {text: manualGuide ? "고정 조사 안내 · 모델 사용 안 함" : heading})), list = node("ul", {className: "iw-priority-reasons"});
            if (manualGuide) section.append(node("p", {className: "iw-caption", text: "앱이 제공하는 읽기 전용 조사 안내이며 원천 사실을 확정하거나 AI 질문을 채택한 결과가 아닙니다. AI가 꺼졌거나 생성에 실패해도 이용할 수 있습니다. 조사 결과·근거·미확인은 기존 업무의 기록 사유에 적고 명시적으로 저장하세요. 참조 문자열은 분석가의 기록이며 새 원천 증거 등록이 아닙니다."}));
            items.forEach(item => {
                const entry = node("li", {}, node("span", {text: item.text}), briefingReferenceChips(item.reference_ids, references));
                if (manualGuide) {
                    const use = node("button", {type: "button", className: "iw-button", "data-work-action": "observation-guide-use",
                        "data-work-guide-question": item.id, "data-work-id": row.work_id, "data-work-revision": String(row.revision),
                        "data-work-intelligence-sha": data.context_sha256, "aria-label": `${item.text} · 다음 조사에 담기`, text: "다음 조사에 담기"});
                    use.disabled = busy || work.needsRefresh || !work.writable || row.status === "CLOSED" ||
                        work.mutations.has(row.work_id) || work.feedbackMutations.has(row.work_id);
                    entry.append(use);
                }
                list.append(entry);
            });
            section.append(list); target.append(section);
        }
        const sources = node("details", {className: "ai-draft-metadata"}, node("summary", {text: "제공 원천과 참조 해시 확인"}));
        const sourceNames = {OBSERVATION: "보존 관측", ASSET_BINDING: "등록 자산 후보", VULNERABILITY: "취약점 결과", KEV: "KEV 참고", RELATED_CASES: "보존 관련 사례"};
        data.source_status.forEach(item => sources.append(node("p", {className: "iw-caption", text: `${sourceNames[item.source]}${item.asset_id ? ` · ${item.asset_id}` : ""} · ${{AVAILABLE: "자료 제공", SOURCE_NOT_PROVIDED: "자료 미제공", UNAVAILABLE: "조회 불가"}[item.status]} · ${item.reason}`})));
        data.references.forEach(ref => sources.append(node("p", {className: "artifact-hash", text: `${ref.id} · ${ref.label} · ${ref.hash_scope} · SHA-256 ${ref.sha256}`})));
        target.append(sources);
        renderObservationSnortComparison(target, row, data.offline_snort_comparison);
        target.append(node("section", {id: "work-observation-briefing", className: "observation-intelligence-section", "aria-label": "미검토 관측 AI 조사 브리핑"}));
        renderWorkObservationBriefing(byId("work-observation-briefing"), row, view);
    }
    function renderObservationSnortComparison(target, row, comparison) {
        if (comparison == null) return;
        const section = node("section", {className: "observation-intelligence-section"}, node("h4", {text: "Snort 오프라인 규칙 비교 참고"}));
        try {
            const data = comparison;
            requireValue(isObject(data) && data.schema_version === 1 && data.scope === "RETAINED_OBSERVATION_SNORT_OFFLINE_REFERENCE_ONLY" &&
                ["AVAILABLE", "UNAVAILABLE"].includes(data.status) && data.work_id === row.work_id && data.observation_id === row.context.subject_id &&
                (data.source_context_sha256 === row.context.source_context_sha256 || data.status === "UNAVAILABLE" && data.source_context_sha256 === null) &&
                data.binding_scope === "SAME_RULE_REVISION_OFFLINE_REFERENCE" && data.source_review === "NOT_VERIFIED" && data.counts_as_accepted_alert === false &&
                data.incident_verdict === "UNRESOLVED" && data.model_coverage === "NOT_INCLUDED_IN_EXISTING_AI_INPUT_OR_OUTPUT" &&
                isObject(data.engine) && data.engine.name === "Snort" && data.engine.version === "3.12.2.0" && data.engine.daq_version === "3.0.27" && data.engine.role === "SECONDARY_OFFLINE_VALIDATION" &&
                data.actions_created === 0 && data.model_calls === 0 && data.case_verdict_changed === false && Array.isArray(data.approval_requests) && !data.approval_requests.length &&
                isObject(data.rules) && data.rules.suricata_rev === 3 && data.rules.snort_rev === 1 &&
                (data.rules.suricata_sid === 9020001 && data.rules.snort_sid === 9100040 || data.rules.suricata_sid === 9020010 && data.rules.snort_sid === 9100041) &&
                String(row.context.native_facts.observation.sid) === String(data.rules.suricata_sid) && String(row.context.native_facts.observation.rev) === "3" &&
                isObject(data.evidence) && data.evidence.id === "EV-SNORT-011" && data.evidence.summary_path === "evidence/EV-SNORT-011/summary.json" &&
                Array.isArray(data.cases) && data.cases.length === (data.status === "AVAILABLE" ? 2 : 0));
            section.append(node("p", {className: "iw-caption", text: "동일 규칙 개정의 보조 오프라인 참고입니다. 이 업무 경보와 같은 패킷·사건이라는 연결은 확인하지 않았습니다. 기존 AI 입력·출력·검토에는 포함되지 않았습니다."}));
            if (data.status === "UNAVAILABLE") section.append(node("p", {text: "현재 고정 근거 또는 업무 연결을 확인하지 못했습니다. 결과를 0건이나 탐지 성공으로 바꾸지 않습니다."}));
            else {
                requireValue(HASH.test(data.evidence.summary_sha256));
                const rows = data.cases.map((item, index) => {
                    requireValue(isObject(item) && item.id === (data.rules.suricata_sid === 9020001 ? ["ssh4", "ssh5"] : ["post9", "post10"])[index] &&
                        item.threshold_position === (index ? "AT_THRESHOLD" : "BELOW_THRESHOLD") && item.pcap_origin === "RETAINED_RUNTIME_PCAP_PREFIX" &&
                        item.processing === "OFFLINE_REPLAY" && HASH.test(item.pcap_sha256) && isCount(item.pcap_bytes) && isCount(item.pcap_record_count) &&
                        item.expected_alert_count === index && item.observed_alert_count === index && item.other_alert_count === 0 && item.native_exit_code === 0 &&
                        item.other_alert_scope === "OUTSIDE_9100040_AND_9100041" && isCount(item.other_compared_rule_alert_count) &&
                        isCount(item.total_alert_count) && item.total_alert_count === item.observed_alert_count + item.other_compared_rule_alert_count + item.other_alert_count);
                    return node("p", {text: `${index ? "임계값 도달" : "임계값 미만"} · PCAP record ${item.pcap_record_count} · 선택 SID 기대/실제 ${item.expected_alert_count}/${item.observed_alert_count} · 전체 경보 ${item.total_alert_count} · 다른 비교 SID 경보 ${item.other_compared_rule_alert_count}`});
                });
                section.append(node("p", {text: `Suricata ${data.rules.suricata_sid} rev3 ↔ Snort ${data.rules.snort_sid} rev1`}), ...rows);
            }
            section.append(node("p", {className: "iw-caption", text: "SYN 패킷량·로그인 URI POST 요청량의 임계값 비교입니다. PCAP record는 인증 시도/실패 횟수가 아니며 실제 인증 실패·브루트포스·침해·조치 승인으로 확대하지 않습니다."}));
        } catch { section.append(node("p", {text: "오프라인 비교의 연결 범위를 확인하지 못했습니다. 이 주석만 미확인으로 남기며 기존 조사와 AI 기록은 유지합니다."})); }
        target.append(section);
    }
    function renderWorkObservationBriefing(target, row, view) {
        if (!target) return;
        const ai = view.ai, pending = state.work.observationMutations.has(row.work_id), feedbackPending = state.work.feedbackMutations.has(row.work_id), serverGenerating = ai.data?.status === "generating", busy = pending || feedbackPending || ai.loading || ai.knowledgeView?.loading || serverGenerating;
        const read = node("button", {type: "button", className: "iw-button", "data-work-action": "observation-briefing-read", text: "저장 브리핑·상태 조회"}); read.disabled = pending || feedbackPending || ai.loading;
        const generate = node("button", {type: "button", className: "iw-button iw-primary", "data-work-action": "observation-briefing-generate", text: pending || serverGenerating ? "브리핑 처리 중" : "AI 조사 브리핑 생성"}); generate.disabled = busy || ai.data?.generationAvailable !== true;
        const report = node("button", {type: "button", className: "iw-button", "data-work-action": "report", "data-work-id": row.work_id, text: "업무·AI 보고서 내려받기"}); report.disabled = pending || feedbackPending;
        target.append(node("h4", {text: "AI 조사 브리핑 · 원천 미검토"}), node("p", {className: "iw-caption", text: "보존 관측·등록 자산 후보·관련 사례·검토 지식에서 한국어 초안과 조사 질문을 작성합니다. 생성 버튼만 모델을 호출하며 원 판정·조치 승인을 변경하지 않습니다."}), node("div", {className: "iw-actions"}, read, generate, report));
        renderObservationKnowledge(target, row, view, busy);
        const status = node("div", {className: "briefing-status", role: "status", "aria-live": "polite"});
        if (ai.loading) status.append(node("p", {text: "저장된 브리핑·검토 상태를 읽고 있습니다."}));
        if (ai.notice) status.append(node("p", {className: pending ? "briefing-generation-note" : "iw-caption", text: ai.notice}));
        if (serverGenerating && !pending) status.append(node("p", {className: "briefing-generation-note", text: "서버에서 생성 중입니다. 완료 여부는 상태를 명시적으로 조회해 확인하세요."}));
        if (ai.error) status.append(node("p", {className: "iw-notice is-error", text: ai.error}));
        if (ai.data?.inputChanged) status.append(node("p", {className: "iw-caption", text: "이전 입력의 초안·검토는 보존했습니다. 변경된 입력으로 새 초안을 명시적으로 생성하세요."}));
        else if (ai.data?.generationFailed) status.append(node("p", {className: "iw-notice is-error", text: "이전 생성은 실패로 보존되어 현재 초안이 없습니다. 실패 기록을 확인하고 재생성은 명시적으로 진행하세요."}));
        else if (ai.data?.failed) status.append(node("p", {className: "iw-notice is-error", text: "최근 생성은 성공으로 확인되지 않았습니다. 이전 초안이 있으면 보존 기록으로 표시합니다."}));
        target.append(status);
        const securityNote = dispatchInspectionPanel(ai.securityInspection ?? ai.data?.securityInspection, ai.data?.securityInspectionError);
        if (securityNote) target.append(securityNote);
        const inspectionHistory = inspectionHistoryPanel(ai.data);
        if (inspectionHistory) target.append(inspectionHistory);
        if (!ai.data?.draft) {
            if (!busy && !ai.data?.inputChanged && !ai.data?.generationFailed) target.append(node("p", {className: "iw-caption", text: ai.data?.generationAvailable ? "저장된 초안이 없습니다. 필요할 때 생성하세요." : ai.data ? "승인 모델 연결이 확인되지 않아 생성할 수 없습니다. 보존된 조사 근거는 계속 확인할 수 있습니다." : "먼저 저장 브리핑과 모델 연결 상태를 조회하세요. 연결이 없으면 생성하지 않습니다."}));
            return;
        }
        const {draft, review, references} = ai.data, briefing = draft.briefing;
        const masking = inputMaskingPanel(draft.model_info); if (masking) target.append(masking);
        const performance = nativePerformancePanel(draft.model_info); if (performance) target.append(performance);
        const sourceSelectedSummary = draft.context_summary?.summary_method === "SOURCE_DERIVED_SELECTION";
        const compactGrounding = ["OBS_SOURCE_GROUNDING_V1", "OBS_SOURCE_GROUNDING_V2"].includes(draft.context_summary?.grounding_policy);
        target.append(node("div", {className: "ai-draft-summary-heading"}, node("h5", {text: compactGrounding ? "원천 필드로 정리한 관측 요약 · 선택 ID 해석" : sourceSelectedSummary ? "원천에서 정리한 관측 요약 · 모델 선택" : "모델이 작성한 조사 요약"}),
            node("span", {className: "quiet-badge", text: {NOT_REVIEWED: "검토 전", ACCEPTED: "채택 · 로컬 검토", REJECTED: "기각 · 로컬 검토"}[draft.review_status]})),
            node("p", {className: "briefing-summary", text: briefing.summary}), briefingReferenceChips(briefing.summary_refs, references),
            node("p", {className: "iw-caption", text: "O1은 원천 미검토 관측입니다. 인용은 사실성·자산 동일성·침해 성공의 증명이 아닙니다."}));
        if (compactGrounding) target.append(node("p", {className: "iw-caption", text: draft.context_summary.question_contract === "RECORD_PLAN_SELECTION_V3" ? "모델은 계획과 허용 근거 ID를 선택했습니다. 질문·계획·이유 문장은 앱이 선택 근거에서 변환했으며 모델의 자유 설명이 아닙니다." : draft.context_summary.question_contract === "RECORD_PLAN_SELECTION_V2" ? "요약·조사 질문·계획은 앱 작성 절차이며 모델은 계획 선택과 이유 설명만 수행했습니다. 미실행 절차이며 수집된 증거가 아닙니다." : "요약·미확인 문장은 제공한 원천 선택 ID를 앱에서 해석했습니다. 아래 두 질문과 이유는 모델이 작성한 원문이며, 앱이 고정 질문으로 대체하지 않았습니다."}));
        target.append(node("h5", {text: ["RECORD_PLAN_SELECTION_V2", "RECORD_PLAN_SELECTION_V3"].includes(draft.context_summary.question_contract) ? "모델이 선택한 앱 작성 조사 질문" : compactGrounding ? "모델이 작성한 두 조사 질문" : "다음 조사 질문"}));
        const questions = node("ol", {className: "briefing-questions"});
        const sourceSelectedContextQuestion = draft.context_summary?.context_question_method === "SOURCE_ROLE_SELECTION";
        briefing.questions.forEach((item, index) => questions.append(node("li", {className: "briefing-question"},
            sourceSelectedContextQuestion ? node("p", {className: "iw-caption", text: index === 0 ? "원천 역할에서 선택한 연결 확인 질문" : "모델이 작성한 추가 조사 질문"}) : null,
            item.target ? node("p", {className: "iw-caption", text: `조사 대상: ${item.target.label}${item.target.field ? ` · ${item.target.field} = ${item.target.address}` : ""}`}) : null,
            node("strong", {text: item.question}), ["RECORD_PLAN_SELECTION_V2", "RECORD_PLAN_SELECTION_V3"].includes(item.investigation?.contract) ? node("p", {text: "모델이 선택한 앱 작성 조사 질문"}) : null, ...modelQuestionDetailNodes(item), briefingReferenceChips(item.evidence_refs, references))));
        target.append(questions, aiTextList("아직 확인하지 못한 내용", briefing.unknowns));
        const v2Scope = draft.context_summary?.grounding_policy === "OBS_SOURCE_GROUNDING_V2" ? draft.context_summary.input_reference_scope : null;
        const metadata = node("details", {className: "ai-draft-metadata"}, node("summary", {text: v2Scope ? "보존 근거·실제 전송 범위·모델 실행 확인" : "입력 근거·모델 실행·초안 해시 확인"}),
            node("p", {className: "iw-caption", text: "이 초안을 생성했을 당시의 기록입니다. 현재 모델 서버의 가동 증명이 아닙니다."}));
        if (draft.context_summary?.question_input_scope === "TARGET_ROLES_NO_ADDRESS_OR_CASE_ID_TEXT") metadata.append(node("p", {className: "iw-caption", text: "질문 작성에는 대상 역할을 전송했고 실제 주소·과거 사건 고유 ID 텍스트는 생략했습니다. 표시 주소와 요약은 원천에서 정리한 정보이며 모델이 직접 확인한 값이 아닙니다."}));
        if (v2Scope) metadata.append(node("p", {className: "iw-caption", text:
            `이번 전송 포함: ${v2Scope.included_reference_ids.join(" · ")} / 준비본에만 보존: ${v2Scope.omitted_reference_ids.join(" · ") || "없음"}. 전송 포함은 모델의 인용·기여·원천 승인과 별도입니다.`}));
        draft.references.forEach(ref => metadata.append(node("article", {className: "briefing-reference"}, node("h5", {text: `${ref.id} · ${ref.label}`}), node("p", {text: ref.text || ""}),
            v2Scope ? node("p", {className: "iw-caption", text: v2Scope.included_reference_ids.includes(ref.id) ? "이번 모델 전송에 포함한 참고" : "준비본에 보존한 맥락 · 이번 모델 전송에서는 생략"}) : null,
            ref.kind === "REVIEWED_KNOWLEDGE" ? node("p", {className: "iw-caption", text: ref.source_case_id ?
                `검토된 과거 참고 지식 · 원 사례 ${ref.source_case_id} · ${ref.chunk_id} · 현재 관측 사실과 별도` :
                "명시 선택한 인증 관측 교훈 · LOCAL_SELF_REPORTED 문안 검토 · 현재 관측 사실과 별도"}) : null,
            ref.kind === "COLLECTION_TIME_HOST_OBSERVATION" ? node("p", {className: "iw-caption", text: "H1은 별도로 검증한 수집 당시 실행 정보입니다. O1의 원천 승인·현재/사건 시각 신원·취약점 영향·침해의 근거로 승격하지 않습니다."}) : null,
            node("p", {className: "artifact-hash", text: `${ref.kind} · ${ref.hash_scope} · ${ref.sha256}`}))));
        metadata.append(node("dl", {className: "packet-facts"}, fact("승인 모델", draft.model_info.model_name, true), fact("입력 SHA-256", draft.input_sha256, true),
            fact("브리핑 SHA-256", draft.draft_sha256, true), fact("실행 근거 SHA-256", draft.runtime_identity.proof_sha256, true)));
        if (compactGrounding) metadata.append(node("p", {className: "iw-caption", text: `질문 검증 계약: ${draft.context_summary.grounding_policy} · 생성 당시 정책이며 현재 원천 승인과 별도입니다.`}));
        target.append(metadata);
        if (review) target.append(node("article", {className: "ai-review-record"}, node("h5", {text: "최근 로컬 검토"}),
            node("p", {text: `${review.decision === "ACCEPT" ? "채택" : "기각"} · ${review.reviewer} · ${formattedTime(review.recorded_at_utc)} KST`}), node("p", {text: review.reason}),
            review.corrected_summary ? node("p", {text: `수정 의견 · ${review.corrected_summary}`}) : null,
            node("p", {className: "iw-caption", text: "표시명은 자체 기재한 로컬 기록입니다. 수정 의견은 모델 원문·원천 판정·운영 승인을 덮어쓰지 않습니다."})));
        if (review?.decision === "ACCEPT") target.append(node("p", {className: "iw-caption", text: "채택한 질문은 아래 ‘AI 질문 체크리스트’의 열기 버튼에서 명시적으로 조회하고 조사 답변을 기록할 수 있습니다. 현재 수신 원천의 정상 여부와 별도입니다."}));
        if (!ai.data.writable) { target.append(node("p", {className: "iw-caption", text: "검토 저장은 연결되지 않아 읽기 전용입니다."})); return; }
        const form = node("form", {id: "observation-briefing-review-form", className: "ai-review-form"}), fields = node("fieldset"); fields.disabled = busy;
        fields.append(node("legend", {text: "브리핑 로컬 검토"}), node("p", {className: "iw-caption", text: "초안과 근거를 대조한 뒤 채택·기각 사유를 남깁니다. 인증된 사용자 승인·규칙 변경·자동 대응과 별도입니다."}));
        for (const [name, label, maximum] of [["decision", "검토 결과", 16], ["reviewer", "검토자 표시명 · 자체 기재", 80], ["reason", "검토 사유", 2000], ["corrected_summary", "수정 의견 · 선택", 1000]]) {
            const id = `observation-review-${name}`, control = node(name === "decision" ? "select" : name === "reviewer" ? "input" : "textarea", {id, name, "data-observation-briefing-field": name, maxlength: maximum});
            if (name === "decision") for (const [value, label] of [["", "선택하세요"], ["ACCEPT", "채택"], ["REJECT", "기각"]]) control.append(node("option", {value, text: label}));
            else if (name !== "reviewer") control.setAttribute("rows", "3");
            control.value = ai.form[name]; control.required = name !== "corrected_summary";
            fields.append(node("div", {className: "ai-review-field"}, node("label", {for: id, text: label}), control));
        }
        fields.append(node("button", {type: "submit", className: "iw-button iw-primary", text: pending ? "검토 저장 중" : "브리핑 검토 저장"})); form.append(fields); target.append(form);
    }
    const TIMELINE_VERDICTS = ["TRUE_POSITIVE", "FALSE_POSITIVE", "BENIGN", "UNRESOLVED"];
    const TIMELINE_METADATA = new Set(["source_scope", "manager_alert_id", "agent_id", "agent_name", "agent_ip", "src_ip", "dst_ip", "src_port", "dst_port", "protocol", "rule_id", "sid", "rev", "native_level", "signature", "signature_withheld", "auth_outcome", "user_ref", "http_method", "http_status", "decoder", "observed_rules", "synthetic_marker_present", "unknown_marker_present"]);
    function validateWorkTimelineItem(item) {
        requireValue(isObject(item) && WORK_ID.test(item.work_id) && Number.isSafeInteger(item.work_revision) && item.work_revision > 0 && HASH.test(item.entry_sha256) &&
            ["case", "asset", "observation"].includes(item.subject_type) && CASE_ID.test(item.subject_id) && isText(item.title, 256) && item.title.length > 0 &&
            ["measured", "unverified", "synthetic"].includes(item.origin) && [HISTORY, "NOT_VERIFIED", "SYNTHETIC", "MIXED"].includes(item.source_origin) && HASH.test(item.source_context_sha256) &&
            ["SOURCE_EVENT_TIME", "MANAGER_RECORD_TIME", "RECEIVED_OBSERVATION_TIME", "NOT_PROVIDED"].includes(item.observed_at_role) &&
            ["CURRENT", "STALE", "UNAVAILABLE", "NOT_RECHECKED"].includes(item.source_binding_status) &&
            ["CURRENT", "REVISION_CHANGED", "UNAVAILABLE"].includes(item.selection_revision_status) &&
            (item.current_work_revision === null || Number.isSafeInteger(item.current_work_revision) && item.current_work_revision > 0) &&
            typeof item.evidence_refs_truncated === "boolean" && (item.note === null || isText(item.note, 1000)) && isObject(item.metadata));
        for (const key of ["observed_at", "source_timestamp", "manager_timestamp", "received_at_utc"]) requireValue(item[key] === null || (item.metadata.source_scope === ELK_SCOPE ? isElkTime(item[key]) : isTime(item[key])));
        for (const key of ["source_verdict", "classification_verdict"]) requireValue(item[key] === null || isText(item[key], 256));
        workRefs(item.evidence_refs); requireValue(item.evidence_refs.length <= 16);
        requireValue(Object.keys(item.metadata).length <= TIMELINE_METADATA.size);
        for (const [key, value] of Object.entries(item.metadata)) {
            requireValue(TIMELINE_METADATA.has(key));
            if (key === "observed_rules") requireValue(Array.isArray(value) && value.length <= 32 && value.every(ref => isText(ref, 512)));
            else if (["synthetic_marker_present", "unknown_marker_present"].includes(key)) requireValue(value === null || typeof value === "boolean");
            else requireValue(value === null || typeof value === "boolean" || Number.isSafeInteger(value) || isText(value, 4096));
        }
        if (item.metadata.user_ref !== undefined) requireValue(/^user-sha256:[a-f0-9]{64}$/.test(item.metadata.user_ref));
        if (item.metadata.auth_outcome !== undefined) requireValue(["SUCCESS", "FAILURE"].includes(item.metadata.auth_outcome));
        if (item.metadata.signature_withheld === true) requireValue(item.metadata.signature === undefined || item.metadata.signature === null);
        return item;
    }
    function validateWorkTimeline(data, row) {
        requireValue(isObject(data) && data.schema_version === 1 && data.scope === "REGISTERED_WORK_TIMELINE_COMPARISON_ONLY" &&
            data.work_id === row.work_id && data.work_revision === row.revision && data.source_context_sha256 === row.context.source_context_sha256 &&
            ["CURRENT", "STALE", "UNAVAILABLE"].includes(data.source_binding_status) && isObject(data.limits) && data.limits.max_selected === 8);
        workAuthority({...data, scope: WORK_SCOPE});
        const anchor = validateWorkTimelineItem(data.anchor);
        requireValue(anchor.work_id === row.work_id && anchor.work_revision === row.revision && anchor.subject_type === row.context.subject_type &&
            anchor.subject_id === row.context.subject_id && anchor.origin === row.context.origin && anchor.source_origin === row.context.source_origin &&
            anchor.source_context_sha256 === row.context.source_context_sha256 && anchor.source_binding_status === data.source_binding_status);
        requireValue(Array.isArray(data.candidates) && data.candidates.length <= 1000 && new Set(data.candidates.map(item => item?.work_id)).size === data.candidates.length);
        data.candidates.forEach(item => { validateWorkTimelineItem(item); requireValue(item.work_id !== row.work_id && item.source_binding_status === "NOT_RECHECKED"); });
        const timeline = data.timeline;
        requireValue(isObject(timeline) && ["NOT_RECORDED", "AVAILABLE", "RETAINED_WITH_CHANGES"].includes(timeline.status) && typeof timeline.writable === "boolean" &&
            (timeline.selection_sha256 === null || HASH.test(timeline.selection_sha256)) && Array.isArray(timeline.selected) && timeline.selected.length <= 8 &&
            new Set(timeline.selected.map(item => item?.work_id)).size === timeline.selected.length && Array.isArray(data.limitations) &&
            data.limitations.length <= 32 && data.limitations.every(value => isText(value, 4000)));
        timeline.selected.forEach(item => { validateWorkTimelineItem(item); requireValue(item.work_id !== row.work_id); });
        const comparisonFields = ["src_ip", "dst_ip", "src_port", "dst_port", "protocol", "source_timestamp", "manager_timestamp"];
        requireValue(Array.isArray(data.field_comparisons) && data.field_comparisons.length === timeline.selected.length);
        data.field_comparisons.forEach((comparison, index) => {
            const selected = timeline.selected[index];
            requireValue(isObject(comparison) && comparison.selected_work_id === selected.work_id &&
                comparison.selected_work_revision === selected.work_revision && comparison.anchor_source_context_sha256 === anchor.source_context_sha256 &&
                comparison.selected_source_context_sha256 === selected.source_context_sha256 && comparison.same_incident === "NOT_ESTABLISHED" &&
                Array.isArray(comparison.fields) && comparison.fields.length === comparisonFields.length);
            comparison.fields.forEach((field, ordinal) => {
                const key = comparisonFields[ordinal], timed = key.endsWith("timestamp");
                const left = (timed ? anchor[key] : anchor.metadata[key]) ?? null;
                const right = (timed ? selected[key] : selected.metadata[key]) ?? null;
                requireValue(isObject(field) && field.field === key && isText(field.label, 80) && field.anchor_value === left && field.selected_value === right);
                const missing = left === null && right === null ? "MISSING_BOTH" : left === null ? "MISSING_ANCHOR" : right === null ? "MISSING_SELECTED" : null;
                requireValue(missing ? field.relation === missing : ["SAME_VALUE", "DIFFERENT_VALUE"].includes(field.relation));
                requireValue(timed && !missing ? Number.isFinite(field.delta_seconds) : field.delta_seconds === null);
            });
        });
        if (timeline.writable) requireValue(row.status !== "CLOSED" && state.work.writable);
        if (timeline.status === "NOT_RECORDED") requireValue(timeline.selection_sha256 === null && timeline.selected.length === 0 && timeline.analyst_assessment === null);
        else {
            const assessment = timeline.analyst_assessment, allowed = new Set([row.work_id, ...timeline.selected.map(item => item.work_id)]);
            requireValue(HASH.test(timeline.selection_sha256) && isObject(assessment) && TIMELINE_VERDICTS.includes(assessment.verdict) &&
                isText(assessment.reason, 2000) && assessment.reason.trim().length > 0 && assessment.principal_trust === "LOCAL_SELF_REPORTED" &&
                assessment.scope === "LOCAL_TIMELINE_ASSESSMENT_ONLY" && Array.isArray(assessment.evidence_work_ids) && assessment.evidence_work_ids.length > 0 &&
                assessment.evidence_work_ids.length <= 9 && new Set(assessment.evidence_work_ids).size === assessment.evidence_work_ids.length &&
                assessment.evidence_work_ids.every(id => allowed.has(id)));
        }
        return data;
    }
    function timelineForm(data) {
        const assessment = data.timeline.analyst_assessment;
        return {selected: Object.fromEntries(data.timeline.selected.map(item => [item.work_id,
            {expected_revision: item.work_revision, note: item.note || ""}])), verdict: assessment?.verdict || "UNRESOLVED",
            assessment_reason: assessment?.reason || "", evidence_work_ids: [...(assessment?.evidence_work_ids || [])]};
    }
    function cancelWorkTimelineRead() {
        const work = state.work; work.timelineController?.abort(); work.timelineController = null;
        work.timelineEpoch = (work.timelineEpoch || 0) + 1;
        if (work.timeline) work.timeline.loading = false;
    }
    function resetWorkTimeline() { cancelWorkTimelineRead(); state.work.timeline = null; }
    function timelineCurrent(id, epoch) {
        const work = state.work;
        return state.view === "work" && work.selected === id && work.detail?.work.work_id === id && epoch === work.timelineEpoch;
    }
    async function loadWorkTimeline(discard = false) {
        const work = state.work, row = work.detail?.work;
        if (state.view !== "work" || !row || work.saving || work.detailLoading || work.feedbackMutations.has(row.work_id) || work.observationMutations.has(row.work_id)) return;
        if (work.timeline?.dirty && !discard) { work.timeline.error = "미저장 비교 선택·분석가 결론을 유지했습니다. 저장하거나 입력을 명시적으로 폐기한 뒤 다시 조회하세요."; renderInvestigationWork(); return; }
        cancelWorkTimelineRead(); const controller = new AbortController(), epoch = work.timelineEpoch;
        const view = {workId: row.work_id, workRevision: row.revision, sourceSha: row.context.source_context_sha256, data: null, form: null, loading: true, dirty: false, needsRefresh: false, error: null};
        work.timelineController = controller; work.timeline = view; renderInvestigationWork();
        try {
            const data = validateWorkTimeline(await fetchWorkJSON(`/${row.work_id}/timeline`, "GET", controller), row);
            if (!timelineCurrent(row.work_id, epoch) || controller.signal.aborted || work.detail.work.revision !== row.revision) return;
            view.data = data; view.form = timelineForm(data);
        } catch (error) {
            if (!timelineCurrent(row.work_id, epoch) || controller.signal.aborted && controller.signal.reason !== "timeout") return;
            view.error = error instanceof ViewError ? error.message : "비교할 보존 업무를 확인하지 못했습니다. 원 조사와 입력은 그대로 유지됩니다.";
        } finally { if (timelineCurrent(row.work_id, epoch)) { view.loading = false; renderInvestigationWork(); } }
    }
    function updateWorkTimeline(key, value, id = null, checked = false) {
        const work = state.work, view = work.timeline, row = work.detail?.work;
        if (state.view !== "work" || !view?.data || !view.form || !row || !work.writable || work.detailLoading || view.workId !== row.work_id || view.workRevision !== row.revision || view.needsRefresh || !view.data.timeline.writable ||
            row.status === "CLOSED" || work.saving || work.needsRefresh || work.questionsDirty || work.recordChecksDirty || work.feedbackMutations.has(row.work_id) || work.observationMutations.has(row.work_id)) return;
        if (key === "selection") {
            const candidate = view.data.candidates.find(item => item.work_id === id);
            if (checked) {
                if (!candidate) return;
                if (Object.keys(view.form.selected).length >= 8) { view.error = "다른 등록 업무는 최대 8개까지 선택할 수 있습니다."; renderInvestigationWork(); return; }
                view.form.selected[id] = {expected_revision: candidate.work_revision, note: ""};
            } else { if (!view.form.selected[id]) return; delete view.form.selected[id]; view.form.evidence_work_ids = view.form.evidence_work_ids.filter(ref => ref !== id); }
        } else if (key === "note") {
            if (!view.form.selected[id] || !isText(value, 1000)) return;
            view.form.selected[id].note = value;
        } else if (key === "evidence") {
            if (id !== row.work_id && !Object.hasOwn(view.form.selected, id)) return;
            const refs = new Set(view.form.evidence_work_ids); if (checked) refs.add(id); else refs.delete(id); view.form.evidence_work_ids = [...refs];
        } else if (key === "verdict") { if (!TIMELINE_VERDICTS.includes(value)) return; view.form.verdict = value; }
        else if (key === "assessment_reason") { if (!isText(value, 2000)) return; view.form.assessment_reason = value; }
        else return;
        view.error = null; view.dirty = JSON.stringify(view.form) !== JSON.stringify(timelineForm(view.data));
        if (["note", "assessment_reason"].includes(key)) {
            if (view.dirty) document.querySelectorAll(".iw-question-fields").forEach(fields => { fields.disabled = true; });
            for (const controlId of ["iw-timeline-save", "iw-timeline-discard"]) { const control = byId(controlId); if (control) control.disabled = !view.dirty; }
            if (!view.dirty) renderInvestigationWork();
        } else renderInvestigationWork();
    }
    async function saveWorkTimeline() {
        const work = state.work, row = work.detail?.work, view = work.timeline, form = work.editForm;
        if (state.view !== "work" || !row || !view?.data || !view.form || !view.dirty || !form || work.saving || work.detailLoading || work.needsRefresh || view.needsRefresh || !work.writable ||
            row.status === "CLOSED" || !view.data.timeline.writable || work.feedbackMutations.has(row.work_id) || work.observationMutations.has(row.work_id)) return;
        if (work.questionsDirty) { view.error = "미저장 질문 답변을 유지했습니다. 먼저 질문을 저장하거나 입력을 명시적으로 폐기하세요."; renderInvestigationWork(); return; }
        if (work.recordChecksDirty) { view.error = "미저장 기록 확인을 유지했습니다. 먼저 해당 기록을 저장하거나 입력을 명시적으로 폐기하세요."; renderInvestigationWork(); return; }
        try { validateWorkTimeline(view.data, row); } catch { view.error = "업무 개정이나 비교 기준이 달라졌습니다. 입력을 유지한 채 원천·업무와 비교 목록을 다시 조회하세요."; view.needsRefresh = true; renderInvestigationWork(); return; }
        if (!isText(form.actor, 80) || !form.actor.trim() || !isText(form.reason, 2000) || !form.reason.trim() ||
            !isText(view.form.assessment_reason, 2000) || !view.form.assessment_reason.trim() || !TIMELINE_VERDICTS.includes(view.form.verdict)) {
            view.error = "분석가 결론·분석 사유와 아래 업무 폼의 작성자 표시명·기록 사유를 작성하세요."; renderInvestigationWork(); return;
        }
        const selected = Object.entries(view.form.selected).map(([id, item]) => ({work_id: id, expected_revision: item.expected_revision, note: item.note.trim() || null}));
        const allowed = new Set([row.work_id, ...selected.map(item => item.work_id)]), refs = view.form.evidence_work_ids;
        if (selected.length > 8 || !refs.length || refs.length > 9 || new Set(refs).size !== refs.length || refs.some(id => !allowed.has(id)) ||
            selected.some(item => !view.data.candidates.some(candidate => candidate.work_id === item.work_id && candidate.work_revision === item.expected_revision) || item.note !== null && !isText(item.note, 1000))) {
            view.error = "선택한 업무의 개정과 분석 근거 선택을 확인하세요. 바뀐 비교 자료는 자동 이월하지 않습니다."; renderInvestigationWork(); return;
        }
        const payload = {expected_revision: row.revision, actor: form.actor.trim(), reason: form.reason.trim(), selected,
            analyst_assessment: {verdict: view.form.verdict, reason: view.form.assessment_reason.trim(), evidence_work_ids: [...refs]}};
        const epoch = work.detailEpoch, id = row.work_id;
        cancelWorkTimelineRead(); const timelineEpoch = work.timelineEpoch;
        work.saving = true; view.error = null; work.mutations.add(id); renderInvestigationWork();
        try {
            const data = validateWorkDetail(await fetchWorkJSON(`/${id}/timeline`, "POST", new AbortController(), payload), id, row.context);
            work.list = null;
            if (work.selected !== id || work.detailEpoch !== epoch || work.timelineEpoch !== timelineEpoch || work.timeline !== view) return;
            work.detail = data; work.revision = data.work.revision; work.writable = data.writable; work.needsRefresh = false;
            work.timeline = null; resetWorkHandoff(); resetWorkObservation(); cancelWorkQuestionsRead(); cancelWorkRecordChecksRead();
            work.notice = "비교 자료와 로컬 분석가 결론을 별도 기록했습니다. 다른 업무 입력은 유지했습니다. 비교 타임라인을 명시적으로 다시 조회하세요. 기존 AI 초안은 이번 비교를 읽지 않았습니다.";
            void loadInvestigationWorkQueue();
        } catch (error) {
            if (work.selected !== id || work.detailEpoch !== epoch || work.timelineEpoch !== timelineEpoch || work.timeline !== view) return;
            view.error = error instanceof ViewError ? error.message : "비교 기록의 저장 결과를 확인하지 못했습니다. 입력을 유지하며 자동 재요청하지 않습니다.";
            view.needsRefresh = error.status === 409 || !error.status || error.status >= 500;
        } finally { work.mutations.delete(id); work.saving = false; renderInvestigationWork(); }
    }
    function resetWorkRecordChecks() {
        const work = state.work; work.recordChecksController?.abort(); ++work.recordChecksEpoch;
        work.recordChecks = null; work.recordCheckResponses = null; work.recordChecksTopic = ""; work.recordChecksDirty = false;
        work.recordChecksLoading = false; work.recordChecksError = null;
    }
    function cancelWorkRecordChecksRead() {
        const work = state.work; work.recordChecksController?.abort(); ++work.recordChecksEpoch; work.recordChecksLoading = false;
    }
    function validateWorkRecordChecks(data, row) {
        workAuthority(data);
        requireValue(data.work_id === row.work_id && data.work_revision === row.revision &&
            data.source_context_sha256 === row.context.source_context_sha256 && data.source_binding_status === row.source_binding_status);
        const checks = data.record_checks, topicId = value => typeof value === "string" && /^[a-z][a-z0-9_\-]{0,63}$/.test(value);
        requireValue(isObject(checks) && ["AVAILABLE", "STALE", "NOT_SELECTED"].includes(checks.status) && typeof checks.writable === "boolean" &&
            checks.source_review === "NOT_VERIFIED" && [null, "EXACT_SID_REFERENCE", "EXPLICIT_REFERENCE", "STORED_REFERENCE"].includes(checks.selection_basis) &&
            Array.isArray(checks.available_topics) && checks.available_topics.length > 0 && checks.available_topics.length <= 32 &&
            new Set(checks.available_topics.map(item => item.topic)).size === checks.available_topics.length &&
            checks.available_topics.every(item => isObject(item) && topicId(item.topic) && isText(item.title, 400) && item.title.trim() && ["web", "network"].includes(item.family)));
        const knownTopic = value => checks.available_topics.some(item => item.topic === value);
        requireValue(checks.suggested_topic === null || knownTopic(checks.suggested_topic));
        requireValue(Array.isArray(checks.items) && checks.items.length <= 8 && new Set(checks.items.map(item => item.question_id)).size === checks.items.length);
        if (checks.status === "NOT_SELECTED") {
            requireValue(checks.basis === null && checks.basis_sha256 === null && checks.items.length === 0 && !checks.writable && checks.selection_basis === null);
            return data;
        }
        const basis = checks.basis;
        requireValue(isObject(basis) && basis.scope === "APP_AUTHORED_RECORD_REFERENCE_NOT_AI_ADOPTION" &&
            basis.source_context_sha256 === row.context.source_context_sha256 && topicId(basis.topic) && (checks.status === "STALE" || knownTopic(basis.topic)) &&
            HASH.test(checks.basis_sha256) && HASH.test(basis.template_sha256) && isText(basis.template_version, 128) && basis.template_version.length > 0 &&
            checks.selection_basis !== null && Array.isArray(basis.questions) && basis.questions.length > 0 && basis.questions.length === checks.items.length);
        const guide = basis.record_review, strings = (value, maxLength, maxCount) => Array.isArray(value) && value.length > 0 && value.length <= maxCount && value.every(item => isText(item, maxLength) && item.trim());
        requireValue(isObject(guide) && isText(guide.version, 128) && guide.version.length > 0 && guide.scope === "READ_ONLY_RECORD_TYPES_NOT_OBSERVED_CASE_FACTS" &&
            guide.availability === "NOT_VERIFIED" && strings(guide.record_types, 4000, 16) && strings(guide.correlate_by, 4000, 16) && isText(guide.purpose, 4000) && guide.purpose.trim());
        const allowedRefs = refs => { workRefs(refs); requireValue(refs.length <= 16 && new Set(refs).size === refs.length && refs.every(ref => row.context.evidence_refs.includes(ref))); };
        for (const [index, item] of checks.items.entries()) {
            const question = basis.questions[index];
            requireValue(isObject(item) && isObject(question) && HASH.test(item.question_id) &&
                ["question_id", "record_type", "question", "reason"].every(key => item[key] === question[key]) &&
                isText(item.question, 4000) && item.question.trim() && isText(item.reason, 4000) && item.reason.trim() &&
                isText(item.record_type, 4000) && item.record_type.trim() && WORK_QUESTION_STATUSES.includes(item.status) &&
                (item.answer === null || isText(item.answer, 2000)));
            allowedRefs(question.evidence_refs); allowedRefs(item.evidence_refs); allowedRefs(item.answer_evidence_refs);
            requireValue(JSON.stringify(question.evidence_refs) === JSON.stringify(item.evidence_refs) && item.answer_evidence_refs.every(ref => item.evidence_refs.includes(ref)));
            if (item.status === "NOT_STARTED") requireValue(item.answer === null && item.answer_evidence_refs.length === 0);
            if (item.status === "UNKNOWN") requireValue(typeof item.answer === "string" && item.answer.trim().length > 0);
            if (item.status === "EVIDENCE_RECORDED") requireValue(typeof item.answer === "string" && item.answer.trim().length > 0 && item.answer_evidence_refs.length > 0);
            if (item.answer_evidence_refs.length) requireValue(typeof item.answer === "string" && item.answer.trim().length > 0);
        }
        if (checks.writable) requireValue(checks.status === "AVAILABLE" && row.status !== "CLOSED" && state.work.writable);
        if (checks.status === "STALE") requireValue(checks.writable === false);
        return data;
    }
    function newWorkRecordResponses(data) {
        return Object.fromEntries(data.record_checks.items.map(item => [item.question_id,
            {status: item.status, answer: item.answer || "", answer_evidence_refs: [...item.answer_evidence_refs]}]));
    }
    async function loadWorkRecordChecks() {
        const work = state.work, row = work.detail?.work;
        if (state.view !== "work" || !row || work.saving || work.detailLoading || work.needsRefresh || work.feedbackMutations.has(row.work_id) || work.observationMutations.has(row.work_id)) return;
        if (work.recordChecksDirty) { work.recordChecksError = "작성 중인 기록 확인을 유지했습니다. 먼저 기록을 저장하거나 해당 입력을 명시적으로 폐기하세요."; renderInvestigationWork(); return; }
        const selectedTopic = work.recordChecksTopic;
        cancelWorkRecordChecksRead(); const controller = new AbortController(), epoch = work.recordChecksEpoch, detailEpoch = work.detailEpoch;
        work.recordChecksController = controller; work.recordChecksLoading = true; work.recordChecksError = null; renderInvestigationWork();
        const current = () => state.view === "work" && epoch === work.recordChecksEpoch && detailEpoch === work.detailEpoch &&
            work.selected === row.work_id && work.detail?.work.revision === row.revision && !work.saving;
        try {
            const query = selectedTopic ? `?${new URLSearchParams({topic: selectedTopic})}` : "";
            const data = validateWorkRecordChecks(await fetchWorkJSON(`/${row.work_id}/record-checks${query}`, "GET", controller), row);
            if (current() && !controller.signal.aborted) {
                work.recordChecks = data; work.recordCheckResponses = newWorkRecordResponses(data);
                work.recordChecksTopic = data.record_checks.basis?.topic ?? selectedTopic ?? "";
            }
        } catch (error) {
            if (!current() || controller.signal.aborted && controller.signal.reason !== "timeout") return;
            work.recordChecksError = error instanceof ViewError ? error.message : "이 업무의 기록 확인 참고 질문을 조회하지 못했습니다. 기존 기록과 입력은 유지합니다.";
        } finally { if (current()) { work.recordChecksLoading = false; renderInvestigationWork(); } }
    }
    function selectWorkRecordTopic(topic) {
        const work = state.work, row = work.detail?.work, checks = work.recordChecks?.record_checks;
        if (state.view !== "work" || !row || !checks || work.saving || work.detailLoading || work.needsRefresh || work.recordChecksDirty ||
            work.questionsDirty || work.timeline?.dirty || row.status === "CLOSED" || row.record_investigation || checks.selection_basis === "STORED_REFERENCE") return;
        try { validateWorkRecordChecks(work.recordChecks, row); } catch { return; }
        if (topic !== "" && !checks.available_topics.some(item => item.topic === topic)) return;
        const envelope = work.recordChecks;
        cancelWorkRecordChecksRead(); work.recordChecksTopic = topic; work.recordCheckResponses = null;
        work.recordChecksError = null;
        // Preserve the visible catalog and require a separate explicit GET for the new reference topic.
        work.recordChecks = {...envelope,
            record_checks: {...checks, status: "NOT_SELECTED", writable: false, basis_sha256: null, basis: null, items: [], selection_basis: null}};
        renderInvestigationWork();
    }
    function updateWorkRecordCheck(id, key, value, checked = false) {
        const work = state.work, row = work.detail?.work, checks = work.recordChecks?.record_checks;
        if (state.view !== "work" || !row || row.status === "CLOSED" || !checks?.writable || !work.writable || work.saving || work.needsRefresh || work.detailLoading ||
            work.timeline?.dirty || work.questionsDirty || work.feedbackMutations.has(row.work_id) || work.observationMutations.has(row.work_id)) return;
        try { validateWorkRecordChecks(work.recordChecks, row); } catch { return; }
        const original = checks.items.find(item => item.question_id === id), response = work.recordCheckResponses?.[id];
        if (!original || !response) return;
        if (key === "status" && WORK_QUESTION_STATUSES.includes(value)) response.status = value;
        else if (key === "answer" && isText(value, 2000)) response.answer = value;
        else if (key === "evidence" && original.evidence_refs.includes(value)) {
            const refs = new Set(response.answer_evidence_refs); if (checked) refs.add(value); else refs.delete(value);
            response.answer_evidence_refs = original.evidence_refs.filter(ref => refs.has(ref));
        } else return;
        work.recordChecksDirty = JSON.stringify(work.recordCheckResponses) !== JSON.stringify(newWorkRecordResponses(work.recordChecks));
        work.recordChecksError = null;
        if (key !== "answer") renderInvestigationWork();
        else {
            for (const controlId of ["iw-record-save", "iw-record-discard"]) { const control = byId(controlId); if (control) control.disabled = !work.recordChecksDirty; }
            if (work.recordChecksDirty) document.querySelectorAll(".iw-question-fields").forEach(fields => { fields.disabled = true; });
            if (!work.recordChecksDirty) renderInvestigationWork();
        }
    }
    async function saveWorkRecordChecks() {
        const work = state.work, row = work.detail?.work, form = work.editForm, envelope = work.recordChecks;
        if (work.timeline?.dirty || work.questionsDirty) { work.recordChecksError = "미저장 비교·AI 질문 입력을 유지했습니다. 먼저 해당 기록을 저장하거나 명시적으로 폐기하세요."; renderInvestigationWork(); return; }
        if (state.view !== "work" || !row || !form || work.saving || work.detailLoading || work.needsRefresh || !work.writable || row.status === "CLOSED" ||
            work.feedbackMutations.has(row.work_id) || work.observationMutations.has(row.work_id) || !envelope?.record_checks.writable || !work.recordCheckResponses || !work.recordChecksDirty) return;
        try { validateWorkRecordChecks(envelope, row); } catch { work.recordChecksError = "업무 개정이나 기록 확인 기준이 바뀌었습니다. 입력을 유지하고 업무와 참고 질문을 다시 확인하세요."; renderInvestigationWork(); return; }
        if (!isText(form.actor, 80) || !form.actor.trim() || !isText(form.reason, 2000) || !form.reason.trim()) {
            work.recordChecksError = "아래 업무 폼의 작성자 표시명과 기록 사유를 작성한 뒤 ‘기록 확인 저장’을 누르세요."; renderInvestigationWork(); return;
        }
        const responses = envelope.record_checks.items.map(item => ({question_id: item.question_id, ...work.recordCheckResponses[item.question_id]}));
        for (const response of responses) {
            const question = envelope.record_checks.items.find(item => item.question_id === response.question_id);
            if (!isText(response.answer, 2000) || !Array.isArray(response.answer_evidence_refs) || response.answer_evidence_refs.length > 16 ||
                new Set(response.answer_evidence_refs).size !== response.answer_evidence_refs.length || response.answer_evidence_refs.some(ref => !question.evidence_refs.includes(ref))) {
                work.recordChecksError = "답변 길이와 해당 질문의 기존 근거 선택을 확인하세요."; renderInvestigationWork(); return;
            }
            response.answer = response.answer.trim() || null;
            if (!WORK_QUESTION_STATUSES.includes(response.status) || response.status === "NOT_STARTED" && (response.answer !== null || response.answer_evidence_refs.length > 0) ||
                response.status === "UNKNOWN" && !response.answer || response.status === "EVIDENCE_RECORDED" && (!response.answer || response.answer_evidence_refs.length === 0)) {
                work.recordChecksError = "미조사는 답변·근거 없이, 미확인은 사유와 함께, 근거 기록은 답변과 기존 참조를 입력하세요. 이 상태는 실측 PASS가 아닙니다."; renderInvestigationWork(); return;
            }
            if (response.answer_evidence_refs.length && !response.answer) { work.recordChecksError = "근거 참조를 선택한 경우 그 범위를 설명하는 답변을 함께 기록하세요."; renderInvestigationWork(); return; }
        }
        const id = row.work_id, epoch = work.detailEpoch, recordEpoch = work.recordChecksEpoch;
        if (work.mutations.has(id)) return;
        const payload = {expected_revision: row.revision, topic: envelope.record_checks.basis.topic, basis_sha256: envelope.record_checks.basis_sha256,
            actor: form.actor.trim(), reason: form.reason.trim(), responses};
        resetWorkObservationFeedback(); resetWorkHandoff(); cancelWorkQuestionsRead(); cancelWorkTimelineRead(); work.recordChecksController?.abort();
        work.mutations.add(id); work.saving = true; work.recordChecksError = null; work.notice = null; renderInvestigationWork();
        const current = () => state.view === "work" && epoch === work.detailEpoch && recordEpoch === work.recordChecksEpoch && work.selected === id;
        let reload = false;
        try {
            const data = validateWorkDetail(await fetchWorkJSON(`/${id}/record-checks`, "POST", new AbortController(), payload), id, row.context);
            requireValue(data.work.revision === row.revision + 1);
            if (!current()) return;
            work.detail = data; work.revision = data.work.revision; work.writable = data.writable; work.needsRefresh = false; work.list = null;
            work.editForm = form; resetWorkRecordChecks();
            work.notice = "기록 확인을 LOCAL_SELF_REPORTED 수동 조사 이력에 보존했습니다. 업무 본문 입력은 유지했습니다. AI 채택·원 판정·조치 승인은 변경되지 않았습니다.";
            reload = true;
        } catch (error) {
            if (!current()) return;
            work.recordChecksError = error instanceof ViewError ? error.message : "기록 확인 저장 결과를 확인하지 못했습니다. 입력을 유지하며 자동 재요청하지 않습니다.";
            work.needsRefresh = error.status === 409 || !error.status || error.status >= 500;
        } finally { work.mutations.delete(id); work.saving = false; renderInvestigationWork(); }
        if (reload && state.view === "work" && work.selected === id && work.detailEpoch === epoch) await loadWorkRecordChecks();
    }
    function resetWorkQuestions() {
        const work = state.work; work.questionsController?.abort(); ++work.questionsEpoch;
        work.questions = null; work.questionResponses = null; work.questionsDirty = false;
        work.questionsLoading = false; work.questionsError = null;
    }
    function cancelWorkQuestionsRead() {
        const work = state.work; work.questionsController?.abort(); ++work.questionsEpoch; work.questionsLoading = false;
    }
    function validateWorkQuestions(data, row) {
        workAuthority(data);
        requireValue(data.work_id === row.work_id && data.work_revision === row.revision &&
            data.source_context_sha256 === row.context.source_context_sha256 && data.source_binding_status === row.source_binding_status);
        const checklist = data.checklist;
        const observationBasis = row.context.subject_type === "observation" && row.context.origin === "unverified" &&
            row.context.source_origin === "NOT_VERIFIED" && data.basis_scope === "RETAINED_OBSERVATION_AI_REVIEW_ONLY";
        const caseBasis = row.context.subject_type === "case" && data.basis_scope === "REVIEWED_RETAINED_CASE_AI_QUESTIONS";
        requireValue(data.basis_scope === undefined || observationBasis || caseBasis);
        requireValue(isObject(checklist) && ["AVAILABLE", "UNAVAILABLE", "STALE", "NOT_SUPPORTED"].includes(checklist.status) &&
            typeof checklist.writable === "boolean" && (checklist.basis_sha256 === null || HASH.test(checklist.basis_sha256)) &&
            Array.isArray(checklist.items) && checklist.items.length <= 8);
        if (checklist.binding !== null) {
            const binding = checklist.binding;
            requireValue(isObject(binding) && (row.context.subject_type === "case" || observationBasis) && binding.case_id === row.context.subject_id &&
                ["source_sha256", "draft_sha256", "input_sha256", "runtime_proof_sha256", "review_entry_sha256"].every(key => HASH.test(binding[key])) &&
                REVIEW_ID.test(binding.review_id) && (!observationBasis || binding.source_sha256 === row.context.source_context_sha256));
        }
        if (checklist.status === "AVAILABLE") requireValue((observationBasis || data.source_binding_status === "CURRENT" && row.context.subject_type === "case" && row.context.origin === "measured") &&
            checklist.binding !== null && HASH.test(checklist.basis_sha256) && checklist.items.length > 0);
        if (checklist.writable) requireValue(checklist.status === "AVAILABLE" && row.status !== "CLOSED" && state.work.writable);
        if (["UNAVAILABLE", "NOT_SUPPORTED"].includes(checklist.status)) requireValue(checklist.writable === false);
        if (checklist.status === "NOT_SUPPORTED") requireValue(checklist.items.length === 0);
        requireValue(new Set(checklist.items.map(item => item.question_id)).size === checklist.items.length);
        for (const item of checklist.items) {
            requireValue(isObject(item) && HASH.test(item.question_id) && isText(item.question, 4000) && item.question.trim().length > 0 &&
                isText(item.reason, 4000) && item.reason.trim().length > 0 && WORK_QUESTION_STATUSES.includes(item.status) &&
                (item.answer === null || isText(item.answer, 2000)));
            observationQuestionInquiry(item);
            workRefs(item.evidence_refs); workRefs(item.answer_evidence_refs);
            requireValue(item.evidence_refs.length <= 16 && item.answer_evidence_refs.length <= 16 && new Set(item.evidence_refs).size === item.evidence_refs.length && new Set(item.answer_evidence_refs).size === item.answer_evidence_refs.length &&
                item.answer_evidence_refs.every(ref => item.evidence_refs.includes(ref)));
            if (item.status === "NOT_STARTED") requireValue(item.answer === null && item.answer_evidence_refs.length === 0);
            if (item.status === "UNKNOWN") requireValue(typeof item.answer === "string" && item.answer.trim().length > 0);
            if (item.status === "EVIDENCE_RECORDED") requireValue(typeof item.answer === "string" && item.answer.trim().length > 0 && item.answer_evidence_refs.length > 0);
        }
        return data;
    }
    function newWorkQuestionResponses(data) {
        return Object.fromEntries(data.checklist.items.map(item => [item.question_id,
            {status: item.status, answer: item.answer || "", answer_evidence_refs: [...item.answer_evidence_refs]}]));
    }
    async function loadWorkQuestions() {
        const work = state.work, row = work.detail?.work;
        if (state.view !== "work" || !row || work.saving || work.detailLoading || work.needsRefresh || work.feedbackMutations.has(row.work_id)) return;
        if (work.questionsDirty) { work.questionsError = "작성 중인 질문 답변을 유지했습니다. 먼저 질문 기록을 저장한 뒤 다시 조회하세요."; renderInvestigationWork(); return; }
        resetWorkObservationFeedback(); resetWorkQuestions(); const controller = new AbortController(), epoch = work.questionsEpoch, detailEpoch = work.detailEpoch;
        work.questionsController = controller; work.questionsLoading = true; renderInvestigationWork();
        const current = () => state.view === "work" && epoch === work.questionsEpoch && detailEpoch === work.detailEpoch &&
            work.selected === row.work_id && work.detail?.work.revision === row.revision && !work.saving;
        try {
            const data = validateWorkQuestions(await fetchWorkJSON(`/${row.work_id}/questions`, "GET", controller), row);
            if (current() && !controller.signal.aborted) { work.questions = data; work.questionResponses = newWorkQuestionResponses(data); }
        } catch (error) {
            if (!current() || controller.signal.aborted && controller.signal.reason !== "timeout") return;
            work.questionsError = error instanceof ViewError ? error.message : "현재 업무에 연결된 AI 질문을 확인하지 못했습니다.";
        } finally { if (current()) { work.questionsLoading = false; renderInvestigationWork(); } }
    }
    function updateWorkQuestion(id, key, value, checked = false) {
        const work = state.work, row = work.detail?.work, checklist = work.questions?.checklist;
        if (state.view !== "work" || !row || row.status === "CLOSED" || !checklist?.writable || !work.writable || work.saving || work.needsRefresh || work.detailLoading || work.recordChecksDirty || work.feedbackMutations.has(row.work_id)) return;
        if (work.questions.work_id !== row.work_id || work.questions.work_revision !== row.revision ||
            work.questions.source_context_sha256 !== row.context.source_context_sha256 || work.questions.source_binding_status !== row.source_binding_status) return;
        const original = checklist.items.find(item => item.question_id === id), response = work.questionResponses?.[id];
        if (!original || !response) return;
        if (key === "status" && WORK_QUESTION_STATUSES.includes(value)) response.status = value;
        else if (key === "answer" && isText(value, 2000)) response.answer = value;
        else if (key === "evidence" && original.evidence_refs.includes(value)) {
            const refs = new Set(response.answer_evidence_refs); if (checked) refs.add(value); else refs.delete(value);
            response.answer_evidence_refs = original.evidence_refs.filter(ref => refs.has(ref));
        } else return;
        work.questionsDirty = JSON.stringify(work.questionResponses) !== JSON.stringify(newWorkQuestionResponses(work.questions));
        work.questionsError = null;
        if (key !== "answer") renderInvestigationWork();
        else { for (const id of ["iw-questions-save", "iw-questions-discard"]) { const control = byId(id); if (control) control.disabled = !work.questionsDirty; } }
    }
    async function saveWorkQuestions() {
        const work = state.work, row = work.detail?.work, form = work.editForm, envelope = work.questions;
        if (work.recordChecksDirty) { work.questionsError = "미저장 기록 확인을 유지했습니다. 먼저 해당 기록을 저장하거나 명시적으로 폐기하세요."; renderInvestigationWork(); return; }
        if (work.timeline?.dirty) { work.questionsError = "미저장 비교·분석가 결론을 유지했습니다. 먼저 비교 기록을 저장하거나 입력을 명시적으로 폐기하세요."; renderInvestigationWork(); return; }
        if (state.view !== "work" || !row || !form || work.saving || work.detailLoading || work.needsRefresh || !work.writable ||
            row.status === "CLOSED" || work.feedbackMutations.has(row.work_id) || !envelope?.checklist.writable || !work.questionResponses || !work.questionsDirty) return;
        try { validateWorkQuestions(envelope, row); } catch { work.questionsError = "업무나 질문 근거가 바뀌었습니다. 현재 입력을 보존하고 원천·업무를 다시 확인하세요."; renderInvestigationWork(); return; }
        if (!isText(form.actor, 80) || !form.actor.trim() || !isText(form.reason, 2000) || !form.reason.trim()) {
            work.questionsError = "아래 업무 입력의 작성자 표시명과 기록 사유를 작성한 뒤 ‘질문 기록 저장’을 누르세요."; renderInvestigationWork(); return;
        }
        const responses = envelope.checklist.items.map(item => ({question_id: item.question_id, ...work.questionResponses[item.question_id]}));
        for (const response of responses) {
            const question = envelope.checklist.items.find(item => item.question_id === response.question_id);
            if (!isText(response.answer, 2000) || !Array.isArray(response.answer_evidence_refs) ||
                response.answer_evidence_refs.some(ref => !question.evidence_refs.includes(ref))) {
                work.questionsError = "답변 길이와 해당 질문에 연결된 기존 근거 선택을 확인하세요."; renderInvestigationWork(); return;
            }
            response.answer = response.answer.trim() || null;
            if (!WORK_QUESTION_STATUSES.includes(response.status) || response.status === "NOT_STARTED" && (response.answer !== null || response.answer_evidence_refs.length > 0) || response.status === "UNKNOWN" && !response.answer ||
                response.status === "EVIDENCE_RECORDED" && (!response.answer || response.answer_evidence_refs.length === 0)) {
                work.questionsError = "미조사는 답변·선택 근거 없이, 미확인은 사유와 함께, 근거 기록은 답변과 해당 질문의 기존 브리핑 근거를 입력하세요."; renderInvestigationWork(); return;
            }
        }
        const id = row.work_id, epoch = work.detailEpoch, questionEpoch = work.questionsEpoch, controller = new AbortController();
        const key = id; if (work.mutations.has(key)) return;
        const payload = {expected_revision: row.revision, basis_sha256: envelope.checklist.basis_sha256,
            actor: form.actor.trim(), reason: form.reason.trim(), responses};
        resetWorkObservationFeedback(); resetWorkHandoff(); work.questionsController?.abort(); work.mutations.add(key); work.saving = true; work.questionsError = null; work.notice = null; renderInvestigationWork();
        const current = () => state.view === "work" && epoch === work.detailEpoch && questionEpoch === work.questionsEpoch && work.selected === id;
        try {
            const data = validateWorkDetail(await fetchWorkJSON(`/${id}/questions`, "POST", controller, payload), id, row.context);
            requireValue(data.work.revision === row.revision + 1);
            if (!current()) return;
            work.detail = data; work.revision = data.work.revision; work.writable = data.writable; work.needsRefresh = false; work.list = null;
            work.editForm = form; resetWorkQuestions(); cancelWorkRecordChecksRead();
            work.notice = "질문 기록을 로컬 업무 이력에 보존했습니다. 업무 입력은 그대로 유지하며 별도 업무 저장 전에는 반영하지 않습니다. 원 판정·AI 검토·조치 승인은 바뀌지 않습니다. 최신 질문 기록은 다시 조회하세요.";
        } catch (error) {
            if (!current()) return;
            work.questionsError = error instanceof ViewError ? error.message : "질문 저장 결과를 확인하지 못했습니다. 입력을 유지하며 자동으로 재요청하지 않습니다.";
            work.needsRefresh = error.status === 409 || !error.status || error.status >= 500;
        } finally { work.mutations.delete(key); work.saving = false; renderInvestigationWork(); }
    }
    function validateWorkHandoff(data, row) {
        workAuthority(data);
        requireValue(data.work_id === row.work_id && data.work_revision === row.revision &&
            data.source_context_sha256 === row.context.source_context_sha256 && data.source_binding_status === row.source_binding_status);
        const h = data.handoff, source = row.context;
        requireValue(isObject(h) && ["AVAILABLE", "SOURCE_REVIEW", "UNAVAILABLE"].includes(h.status) && isObject(h.subject) &&
            ["subject_type", "subject_id", "origin", "title"].every(key => h.subject[key] === source[key]));
        if (h.status === "AVAILABLE") requireValue(data.source_binding_status === "CURRENT" && source.origin === "measured");
        const refs = values => { workRefs(values); requireValue(values.every(ref => source.evidence_refs.includes(ref))); };
        const text = value => requireValue(isText(value, 4000) && value.trim().length > 0);
        requireValue(Array.isArray(h.steps) && h.steps.length <= 16 && new Set(h.steps.map(step => step.id)).size === h.steps.length);
        h.steps.forEach(step => { requireValue(isObject(step) && /^[a-z][a-z0-9-]{0,63}$/.test(step.id)); text(step.title); text(step.text); refs(step.evidence_refs); });
        if (h.proposal !== null) { requireValue(isObject(h.proposal) && h.status === "AVAILABLE" && data.source_binding_status === "CURRENT" &&
            source.origin === "measured" && h.proposal.status === "PROPOSAL_ONLY" && h.proposal.applied === false);
            text(h.proposal.lesson); text(h.proposal.text); refs(h.proposal.evidence_refs); }
        requireValue(isObject(h.retest) && h.retest.status === "PLANNING_ONLY" && h.retest.results_available === false && Array.isArray(h.retest.criteria) && h.retest.criteria.length <= 16);
        h.retest.criteria.forEach(item => { text(item.title); text(item.text); refs(item.evidence_refs); });
        const review = h.candidate_review;
        requireValue(isObject(review) && ["AVAILABLE", "UNAVAILABLE", "NOT_SUPPORTED"].includes(review.status) && typeof review.writable === "boolean" &&
            (review.candidate_count === null || Number.isSafeInteger(review.candidate_count) && review.candidate_count >= 0) &&
            (review.case_id === null || source.subject_type === "case" && review.case_id === source.subject_id && IMPROVEMENT_CASES.has(review.case_id)));
        if (review.status !== "AVAILABLE") requireValue(review.writable === false && review.candidate_count === null);
        if (review.status === "AVAILABLE") requireValue(review.case_id !== null && h.status === "AVAILABLE" && data.source_binding_status === "CURRENT");
        requireValue(Array.isArray(h.linked_cases) && h.linked_cases.length <= 16 && new Set(h.linked_cases.map(item => item.case_id)).size === h.linked_cases.length);
        h.linked_cases.forEach(item => { requireValue(CASE_ID.test(item.case_id) && source.origin === "measured" && source.subject_type === "asset" && h.status === "AVAILABLE"); text(item.title); refs(item.evidence_refs); });
        return data;
    }
    async function loadWorkHandoff() {
        const work = state.work, row = work.detail?.work;
        if (state.view !== "work" || !row || work.saving || work.detailLoading || work.needsRefresh) return;
        resetWorkHandoff(); const controller = new AbortController(), epoch = work.handoffEpoch, detailEpoch = work.detailEpoch;
        work.handoffController = controller; work.handoffLoading = true; renderInvestigationWork();
        const current = () => state.view === "work" && epoch === work.handoffEpoch && detailEpoch === work.detailEpoch &&
            work.selected === row.work_id && work.detail?.work.revision === row.revision && !work.saving;
        try {
            const data = validateWorkHandoff(await fetchWorkJSON(`/${row.work_id}/handoff`, "GET", controller), row);
            if (current() && !controller.signal.aborted) work.handoff = data;
        } catch (error) {
            if (!current() || controller.signal.aborted && controller.signal.reason !== "timeout") return;
            work.handoffError = error instanceof ViewError ? error.message : "같은 업무의 후속 조사 자료를 확인하지 못했습니다.";
        } finally { if (current()) { work.handoffLoading = false; renderInvestigationWork(); } }
    }
    function useWorkHandoffStep(id) {
        const work = state.work, row = work.detail?.work;
        if (state.view !== "work" || !row || !work.editForm || !work.handoff || work.saving || work.detailLoading || work.needsRefresh || !work.writable) return;
        try { validateWorkHandoff(work.handoff, row); } catch { work.handoffError = "업무나 원천이 바뀌었습니다. 다시 조회하세요."; renderInvestigationWork(); return; }
        const step = work.handoff.handoff.steps.find(item => item.id === id); if (!step) return;
        const proposal = `${step.text}\n후속 조사 참조: ${row.work_id} / 개정 ${row.revision} / ${step.id}`;
        const current = work.editForm.next_action.trim(), next = current ? `${current}\n\n${proposal}` : proposal;
        if (current.includes(proposal)) { work.notice = "이미 다음 작업 입력에 포함되어 있습니다. 저장하거나 직접 편집하세요."; renderInvestigationWork(); return; }
        if (next.length > 1000) { work.handoffError = "기존 입력을 유지했습니다. 다음 작업을 1,000자 이내로 직접 정리하세요."; renderInvestigationWork(); return; }
        work.editForm.next_action = next;
        work.notice = "다음 작업 입력에 추가했습니다. 사유를 작성하고 업무 저장을 눌러야 기록됩니다. 실행이나 승인은 이루어지지 않았습니다.";
        renderInvestigationWork(); byId("iw-edit-next_action")?.focus();
    }
    function renderInvestigationWork() {
        renderOperationsDashboard();
        const helper = globalThis.AegisInvestigationWork;
        if (!helper) {
            for (const id of ["investigation-work-root", "investigation-work-summary"]) {
                const target = byId(id); if (target) target.replaceChildren(node("p", {className: "iw-caption", text: "조사 업무 화면을 불러오지 못했습니다. 등록 범위는 미확인입니다."}));
            }
            return;
        }
        helper.render(byId("investigation-work-root"), state.work); helper.renderSummary(byId("investigation-work-summary"), state.work);
        renderAssetImpactWorkGuide();
        renderWorkObservationIntelligence();
        renderWorkObservationFeedback();
    }
    async function fetchWorkJSON(path, method, controller, payload = null) {
        const timeout = setTimeout(() => controller.abort("timeout"), 15000);
        try {
            const options = {method, headers: {Accept: "application/json"}, cache: "no-store", credentials: "same-origin", redirect: "error", signal: controller.signal};
            if (method === "POST") { options.headers["Content-Type"] = "application/json"; options.headers["X-Aegis-Review"] = "local"; options.body = JSON.stringify(payload); }
            const response = await fetch(`/api/console/investigation-work${path}`, options);
            if (!response.ok) { const error = new ViewError(response.status === 409 ? "개정 번호나 업무 연결이 바뀌었습니다. 입력을 유지한 채 다시 조회하세요." :
                response.status === 422 ? "필수 입력과 상태·맥락 근거를 확인하세요." : response.status === 503 ? "업무 저장소 또는 원천을 확인하지 못했습니다." : "조사 업무 요청을 확인하지 못했습니다."); error.status = response.status; throw error; }
            const length = response.headers.get("Content-Length"); requireValue(length === null || /^\d+$/.test(length) && Number(length) <= 4000000);
            const body = await response.text(); requireValue(body.length <= 4000000); try { return JSON.parse(body); } catch { throw new ViewError("조사 업무 응답 형식을 확인하지 못했습니다."); }
        } catch (error) {
            if (controller.signal.aborted && controller.signal.reason !== "timeout") throw error;
            if (error instanceof ViewError) throw error;
            throw new ViewError("조사 업무 요청 결과를 확인하지 못했습니다. 입력은 유지되며 요청을 자동 반복하지 않습니다.");
        } finally { clearTimeout(timeout); }
    }
    async function loadInvestigationWorkQueue() {
        if (!globalThis.AegisInvestigationWork) return;
        const work = state.work; work.listController?.abort(); const controller = new AbortController(), epoch = ++work.listEpoch;
        work.listController = controller; work.loading = true; work.listError = null; renderInvestigationWork();
        try { const data = validateWorkList(await fetchWorkJSON("", "GET", controller)); if (epoch !== work.listEpoch || controller.signal.aborted) return; work.list = data; }
        catch (error) { if (epoch !== work.listEpoch || controller.signal.aborted && controller.signal.reason !== "timeout") return; work.list = null; work.listError = error instanceof ViewError ? error.message : "조사 업무를 조회하지 못했습니다."; }
        finally { if (epoch === work.listEpoch) { work.loading = false; renderInvestigationWork(); } }
    }
    async function loadInvestigationWorkDetail(id, preserve = true) {
        if (!WORK_ID.test(id)) return;
        if (state.work.recordChecksDirty && state.work.selected !== id) { state.work.recordChecksError = "미저장 기록 확인을 유지했습니다. 기록을 저장하거나 명시적으로 폐기한 뒤 다른 업무를 여세요."; renderInvestigationWork(); return; }
        if (state.work.timeline?.dirty && state.work.selected !== id) { state.work.timeline.error = "미저장 비교·분석가 결론을 유지했습니다. 저장하거나 입력을 명시적으로 폐기한 뒤 다른 업무를 여세요."; renderInvestigationWork(); return; }
        if (state.work.selected === id) cancelWorkTimelineRead(); else resetWorkTimeline();
        if (state.work.assetImpactGuide && state.work.selected !== id && assetImpactGuideHasUnsavedInput()) {
            state.work.assetImpactGuideNotice = "미저장 업무·질문 입력을 유지했습니다. 저장하거나 직접 정리한 뒤 다른 업무를 선택하세요.";
            renderInvestigationWork(); return;
        }
        resetWorkObservation();
        resetWorkHandoff();
        const work = state.work, same = work.selected === id; work.contextController?.abort(); ++work.contextEpoch; work.contextLoading = false;
        if (same && work.questionsDirty) cancelWorkQuestionsRead(); else resetWorkQuestions();
        if (same && work.recordChecksDirty) cancelWorkRecordChecksRead(); else resetWorkRecordChecks();
        work.detailController?.abort(); const controller = new AbortController(), epoch = ++work.detailEpoch;
        work.detailController = controller; work.selected = id; work.subject = null; work.context = null; work.detailLoading = true; work.error = null; work.notice = null; work.writable = false;
        if (!same) { work.detail = null; work.editForm = null; } renderInvestigationWork();
        try {
            const data = validateWorkDetail(await fetchWorkJSON(`/${id}`, "GET", controller), id);
            if (epoch !== work.detailEpoch || work.selected !== id || controller.signal.aborted) return;
            work.detail = data; work.revision = data.work.revision; work.writable = data.writable; work.needsRefresh = false;
            if (!preserve || !work.editForm) work.editForm = newWorkForm(data.work, work.editForm?.actor || "");
        } catch (error) { if (epoch !== work.detailEpoch || work.selected !== id || controller.signal.aborted && controller.signal.reason !== "timeout") return; work.error = error instanceof ViewError ? error.message : "업무 이력을 확인하지 못했습니다."; }
        finally { if (epoch === work.detailEpoch && work.selected === id) { work.detailLoading = false; renderInvestigationWork(); } }
    }
    async function openWorkRegistration(subject, refresh = false) {
        if (state.work.recordChecksDirty) { state.work.recordChecksError = "미저장 기록 확인을 유지했습니다. 저장하거나 명시적으로 폐기한 뒤 등록 원천을 바꾸세요."; if (state.view !== "work") changeView("work"); renderInvestigationWork(); return; }
        if (state.work.timeline?.dirty) { state.work.timeline.error = "미저장 비교·분석가 결론을 유지했습니다. 저장하거나 입력을 명시적으로 폐기한 뒤 등록 원천을 바꾸세요."; if (state.view !== "work") changeView("work"); renderInvestigationWork(); return; }
        if (!refresh && state.work.assetImpactGuide && assetImpactGuideHasUnsavedInput()) {
            state.work.assetImpactGuideNotice = "미저장 업무·질문 입력을 유지했습니다. 저장하거나 직접 정리한 뒤 다른 등록 원천을 선택하세요.";
            renderInvestigationWork(); return;
        }
        const service = serviceRegistrationAvailable(subject) || (refresh && state.work.registrationSource === "SERVICE");
        const authentication = authenticationRegistrationAvailable(subject) || (refresh && state.work.registrationSource === "AUTHENTICATION");
        const elk = elkRegistrationAvailable(subject) || (refresh && state.work.registrationSource === "ELK");
        const registrationSource = elk ? "ELK" : authentication ? "AUTHENTICATION" : service ? "SERVICE" : "RECEIVED";
        if (subject.subject_type === "observation" && !observationRegistrationAvailable(subject)) {
            invalidateReceivedRegistration(registrationSource); renderInvestigationWork(); return;
        }
        if (!refresh) {
            const valid = subject.subject_type === "case" ? state.scope === "historical" && !state.caseLoading && state.detail?.case.id === subject.subject_id && subject.origin === "measured" :
                subject.subject_type === "observation" ? elk ? state.view === "collection" && elkRegistrationAvailable(subject) :
                    authentication ? state.view === "collection" && authenticationRegistrationAvailable(subject) :
                    service ? state.view === "collection" && serviceRegistrationAvailable(subject) :
                    state.scope === "current" && state.view === "overview" && receivedRegistrationAvailable(subject) :
                    state.view === "assets" && !state.assets.detailLoading && state.assets.detail?.asset.id === subject.subject_id && state.assets.selected === subject.subject_id && state.assets.origin === subject.origin;
            if (!valid || !["measured", "unverified", "synthetic"].includes(subject.origin)) return;
            changeView("work");
        }
        resetWorkObservation();
        resetWorkHandoff();
        resetWorkQuestions();
        resetWorkRecordChecks();
        resetWorkTimeline();
        const work = state.work, same = JSON.stringify(work.subject) === JSON.stringify(subject);
        work.detailController?.abort(); ++work.detailEpoch; work.detailLoading = false; work.selected = null; work.detail = null; work.editForm = null;
        work.contextController?.abort(); const controller = new AbortController(), epoch = ++work.contextEpoch;
        work.contextController = controller; work.subject = {...subject}; work.registrationSource = subject.subject_type === "observation" ? registrationSource : null;
        work.context = null; work.contextLoading = true; work.error = null; work.notice = null; work.writable = false; work.needsRefresh = false;
        if (!same || !work.createForm) work.createForm = newWorkForm(); renderInvestigationWork();
        try {
            const params = new URLSearchParams(subject); const data = await fetchWorkJSON(`/context?${params}`, "GET", controller);
            workAuthority(data); validateWorkContext(data.source, subject); requireValue(typeof data.writable === "boolean" && ["AVAILABLE", "UNAVAILABLE"].includes(data.store_status) && (data.existing_work_id === null || WORK_ID.test(data.existing_work_id)));
            if (epoch !== work.contextEpoch || JSON.stringify(work.subject) !== JSON.stringify(subject) || controller.signal.aborted) return;
            if (subject.subject_type === "observation" && !observationRegistrationAvailable(subject)) { invalidateReceivedRegistration(registrationSource); return; }
            if (elk) requireValue(state.elkLogs.data.investigation_observations.rows.some(row => row.id === subject.subject_id &&
                ELK_NATIVE_KEYS.every(key => row[key] === data.source.native_facts.observation[key])));
            if (authentication) requireValue(data.source.native_facts.observation.source_scope === "MANAGER_SSH_AUTH_METADATA_ONLY" &&
                state.collectionLogs.data.authenticationView.rows.some(row => row.id === subject.subject_id &&
                    row.manager_alert_id === data.source.native_facts.observation.manager_alert_id &&
                    row.manager_name === data.source.native_facts.observation.manager_name));
            if (service) requireValue(data.source.native_facts.observation.source_scope === "MANAGER_WEB_ACCESS_METADATA_ONLY" &&
                data.source.native_facts.observation.identity_basis === "MANAGER_EVENT_AND_SOURCE_IDENTITY" &&
                state.collectionLogs.data.serviceView.rows.some(row => row.id === subject.subject_id &&
                    row.manager_alert_id === data.source.native_facts.observation.manager_alert_id &&
                    row.manager_name === data.source.native_facts.observation.manager_name));
            work.context = data; work.writable = data.writable && data.store_status === "AVAILABLE";
        } catch (error) { if (epoch !== work.contextEpoch || controller.signal.aborted && controller.signal.reason !== "timeout") return; work.error = error instanceof ViewError ? error.message : "등록 원천을 확인하지 못했습니다."; }
        finally { if (epoch === work.contextEpoch) { work.contextLoading = false; renderInvestigationWork(); } }
    }
    async function saveInvestigationWork(mode) {
        const work = state.work, create = mode === "create", selected = work.selected, subject = create ? work.subject : work.detail?.work.context;
        if (work.recordChecksDirty) { work.error = "미저장 기록 확인을 유지했습니다. ‘기록 확인 저장’을 먼저 진행하거나 해당 입력을 명시적으로 폐기한 뒤 업무를 저장하세요."; renderInvestigationWork(); return; }
        if (work.timeline?.dirty) { work.error = "미저장 비교·분석가 결론을 유지했습니다. 먼저 비교 기록을 저장하거나 해당 입력을 명시적으로 폐기한 뒤 업무를 저장하세요."; renderInvestigationWork(); return; }
        const form = create ? work.createForm : work.editForm, epoch = create ? work.contextEpoch : work.detailEpoch;
        if (!create && work.feedbackMutations.has(selected)) return;
        if (create && subject?.subject_type === "observation" && !observationRegistrationAvailable(subject)) {
            invalidateReceivedRegistration(work.registrationSource || "RECEIVED"); renderInvestigationWork(); return;
        }
        if (!subject || !form || work.saving || work.needsRefresh || !work.writable || work.contextLoading || work.detailLoading || create && (!work.context || work.context.existing_work_id)) return;
        if (!create && work.questionsDirty) { work.error = "미저장 질문 입력을 보존했습니다. ‘질문 기록 저장’을 먼저 진행하거나 질문 입력을 명시적으로 버린 뒤 업무를 저장하세요."; renderInvestigationWork(); return; }
        if (!form.actor.trim() || !form.reason.trim() || !WORK_CRITICALITY.includes(form.manual_criticality) || !WORK_EXPOSURE.includes(form.exposure) ||
            (!create && (!WORK_STATUSES.includes(form.status) || form.status === "CLOSED" && !form.closure_summary.trim())) ||
            ((form.manual_criticality !== "UNKNOWN" || form.exposure !== "UNKNOWN") && !form.context_reason.trim())) {
            work.error = "작성자·사유와 상태에 필요한 종료 요약·맥락 근거를 입력하세요."; renderInvestigationWork(); return;
        }
        const key = create ? JSON.stringify(subject) : selected; if (work.mutations.has(key)) return;
        const payload = {actor: form.actor.trim(), reason: form.reason.trim(), assignee: form.assignee.trim() || null, next_action: form.next_action.trim() || null,
            manual_criticality: form.manual_criticality, exposure: form.exposure, context_reason: form.context_reason.trim() || null};
        if (create) Object.assign(payload, {subject_type: subject.subject_type, subject_id: subject.subject_id, origin: subject.origin});
        else Object.assign(payload, {expected_revision: work.revision, status: form.status, closure_summary: form.status === "CLOSED" ? form.closure_summary.trim() || null : null});
        const current = () => create ? epoch === work.contextEpoch && JSON.stringify(work.subject) === JSON.stringify(subject) : epoch === work.detailEpoch && work.selected === selected;
        resetWorkObservation();
        resetWorkHandoff();
        resetWorkQuestions();
        resetWorkRecordChecks();
        resetWorkTimeline();
        work.mutations.add(key); work.saving = true; work.error = null; work.notice = null; renderInvestigationWork();
        try {
            const data = validateWorkDetail(await fetchWorkJSON(create ? "" : `/${selected}`, "POST", new AbortController(), payload), create ? null : selected, subject);
            work.list = null;
            if (!current()) return;
            work.detail = data; work.context = null; work.subject = null; work.selected = data.work.work_id; work.revision = data.work.revision; work.writable = data.writable; work.needsRefresh = false;
            work.editForm = newWorkForm(data.work, form.actor); work.notice = "로컬 조사 업무를 보존했습니다. 원 판정이나 운영 승인은 바뀌지 않습니다.";
            void loadInvestigationWorkQueue();
        } catch (error) {
            if (!current()) return;
            work.error = error instanceof ViewError ? error.message : "조사 업무를 저장하지 못했습니다.";
            work.needsRefresh = error.status === 409 || !error.status || error.status >= 500;
        } finally { work.mutations.delete(key); work.saving = false; renderInvestigationWork(); }
    }
    async function downloadInvestigationWorkReport() {
        const work = state.work, id = work.selected, epoch = work.detailEpoch; if (!WORK_ID.test(id) || !work.detail || work.saving) return;
        try {
            const data = await fetchWorkJSON(`/${id}/report`, "GET", new AbortController()); workAuthority(data);
            requireValue(data.work_id === id && isText(data.report_markdown, 500000) && HASH.test(data.report_sha256) &&
                (data.base_report_sha256 === null || HASH.test(data.base_report_sha256)) && ["CURRENT", "STALE", "UNAVAILABLE"].includes(data.source_binding_status));
            if (epoch !== work.detailEpoch || work.selected !== id) return;
            const url = URL.createObjectURL(new Blob([data.report_markdown], {type: "text/markdown;charset=utf-8"}));
            const link = node("a", {href: url, download: `investigation-work-${id}.md`}); document.body.append(link); link.click(); link.remove(); URL.revokeObjectURL(url);
            work.notice = "조사 업무 부록을 내려받았습니다. 기존 원천·AI 보고서는 별도로 유지됩니다.";
        } catch (error) { if (epoch === work.detailEpoch && work.selected === id) work.error = error instanceof ViewError ? error.message : "업무 부록을 확인하지 못했습니다."; }
        finally { renderInvestigationWork(); }
    }
    function render() {
        renderScope(); renderMetrics(); renderCurrentQuery(); renderSources(); renderAlerts(); renderTrend(); renderCaseLists(); renderCaseDetail();
        renderReaderOperations();
        renderReceived();
        renderCurrentCorrelation();
        if (state.view === "overview") { renderPersonalWorkspace(); renderOperationsDashboard(); }
        if (state.view === "intelligence") renderRelations();
        if (state.view === "assets") renderIntegratedAssets();
        if (state.view === "collection") renderCollectionLogs();
        if (state.view === "work" || state.view === "overview") renderInvestigationWork();
        byId("global-error").hidden = state.view === "collection" || !state.error;
        textAt("global-error-message", state.error || "");
        const refresh = byId("refresh-button");
        refresh.disabled = state.loading;
        refresh.setAttribute("aria-busy", String(state.loading));
        refresh.querySelector("span").textContent = state.loading ? "읽는 중" : "새로고침";
        byId("metric-strip").setAttribute("aria-busy", String(state.loading));
    }
    function closeNavigation(restoreFocus = false) {
        byId("app-shell").removeAttribute("data-navigation");
        byId("navigation-backdrop").hidden = true;
        byId("navigation-toggle").setAttribute("aria-expanded", "false");
        if (restoreFocus) byId("navigation-toggle").focus();
    }
    function changeView(view) {
        if (!Object.hasOwn(PAGES, view)) return;
        if (state.view === "overview" && view !== "overview") { cancelOperationsRefresh(); if (view !== "collection") cancelCollectionLogsRead(); }
        if (state.view === "work" && view !== "work") { resetWorkHandoff(); cancelWorkQuestionsRead(); cancelWorkRecordChecksRead(); cancelWorkTimelineRead(); resetWorkObservation(); }
        if (state.view === "collection" && view !== "collection") { cancelCollectionLogsRead(); cancelElkLogsRead(); cancelElkRuntimeRead(); }
        byId("app-shell").setAttribute("data-current-view", view);
        if (state.view === "assets" && view !== "assets") cancelIntegratedAssetRequests();
        if (state.view === "intelligence" && view !== "intelligence") {
            state.relationController?.abort(); ++state.relationEpoch; state.relationLoading = false;
        }
        state.view = view;
        document.querySelectorAll("[data-page]").forEach(element => { element.hidden = element.dataset.page !== view; });
        document.querySelectorAll(".nav-button[data-view]").forEach(button => {
            const selected = button.dataset.view === view;
            button.classList.toggle("is-active", selected);
            if (selected) button.setAttribute("aria-current", "page"); else button.removeAttribute("aria-current");
        });
        textAt("page-title", PAGES[view][0]); textAt("breadcrumb-current", PAGES[view][0]); textAt("page-description", PAGES[view][1]);
        document.title = `${PAGES[view][0]} · Aegis Security Operations Center`;
        history.replaceState(null, "", `#${view}`);
        renderScope();
        byId("global-error").hidden = view === "collection" || !state.error;
        closeNavigation();
        if (view === "overview") { void loadPersonalWorkspace(); void loadInvestigationWorkQueue(); enterOperationsDashboard(); }
        if (view === "work") { renderInvestigationWork(); void loadInvestigationWorkQueue(); }
        if (view === "collection") { renderCollectionLogs(); renderElkLogs(); renderElkRuntime(); }
        window.dispatchEvent(new CustomEvent("aegis:view-changed", { detail: { view } }));
    }
    function changeScope(scope) {
        if (!["current", "historical"].includes(scope)) return;
        if (state.scope !== scope) {
            state.scope = scope;
            state.currentCorrelation = {candidate: null, observation: null};
            resetRelations(true);
            resetCaseAI();
            state.caseController?.abort(); ++state.caseEpoch;
            state.detail = null; state.selectedCase = null; state.caseLoading = false; state.caseError = null;
            state.currentCaseHandoff = null;
        }
        if (scope === "current" && state.view === "intelligence") changeView("overview");
        render();
    }
    async function loadOverview() {
        state.snapshotController?.abort(); state.caseController?.abort();
        resetRelations();
        resetCaseAI();
        clearTimeout(state.expiryTimer);
        clearTimeout(state.receivedTimer); state.receivedTimer = null; state.receivedDeadline = null;
        state.currentCorrelation = {candidate: null, observation: null};
        clearTimeout(state.readerOperationsTimer); state.readerOperationsTimer = null; state.readerOperationsExpired = false;
        invalidateReceivedRegistration();
        state.expiryTimer = null; state.expiryDeadline = null; state.locallyExpired = false;
        const controller = new AbortController(), epoch = ++state.snapshotEpoch;
        ++state.caseEpoch;
        state.snapshotController = controller;
        state.snapshotRequestAt = performance.now();
        state.loading = true; state.error = null; state.caseError = null;
        state.currentCaseHandoff = null;
        state.snapshot = null; state.detail = null; state.caseLoading = false;
        render();
        try {
            const data = validateOverview(await fetchJSON("/api/console/overview", controller));
            if (controller.signal.aborted || epoch !== state.snapshotEpoch) return;
            state.snapshot = data;
            scheduleSnapshotExpiry(data, epoch);
            scheduleReceivedExpiry(data, epoch);
            scheduleReaderOperationsExpiry(data, epoch);
            textAt("screen-fetched-at", isTime(data.meta.response_generated_at) ? `자료 조회 ${formattedTime(data.meta.response_generated_at, timeFormat)} KST` : "자료 응답을 받았습니다.");
            if (state.selectedCase && !data.cases.some(item => item.id === state.selectedCase)) state.selectedCase = null;
            byId("announcer").textContent = `관측 자료 조회가 완료되었습니다. ${currentStatusLabel(currentInfo())}.`;
        } catch (error) {
            if (epoch !== state.snapshotEpoch || (controller.signal.aborted && controller.signal.reason !== "timeout")) return;
            state.error = error instanceof ViewError ? error.message : "자료를 확인하지 못했습니다.";
            textAt("screen-fetched-at", "자료 조회 실패");
        } finally {
            if (epoch === state.snapshotEpoch) { state.loading = false; render(); }
        }
        if (state.snapshot && state.view === "intelligence") {
            if (state.scope !== "historical") changeScope("historical");
            await loadRelations();
        } else if (state.snapshot && state.selectedCase && state.scope === "historical") await loadCase(state.selectedCase);
    }
    async function openCurrentInvestigation(alertId) {
        if (state.scope !== "current" || state.loading || !state.snapshot) return;
        const current = currentInfo();
        const item = current.connected ? current.alerts.find(row => row.id === alertId) : null;
        if (!item?.investigation_available) return;
        try { validateCurrentCaseLink(item, state.snapshot); }
        catch {
            byId("announcer").textContent = "현재 경보와 보존 조사 기록의 연결을 확인하지 못했습니다. 새로고침으로 다시 확인하세요.";
            return;
        }
        const handoff = {caseId: item.case_id, row: JSON.parse(JSON.stringify(item))};
        changeScope("historical");
        await loadCase(item.case_id, handoff);
    }
    async function loadCase(caseId, handoff = null) {
        if (state.scope !== "historical" || !state.snapshot || !CASE_ID.test(caseId) ||
            !state.snapshot.cases.some(item => item.id === caseId)) return;
        state.caseController?.abort();
        resetCaseAI();
        const controller = new AbortController(), epoch = ++state.caseEpoch;
        state.caseController = controller; state.selectedCase = caseId;
        state.currentCaseHandoff = handoff?.caseId === caseId ? handoff : null;
        state.detail = null; state.caseError = null; state.caseLoading = true;
        changeView("investigation"); renderCaseLists(); renderCaseDetail();
        try {
            const detail = validateDetail(await fetchJSON(`/api/console/cases/${encodeURIComponent(caseId)}`, controller), caseId);
            if (controller.signal.aborted || epoch !== state.caseEpoch || state.scope !== "historical") return;
            if (handoff !== null) validateCurrentCaseLink(handoff.row, {cases: [detail.case], alerts: detail.alerts});
            state.detail = detail;
            byId("announcer").textContent = `${handoff ? "현재 조회에서 연결한 보존 조사 기록 · " : ""}${detail.case.title} 조사 근거를 불러왔습니다.`;
        } catch (error) {
            if (epoch !== state.caseEpoch || (controller.signal.aborted && controller.signal.reason !== "timeout")) return;
            state.caseError = error instanceof ViewError ? error.message : "조사 자료를 확인하지 못했습니다.";
        } finally {
            if (epoch === state.caseEpoch) { state.caseLoading = false; renderCaseDetail(); }
        }
        if (epoch === state.caseEpoch && state.detail && AI_CASES.has(caseId)) {
            void loadCaseAI(); void loadCaseImprovements();
        }
        if (epoch === state.caseEpoch && state.detail?.intelligence) void loadCaseBriefing();
    }
    function downloadReport() {
        const detail = state.detail;
        if (!detail || state.caseLoading || detail.case.id !== state.selectedCase || state.scope !== "historical") return;
        const blob = new Blob([detail.report_markdown], {type: "text/markdown;charset=utf-8"});
        const url = URL.createObjectURL(blob);
        const anchor = node("a", {href: url, download: `${detail.case.id}-investigation.md`});
        document.body.append(anchor); anchor.click(); anchor.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
    }
    document.addEventListener("click", event => {
        const correlation = event.target.closest("[data-current-correlation-candidate]");
        if (correlation) { selectCurrentCorrelation(correlation.dataset.currentCorrelationCandidate, correlation.dataset.currentCorrelationObservation || null); return; }
        const impactGuide = event.target.closest("[data-asset-impact-guide]");
        if (impactGuide) {
            prepareAssetImpactWorkGuide(impactGuide.dataset.assetImpactGuide, impactGuide.dataset.guideAsset,
                impactGuide.dataset.guideOrigin, impactGuide.dataset.guideSource, impactGuide.dataset.guideImpact); return;
        }
        const workTarget = event.target.closest("[data-work-action], [data-work-register-case], [data-work-register-asset], [data-work-register-observation]");
        if (workTarget) {
            if (workTarget.dataset.workCorrelationCandidate) { void openCorrelationWorkRegistration(workTarget.dataset.workCorrelationCandidate, workTarget.dataset.workRegisterObservation); return; }
            if (workTarget.dataset.workRegisterObservation) { void openWorkRegistration({subject_type: "observation", subject_id: workTarget.dataset.workRegisterObservation, origin: "unverified"}); return; }
            if (workTarget.dataset.workRegisterCase) { void openWorkRegistration({subject_type: "case", subject_id: workTarget.dataset.workRegisterCase, origin: "measured"}); return; }
            if (workTarget.dataset.workRegisterAsset) { void openWorkRegistration({subject_type: "asset", subject_id: workTarget.dataset.workRegisterAsset, origin: workTarget.dataset.workOrigin}); return; }
            const action = workTarget.dataset.workAction;
            if (action === "asset-impact-guide-open") { void openAssetImpactWorkGuide(); return; }
            if (action === "asset-impact-guide-use") {
                useAssetImpactWorkGuide(workTarget.dataset.guideImpact, workTarget.dataset.guideSource, workTarget.dataset.guideIndex,
                    workTarget.dataset.guideWork, workTarget.dataset.guideRevision); return;
            }
            if (action === "asset-impact-guide-clear") {
                state.work.assetImpactGuide = null; state.work.assetImpactGuideNotice = null; renderInvestigationWork(); return;
            }
            if (action === "observation-intelligence") { void loadWorkObservationIntelligence(); return; }
            if (action === "observation-guide-use") { useWorkObservationGuide(workTarget.dataset.workGuideQuestion, workTarget.dataset.workId, workTarget.dataset.workRevision, workTarget.dataset.workIntelligenceSha); return; }
            if (action === "observation-briefing-read") { void requestWorkObservationBriefing("read"); return; }
            if (action === "observation-briefing-generate") { void requestWorkObservationBriefing("generate"); return; }
            if (action === "observation-knowledge-read") { void requestWorkObservationKnowledge("read"); return; }
            if (action === "observation-knowledge-select") { void requestWorkObservationKnowledge("select"); return; }
            if (action === "observation-knowledge-clear") { void requestWorkObservationKnowledge("clear"); return; }
            if (action === "observation-feedback-load") { void loadWorkObservationFeedback(); return; }
            if (action === "observation-feedback-create") { void createWorkObservationFeedback(); return; }
            if (action === "navigate") { changeView("work"); return; }
            if (action === "refresh") { void loadInvestigationWorkQueue(); return; }
            if (action === "open" || action === "refresh-detail") { if (action === "open" && state.view !== "work") changeView("work"); void loadInvestigationWorkDetail(workTarget.dataset.workId); return; }
            if (action === "refresh-context" && state.work.subject) { void openWorkRegistration({...state.work.subject}, true); return; }
            if (action === "report") { void downloadInvestigationWorkReport(); return; }
            if (action === "handoff-load") { void loadWorkHandoff(); return; }
            if (action === "handoff-use") { useWorkHandoffStep(workTarget.dataset.workStep); return; }
            if (action === "questions-load") { void loadWorkQuestions(); return; }
            if (action === "questions-discard-reload") { resetWorkQuestions(); void loadWorkQuestions(); return; }
            if (action === "questions-save") { void saveWorkQuestions(); return; }
            if (action === "record-checks-load") { void loadWorkRecordChecks(); return; }
            if (action === "record-checks-discard") { resetWorkRecordChecks(); void loadWorkRecordChecks(); return; }
            if (action === "record-checks-save") { void saveWorkRecordChecks(); return; }
            if (action === "timeline-load") { void loadWorkTimeline(); return; }
            if (action === "timeline-save") { void saveWorkTimeline(); return; }
            if (action === "timeline-discard-reload") { void loadWorkTimeline(true); return; }
            if (action === "timeline-remove") { updateWorkTimeline("selection", "", workTarget.dataset.timelineWorkId, false); return; }
        }
        if (!(event.target instanceof Element)) return;
        const target = event.target.closest("button");
        if (!target) return;
        if (target.dataset.workObservationAsset) {
            const asset = state.work.observationIntel?.data?.assets.find(value => value.asset_id === target.dataset.workObservationAsset);
            if (asset) void openWorkspaceAsset(asset.asset_id, {HISTORICAL_MEASURED: "measured", NOT_VERIFIED: "unverified", SYNTHETIC: "synthetic", MIXED: "all"}[asset.origin]);
            return;
        }
        if (target.dataset.view) {
            if (target.dataset.view === "assets") { changeView("assets"); void loadIntegratedAssets(); return; }
            if (target.dataset.view === "intelligence") { openIntelligence(); return; }
            if (target.dataset.view === "evidence") changeScope("historical");
            changeView(target.dataset.view); return;
        }
        if (target.dataset.intelligenceAsset) {
            openIntelligence({asset: target.dataset.intelligenceAsset, behavior: null, case_id: null}); return;
        }
        if (target.dataset.intelligenceBehavior) {
            const filters = state.view === "intelligence" ? state.relationFilters : {asset: null, behavior: null, case_id: null};
            openIntelligence({...filters, behavior: target.dataset.intelligenceBehavior}); return;
        }
        if (target.dataset.intelligenceCase) {
            openIntelligence({asset: null, behavior: null, case_id: target.dataset.intelligenceCase}); return;
        }
        if (target.dataset.intelligenceClearAnchor) {
            openIntelligence({...state.relationFilters, case_id: null}); return;
        }
        if (target.dataset.action === "retry-intelligence") { void loadRelations(); return; }
        const operationsTarget = event.target.closest("[data-op-filter]");
        if (operationsTarget && ["ALL", "SSH", "WEB", "OTHER"].includes(operationsTarget.dataset.opFilter)) {
            operationsFilter = operationsTarget.dataset.opFilter; renderOperationsDashboard(); return;
        }
        if (target.dataset.action === "operations-auto-toggle") {
            operationsAuto = !operationsAuto;
            if (operationsAuto) enterOperationsDashboard(); else cancelOperationsRefresh();
            renderOperationsDashboard(); return;
        }
        if (target.dataset.action === "collection-logs-load") { void loadCollectionLogs(); return; }
        if (target.dataset.action === "elk-logs-load") { void loadElkLogs(); return; }
        if (target.dataset.action === "elk-work-status-load") { void loadElkWorkStatus(); return; }
        if (target.dataset.action === "elk-runtime-load") { void loadElkRuntime(); return; }
        if (target.dataset.action === "all-intelligence" || target.id === "intelligence-reset") {
            openIntelligence({asset: null, behavior: null, case_id: null}); return;
        }
        if (target.dataset.currentAlertId) { void openCurrentInvestigation(target.dataset.currentAlertId); return; }
        if (target.dataset.workbenchAssetId) { void openWorkspaceAsset(target.dataset.workbenchAssetId,
            target.dataset.workbenchOrigin || "measured", target.dataset.workbenchAi === "true"); return; }
        if (target.dataset.assetSection) { selectAssetSection(target.dataset.assetSection); return; }
        if (target.dataset.assetRef) { selectAssetReference(target.dataset.assetRef); return; }
        if (target.dataset.action === "workspace-refresh") { void loadPersonalWorkspace(); return; }
        if (target.dataset.action === "board-focus-tasks") {
            const heading = byId("board-task-heading"); heading?.focus(); heading?.scrollIntoView?.({block: "nearest", behavior: "auto"}); return;
        }
        if (target.dataset.action === "asset-ai-open") {
            state.assets.aiOpen = true; renderIntegratedAssetDetail(); byId("asset-ai-disclosure")?.focus(); return;
        }
        if (target.dataset.action === "asset-record-more") {
            state.assets.rowLimit = Math.min(512, (state.assets.rowLimit || 12) + 12); renderIntegratedAssetDetail(); return;
        }
        if (target.dataset.integratedAssetId) { void loadIntegratedAsset(target.dataset.integratedAssetId, true); return; }
        if (target.dataset.integratedCaseId) { void openIntegratedSOCcase(target.dataset.integratedCaseId); return; }
        if (target.dataset.action === "asset-reload") { void loadIntegratedAssets(); return; }
        if (target.dataset.action === "asset-detail-reload") { void loadIntegratedAsset(state.assets.selected); return; }
        if (target.dataset.action === "asset-briefing-load") { void loadIntegratedAssetBriefing(); return; }
        if (target.dataset.action === "asset-briefing-generate") { void mutateIntegratedAssetBriefing(); return; }
        if (target.dataset.action === "asset-report-load") { void loadIntegratedAssetReport(); return; }
        if (target.dataset.action === "asset-report-download") { downloadIntegratedAssetReport(); return; }
        if (target.dataset.caseId) { changeScope("historical"); void loadCase(target.dataset.caseId); return; }
        if (target.dataset.action === "historical") { changeScope("historical"); return; }
        if (target.dataset.action === "retry-case" && state.selectedCase) { void loadCase(state.selectedCase, state.currentCaseHandoff); return; }
        if (target.dataset.action === "download-report") downloadReport();
        if (target.dataset.action === "ai-generate") { void generateCaseAI(); return; }
        if (target.dataset.action === "ai-load") { void loadCaseAI(); return; }
        if (target.dataset.action === "improvement-load") { void loadCaseImprovements(); return; }
        if (target.dataset.action === "briefing-generate") { void generateCaseBriefing(); return; }
        if (target.dataset.action === "briefing-load") { void loadCaseBriefing(); return; }
    });
    document.addEventListener("input", event => {
        if (event.target?.id === "elk-start-utc" || event.target?.id === "elk-end-utc") {
            setElkLogSelection(event.target.id === "elk-start-utc" ? "start" : "end", event.target.value); return;
        }
        if (event.target?.id === "elk-agent-id" || event.target?.id === "elk-rule-id") {
            setElkLogSelection(event.target.id === "elk-agent-id" ? "agentId" : "ruleId", event.target.value); return;
        }
        const timelineField = event.target?.dataset?.workTimelineField;
        if (["note", "assessment_reason"].includes(timelineField)) { updateWorkTimeline(timelineField, event.target.value, event.target.dataset.timelineWorkId); return; }
        const observationField = event.target?.dataset?.observationBriefingField;
        if (state.work.observationIntel?.ai && ["reviewer", "reason", "corrected_summary", "decision"].includes(observationField)) state.work.observationIntel.ai.form[observationField] = event.target.value;
        if (event.target?.dataset?.workQuestionField === "answer") { updateWorkQuestion(event.target.dataset.workQuestionId, "answer", event.target.value); return; }
        if (event.target?.dataset?.workRecordField === "answer") { updateWorkRecordCheck(event.target.dataset.workRecordId, "answer", event.target.value); return; }
        const workField = event.target?.dataset?.workField, workForm = event.target?.dataset?.workForm;
        if (["actor", "reason", "assignee", "next_action", "closure_summary", "context_reason"].includes(workField)) {
            const form = workForm === "create" ? state.work.createForm : workForm === "edit" ? state.work.editForm : null; if (form) form[workField] = event.target.value; return;
        }
        if (event.target?.dataset?.dashboardSearch === "true") { updateDashboardSearch(event.target, event.isComposing === true); return; }
        const field = event.target?.dataset?.aiField;
        if (state.ai && ["reviewer", "reason", "corrected_summary", "decision"].includes(field)) state.ai.form[field] = event.target.value;
        const briefingField = event.target?.dataset?.briefingField;
        if (state.briefing && ["reviewer", "reason", "corrected_summary", "decision"].includes(briefingField)) state.briefing.form[briefingField] = event.target.value;
        const assetField = event.target?.dataset?.assetBriefingField;
        if (state.assets.briefing && ["reviewer", "reason", "corrected_summary", "decision"].includes(assetField)) state.assets.briefing.form[assetField] = event.target.value;
    });
    document.addEventListener("compositionend", event => {
        if (event.target?.dataset?.dashboardSearch === "true") updateDashboardSearch(event.target);
    });
    document.addEventListener("change", event => {
        if (event.target?.id === "elk-provenance") {
            if (Object.hasOwn(ELK_PROVENANCE, event.target.value)) {
                cancelElkLogsRead(); clearElkLogs(); state.elkLogs.provenance = event.target.value;
                state.elkLogs.error = null; renderElkLogs();
            }
            return;
        }
        const timelineField = event.target?.dataset?.workTimelineField;
        if (["selection", "evidence", "verdict"].includes(timelineField)) { updateWorkTimeline(timelineField, event.target.value, event.target.dataset.timelineWorkId, event.target.checked); return; }
        if (state.work.observationIntel?.ai && event.target?.dataset?.observationBriefingField === "decision") state.work.observationIntel.ai.form.decision = event.target.value;
        if (event.target?.dataset?.collectionChannel === "true") {
            if (Object.hasOwn(COLLECTION_CHANNELS, event.target.value)) { state.collectionLogs.filter = event.target.value; renderCollectionLogs(); }
            return;
        }
        const questionField = event.target?.dataset?.workQuestionField;
        if (["status", "evidence"].includes(questionField)) { updateWorkQuestion(event.target.dataset.workQuestionId, questionField, event.target.value, event.target.checked); return; }
        if (event.target?.dataset?.workRecordTopic === "true") { selectWorkRecordTopic(event.target.value); return; }
        const recordField = event.target?.dataset?.workRecordField;
        if (["status", "evidence"].includes(recordField)) { updateWorkRecordCheck(event.target.dataset.workRecordId, recordField, event.target.value, event.target.checked); return; }
        const workField = event.target?.dataset?.workField, workForm = event.target?.dataset?.workForm;
        if (["status", "manual_criticality", "exposure"].includes(workField)) { const form = workForm === "create" ? state.work.createForm : workForm === "edit" ? state.work.editForm : null;
            if (form) { form[workField] = event.target.value; renderInvestigationWork(); } return; }
        if (state.ai && event.target?.dataset?.aiField === "decision") state.ai.form.decision = event.target.value;
        if (state.improvements && event.target?.dataset?.improvementField === "kind") state.improvements.kind = event.target.value;
        if (state.briefing && event.target?.dataset?.briefingField === "decision") state.briefing.form.decision = event.target.value;
        if (state.assets.briefing && event.target?.dataset?.assetBriefingField === "decision") state.assets.briefing.form.decision = event.target.value;
    });
    document.addEventListener("submit", event => {
        if (event.target?.id === "investigation-work-timeline-form") { event.preventDefault(); void saveWorkTimeline(); return; }
        if (event.target?.id === "observation-briefing-review-form") { event.preventDefault(); void requestWorkObservationBriefing("review"); return; }
        if (["investigation-work-create-form", "investigation-work-edit-form"].includes(event.target?.id)) { event.preventDefault(); void saveInvestigationWork(event.target.id === "investigation-work-create-form" ? "create" : "edit"); return; }
        if (event.target?.id === "intelligence-filter-form") {
            event.preventDefault();
            openIntelligence({asset: byId("intelligence-asset-filter").value || null,
                behavior: byId("intelligence-behavior-filter").value || null, case_id: state.relationFilters.case_id});
            return;
        }
        if (event.target?.id === "ai-review-form") { event.preventDefault(); void saveCaseAIReview(); return; }
        if (event.target?.id === "briefing-review-form") { event.preventDefault(); void saveCaseBriefingReview(); return; }
        if (event.target?.id === "asset-briefing-review-form") { event.preventDefault(); void mutateIntegratedAssetBriefing(true); return; }
        if (event.target?.id === "case-improvement-form") { event.preventDefault(); void createCaseImprovement(); }
    });
    document.addEventListener("toggle", event => {
        if (event.target?.id === "asset-ai-disclosure") state.assets.aiOpen = event.target.open;
    }, true);
    byId("scope-select").addEventListener("change", event => changeScope(event.target.value));
    byId("asset-origin-filter").addEventListener("change", event => { void loadIntegratedAssets(event.target.value); });
    byId("history-shortcut").addEventListener("click", () => changeScope("historical"));
    byId("refresh-button").addEventListener("click", () => {
        if (state.view === "collection") void loadCollectionLogs();
        else if (state.view === "assets") void loadIntegratedAssets();
        else if (state.view === "work") void loadInvestigationWorkQueue();
        else { void loadOverview(); if (state.view === "overview") { void loadPersonalWorkspace(); void loadCollectionLogs(); } }
    });
    document.addEventListener("visibilitychange", () => {
        if (document.visibilityState === "hidden") cancelOperationsRefresh();
        else if (state.view === "overview") enterOperationsDashboard();
    });
    byId("retry-button").addEventListener("click", () => { void loadOverview(); });
    byId("alert-search").addEventListener("input", renderAlerts);
    byId("navigation-toggle").addEventListener("click", () => {
        const open = byId("app-shell").dataset.navigation === "open";
        if (open) { closeNavigation(true); return; }
        byId("app-shell").dataset.navigation = "open";
        byId("navigation-backdrop").hidden = false;
        byId("navigation-toggle").setAttribute("aria-expanded", "true");
        byId("sidebar").querySelector("a, button").focus();
    });
    byId("navigation-backdrop").addEventListener("click", () => closeNavigation(true));
    document.addEventListener("keydown", event => {
        if (byId("app-shell").dataset.navigation !== "open") return;
        if (event.key === "Escape") { event.preventDefault(); closeNavigation(true); return; }
        if (event.key !== "Tab") return;
        const controls = [...byId("sidebar").querySelectorAll("a, button")];
        if (event.shiftKey && document.activeElement === controls[0]) { event.preventDefault(); controls[controls.length - 1].focus(); }
        else if (!event.shiftKey && document.activeElement === controls[controls.length - 1]) { event.preventDefault(); controls[0].focus(); }
    });
    window.addEventListener("resize", () => { if (window.innerWidth > 800) closeNavigation(); });
    window.addEventListener("hashchange", () => {
        const hash = location.hash;
        if (hash.startsWith("#collection?")) { changeView("collection"); applyElkCollectionLink(hash); }
    });
    const initialHash = location.hash, initialView = initialHash.slice(1).split("?")[0];
    changeView(Object.hasOwn(PAGES, initialView) ? initialView : "overview");
    if (initialHash.startsWith("#collection?")) applyElkCollectionLink(initialHash);
    void loadOverview();
    if (state.view === "assets") void loadIntegratedAssets();
})();
