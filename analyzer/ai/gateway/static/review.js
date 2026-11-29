(() => {
    "use strict";
    const MODEL = "qwen2.5:7b-instruct-q4_K_M";
    const HASH = /^[a-f0-9]{64}$/;
    const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
    const APPROVAL_SCOPE = "JWT_BOUND_LOCAL_APPROVAL_ONLY";
    const elements = Object.fromEntries(["connection-form", "access-token", "connect", "disconnect", "connection-state",
        "analysis-form", "question", "analyze", "cancel", "notice", "result-state", "model-state", "masked-result",
        "restoration-state", "restore", "plaintext-panel", "plaintext-result", "hide-plaintext", "hitl-list", "hitl-notice",
        "hitl-request-form", "hitl-proposal", "hitl-proposal-summary", "hitl-create", "hitl-ticket-output", "hitl-ticket-details",
        "hitl-generated-nonce", "hitl-review-form", "hitl-ticket-id", "hitl-review-nonce", "hitl-proposal-sha", "hitl-policy-sha",
        "hitl-inspect", "hitl-approve", "hitl-reject", "hitl-clear", "hitl-review-details", "hitl-review-result"].map(id => [id, document.getElementById(id)]));
    let bearer = "", generation = 0, controller = null, busy = false, descriptor = null, consumed = false,
        serverConsumed = false, expiryTimer = null, requestTimer = null;
    let proposals = [], reviewedTicket = null, approvalExpiryTimer = null, approvalExpiresAt = null, tokenExpiryTimer = null, tokenExpiresAt = null;
    const secureOrigin = () => window.location.protocol === "https:";
    const notice = (message, kind = "info") => {
        elements.notice.textContent = message;
        elements.notice.dataset.kind = kind;
    };
    function clearPlaintext() {
        elements["plaintext-result"].textContent = "";
        elements["plaintext-panel"].hidden = true;
    }
    function discardRestoration() {
        descriptor = null;
        if (expiryTimer !== null) window.clearTimeout(expiryTimer);
        expiryTimer = null;
    }
    function closeRestoration(keepalive = false) {
        if (descriptor === null || serverConsumed || !bearer || !secureOrigin()) return;
        const selected = descriptor;
        // Best effort only. Server TTL remains the fallback; no token in URL or body.
        void fetch("/v1/chat/completions/" + encodeURIComponent(selected.request_id) + "/restore/close", {
            method: "POST", headers: {"Content-Type": "application/json", Authorization: "Bearer " + bearer},
            body: JSON.stringify({input_sha256: selected.input_sha256, output_sha256: selected.output_sha256}),
            credentials: "omit", cache: "no-store", redirect: "error", referrerPolicy: "no-referrer", keepalive,
        }).catch(() => {});
    }
    const unexpired = () => descriptor !== null && Date.now() < Date.parse(descriptor.expires_at);
    function controls() {
        elements.analyze.disabled = busy || !bearer || !secureOrigin();
        elements.connect.disabled = busy || !!bearer || !secureOrigin();
        elements["access-token"].disabled = busy || !!bearer || !secureOrigin();
        elements.question.disabled = busy || !secureOrigin();
        elements.restore.disabled = busy || !bearer || consumed || !unexpired() || !secureOrigin();
        elements["analysis-form"].setAttribute("aria-busy", String(busy));
        elements["connection-state"].textContent = bearer ? "토큰 메모리 준비 · 서버 미확인" : "토큰 미연결";
        const unavailable = busy || !bearer || !secureOrigin();
        for (const id of ["hitl-list", "hitl-ticket-id", "hitl-review-nonce", "hitl-proposal-sha", "hitl-policy-sha"]) elements[id].disabled = unavailable;
        elements["hitl-proposal"].disabled = unavailable || proposals.length === 0;
        elements["hitl-create"].disabled = unavailable || !proposals.some(item => item.proposal_id === elements["hitl-proposal"].value);
        elements["hitl-inspect"].disabled = unavailable || approvalForm(false) === null;
        elements["hitl-approve"].disabled = elements["hitl-reject"].disabled = unavailable || !canReview() || !signingAvailable();
        elements["hitl-generated-nonce"].disabled = !secureOrigin();
        elements["hitl-clear"].disabled = busy || !secureOrigin();
        elements["hitl-request-form"].setAttribute("aria-busy", String(busy));
        elements["hitl-review-form"].setAttribute("aria-busy", String(busy));
    }
    function disconnect(message, keepalive = false) {
        closeRestoration(keepalive);
        generation += 1;
        if (controller !== null) controller.abort();
        if (requestTimer !== null) window.clearTimeout(requestTimer);
        requestTimer = null;
        controller = null;
        busy = false;
        bearer = "";
        elements["access-token"].value = "";
        elements.question.value = "";
        clearApproval();
        if (tokenExpiryTimer !== null) window.clearTimeout(tokenExpiryTimer);
        tokenExpiryTimer = null; tokenExpiresAt = null;
        discardRestoration();
        clearPlaintext();
        elements["restoration-state"].textContent = "연결을 해제해 복원 정보를 지웠습니다. 가명화 결과는 별도로 유지합니다.";
        controls();
        notice(message);
    }
    function restoration(value, id) {
        if (value === null || value === undefined) return null;
        if (typeof value !== "object" || Array.isArray(value) ||
            Object.keys(value).sort().join(",") !== "expires_at,input_sha256,output_sha256,request_id" ||
            !UUID.test(value.request_id) || value.request_id !== id || !HASH.test(value.input_sha256) || !HASH.test(value.output_sha256) ||
            typeof value.expires_at !== "string" || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?(?:Z|\+00:00)$/.test(value.expires_at) ||
            !Number.isFinite(Date.parse(value.expires_at))) throw new Error("INVALID_RESPONSE");
        return {request_id: value.request_id, input_sha256: value.input_sha256,
            output_sha256: value.output_sha256, expires_at: value.expires_at};
    }
    function completion(value) {
        if (!value || typeof value !== "object" || value.model !== MODEL || !UUID.test(value.id) ||
            value.object !== "chat.completion" || typeof value.model_executed !== "boolean" ||
            !Array.isArray(value.choices) || value.choices.length !== 1 ||
            value.choices[0]?.message?.role !== "assistant" || typeof value.choices[0].message.content !== "string" ||
            value.choices[0].message.content.length > 65536 || !value.inspection ||
            !["ALLOW", "MASK"].includes(value.inspection.input_decision)) throw new Error("INVALID_RESPONSE");
        const selected = restoration(value.inspection.restoration, value.id);
        if (value.inspection.restoration_permitted !== (selected !== null)) throw new Error("INVALID_RESPONSE");
        return {content: value.choices[0].message.content, model: value.model_executed,
            decision: value.inspection.input_decision, restoration: selected};
    }
    function armExpiry() {
        if (descriptor === null) return;
        const remaining = Date.parse(descriptor.expires_at) - Date.now();
        if (remaining <= 0) {
            discardRestoration();
            clearPlaintext();
            elements["restoration-state"].textContent = "복원 정보가 만료됐습니다. 가명화 결과는 유지됩니다.";
            controls();
            return;
        }
        expiryTimer = window.setTimeout(armExpiry, Math.min(remaining, 60000));
    }
    async function post(path, body, signal) {
        return fetch(path, {method: "POST", headers: {"Content-Type": "application/json", Authorization: "Bearer " + bearer},
            body: JSON.stringify(body), signal, credentials: "omit", cache: "no-store", redirect: "error", referrerPolicy: "no-referrer"});
    }
    function failure(status, restoring) {
        if (status === 403 || status === 401) return restoring ? "원문 복원 권한이나 유효시간을 확인하지 못했습니다. 원문을 표시하지 않습니다." :
            "서버가 인증·권한 또는 보안 정책에 따라 요청을 거부했습니다.";
        if (status === 409 || status === 410) return "이 복원 정보는 만료됐거나 이미 사용됐습니다. 원문을 표시하지 않습니다.";
        if (status === 429) return "서버가 다른 요청을 처리 중입니다. 자동으로 다시 보내지 않습니다.";
        return "요청을 완료하지 못했습니다. 서버 오류의 원문은 표시하지 않으며 자동으로 다시 보내지 않습니다.";
    }
    function approvalNotice(message, kind = "info") {
        elements["hitl-notice"].textContent = message; elements["hitl-notice"].dataset.kind = kind;
    }
    function clearApproval() {
        proposals = []; reviewedTicket = null;
        if (approvalExpiryTimer !== null) window.clearTimeout(approvalExpiryTimer);
        approvalExpiryTimer = null; approvalExpiresAt = null;
        elements["hitl-proposal"].textContent = ""; elements["hitl-proposal"].value = "";
        for (const id of ["hitl-generated-nonce", "hitl-ticket-id", "hitl-review-nonce", "hitl-proposal-sha", "hitl-policy-sha"]) elements[id].value = "";
        for (const id of ["hitl-ticket-details", "hitl-review-details"]) elements[id].textContent = "";
        elements["hitl-ticket-output"].hidden = true;
        elements["hitl-proposal-summary"].textContent = "서버 등록 제안을 명시 조회하세요. 조치·역할·기간·실행 모드는 입력하지 않습니다.";
        elements["hitl-review-result"].textContent = "검토 결과 없음 · 실제 집행 없음";
        approvalNotice("요청·nonce·검토 정보를 지웠습니다. 서버의 기존 승인 기록을 취소했다는 뜻은 아닙니다.");
    }
    function utcTime(value) {
        return typeof value === "string" && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?(?:Z|\+00:00)$/.test(value) && Number.isFinite(Date.parse(value));
    }
    function sessionLifetime(value) {
        if (!utcTime(value)) throw new Error("INVALID_RESPONSE");
        const expires = Date.parse(value);
        tokenExpiresAt = tokenExpiresAt === null ? expires : Math.min(tokenExpiresAt, expires);
        if (tokenExpiryTimer !== null) window.clearTimeout(tokenExpiryTimer);
        if (tokenExpiresAt <= Date.now()) { disconnect("토큰의 사용 기한이 끝나 연결·nonce·민감정보를 지웠습니다."); return false; }
        tokenExpiryTimer = window.setTimeout(() => disconnect("토큰의 사용 기한이 끝나 연결·nonce·민감정보를 지웠습니다."), Math.min(tokenExpiresAt - Date.now(), 2147483647));
        return true;
    }
    function tokenRetentionHint(value) {
        // Unverified exp can only shorten browser retention, never grant authority.
        if (typeof atob !== "function") return true;
        try {
            const segment = value.split(".")[1].replaceAll("-", "+").replaceAll("_", "/");
            const expiry = JSON.parse(atob(segment + "=".repeat((4 - segment.length % 4) % 4)))?.exp;
            if (Number.isSafeInteger(expiry) && expiry >= 0 && expiry <= 253402300799) return sessionLifetime(new Date(expiry * 1000).toISOString());
        } catch { /* Authentication and missing/invalid claims are the server's decision. */ }
        return true;
    }
    function approvalLifetime(expiresAt) {
        if (approvalExpiryTimer !== null) window.clearTimeout(approvalExpiryTimer);
        approvalExpiresAt = approvalExpiresAt === null ? Date.parse(expiresAt) : Math.min(approvalExpiresAt, Date.parse(expiresAt));
        const remaining = approvalExpiresAt - Date.now();
        if (remaining <= 0) { clearApproval(); controls(); approvalNotice("승인 요청의 유효시간이 끝나 nonce와 검토 정보를 지웠습니다.", "error"); return; }
        approvalExpiryTimer = window.setTimeout(() => {
            clearApproval(); controls(); approvalNotice("승인 요청의 유효시간이 끝나 nonce와 검토 정보를 지웠습니다.", "error");
        }, Math.min(remaining, 2147483647));
    }
    function approvalForm(requireNonce = true) {
        const result = {ticket_id: elements["hitl-ticket-id"].value.trim(), nonce: elements["hitl-review-nonce"].value.trim(),
            proposal_sha256: elements["hitl-proposal-sha"].value.trim(), policy_sha256: elements["hitl-policy-sha"].value.trim()};
        return UUID.test(result.ticket_id) && HASH.test(result.proposal_sha256) && HASH.test(result.policy_sha256) &&
            (!requireNonce || HASH.test(result.nonce)) ? result : null;
    }
    function canReview() {
        const input = approvalForm();
        return input !== null && reviewedTicket !== null && reviewedTicket.status === "PENDING" && !reviewedTicket.nonce_consumed &&
            ["ticket_id", "proposal_sha256", "policy_sha256"].every(key => input[key] === reviewedTicket[key]) && Date.now() < Date.parse(reviewedTicket.expires_at);
    }
    function signingAvailable() {
        return typeof crypto !== "undefined" && crypto.subtle && typeof TextEncoder !== "undefined";
    }
    function actionProjection(value) {
        const text = (item, limit) => typeof item === "string" && item.length > 0 && item.length <= limit;
        if (!value || typeof value !== "object" || Array.isArray(value) || !text(value.proposal_id, 128) ||
            !/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(value.proposal_id) || !HASH.test(value.proposal_sha256) ||
            !["BLOCK_IP", "ISOLATE_HOST", "RATE_LIMIT", "GENERATE_TICKET", "TUNE_RULE"].includes(value.action_type) ||
            !text(value.target, 256) || !["INBOUND", "OUTBOUND", "BOTH"].includes(value.direction) ||
            !Number.isSafeInteger(value.duration_minutes) || value.duration_minutes < 0 || value.duration_minutes > 525600 ||
            !text(value.rule_syntax_preview, 4096) || !text(value.rationale, 4096) || !["DRY_RUN", "TICKET_ONLY"].includes(value.execution_mode)) throw new Error("INVALID_RESPONSE");
        return {proposal_id: value.proposal_id, proposal_sha256: value.proposal_sha256, action_type: value.action_type, target: value.target,
            direction: value.direction, duration_minutes: value.duration_minutes, rule_syntax_preview: value.rule_syntax_preview,
            rationale: value.rationale, execution_mode: value.execution_mode};
    }
    function actionText(action) {
        return `서버 등록 제안 ${action.proposal_id}\n유형 ${action.action_type} · 대상 ${action.target} · 방향 ${action.direction}\n제안 기간 ${action.duration_minutes}분 · 모드 ${action.execution_mode}\n규칙 미리보기: ${action.rule_syntax_preview}\n제안 사유: ${action.rationale}\n실제 집행 0 · 현재 침해나 실행 필요성의 확정 아님`;
    }
    function ticketProjection(value, includeNonce = false) {
        if (!value || value.scope !== APPROVAL_SCOPE || !UUID.test(value.ticket_id) || !HASH.test(value.proposal_sha256) ||
            !HASH.test(value.policy_sha256) || !["PENDING", "APPROVED", "REJECTED", "EXPIRED"].includes(value.status) ||
            !["DRY_RUN", "TICKET_ONLY"].includes(value.execution_mode) || !utcTime(value.expires_at) || value.real_actions_executed !== 0 ||
            !utcTime(value.token_expires_at) || (includeNonce ? value.status !== "PENDING" || !HASH.test(value.nonce) ||
                value.nonce_consumed !== false || value.nonce_issued_once !== true ||
                !utcTime(value.created_at) || Date.parse(value.created_at) >= Date.parse(value.expires_at) :
                value.nonce !== undefined || typeof value.nonce_consumed !== "boolean")) throw new Error("INVALID_RESPONSE");
        const action = actionProjection(value.action);
        if (action.proposal_sha256 !== value.proposal_sha256 || action.execution_mode !== value.execution_mode) throw new Error("INVALID_RESPONSE");
        return {ticket_id: value.ticket_id, proposal_sha256: value.proposal_sha256, policy_sha256: value.policy_sha256,
            status: value.status, execution_mode: value.execution_mode, expires_at: value.expires_at,
            nonce_consumed: includeNonce ? false : value.nonce_consumed, action};
    }
    function ticketText(value) {
        return `요청 ID ${value.ticket_id}\n제안 SHA-256 ${value.proposal_sha256}\n정책 SHA-256 ${value.policy_sha256}\n서버 상태 ${value.status} · 유효시간 ${value.expires_at}\n${actionText(value.action)}`;
    }
    async function signApproval(input, decision) {
        if (!signingAvailable()) throw new Error("SIGNING_UNAVAILABLE");
        const encoder = new TextEncoder(), bytes = encoder.encode(bearer);
        let message;
        try {
            const key = await crypto.subtle.importKey("raw", bytes, {name: "HMAC", hash: "SHA-256"}, false, ["sign"]);
            message = encoder.encode(JSON.stringify({decision, nonce: input.nonce, policy_sha256: input.policy_sha256,
                proposal_sha256: input.proposal_sha256, ticket_id: input.ticket_id}));
            const signature = new Uint8Array(await crypto.subtle.sign("HMAC", key, message));
            try { return Array.from(signature, value => value.toString(16).padStart(2, "0")).join(""); }
            finally { signature.fill(0); }
        } finally { bytes.fill(0); if (message) message.fill(0); }
    }
    async function approvalFailure(response, ticket) {
        let expired = response.status === 401;
        // Only a fixed authentication code is interpreted; never render the response body.
        if (response.status === 403) {
            try { expired = (await response.json())?.error === "GATEWAY_AUTHENTICATION_EXPIRED"; } catch { /* Fixed failure below. */ }
        }
        if (ticket !== generation) return;
        if (expired) { disconnect("서버가 토큰 인증·유효시간을 확인하지 못해 연결과 nonce를 지웠습니다."); return; }
        approvalNotice(response.status === 503 ? "승인 서비스가 구성되지 않았거나 사용할 수 없습니다. 자동으로 다시 요청하지 않습니다." :
            [409, 410].includes(response.status) ? "이미 검토·사용됐거나 만료된 요청입니다. 승인이나 집행 성공으로 표시하지 않습니다." :
            "서버가 권한·역할·다른 승인자·요청 결속을 허용하지 않았습니다. 상세 오류 원문은 표시하지 않습니다.", "error");
    }
    async function approvalRequest(kind, decision = null) {
        if (busy || !bearer || !secureOrigin()) return approvalNotice("TLS 연결에서 토큰을 먼저 연결하세요.", "error");
        let input = null, selected = null, reviewMode = null;
        if (kind === "create") {
            selected = proposals.find(item => item.proposal_id === elements["hitl-proposal"].value);
            if (!selected) return approvalNotice("서버 목록에서 제안을 명시적으로 선택하세요.", "error");
        }
        if (kind === "inspect" || kind === "review") {
            input = approvalForm(kind === "review");
            if (!input || kind === "review" && (!canReview() || !["APPROVE", "REJECT"].includes(decision) || !signingAvailable())) {
                return approvalNotice("요청·nonce·해시를 확인하고 같은 검토 대상을 먼저 조회하세요. 보안 서명 기능도 필요합니다.", "error");
            }
            if (kind === "review") reviewMode = reviewedTicket.execution_mode;
        }
        const ticket = ++generation;
        controller = new AbortController(); const signal = controller.signal;
        requestTimer = window.setTimeout(() => disconnect("승인 응답 대기를 중단하고 연결·nonce를 지웠습니다. 서버의 처리 취소를 확인한 것은 아닙니다."), 30000);
        busy = true;
        if (kind === "list") { proposals = []; elements["hitl-proposal"].textContent = ""; elements["hitl-proposal"].value = ""; }
        if (kind === "review") { elements["hitl-review-nonce"].value = ""; reviewedTicket = null; }
        if (kind === "inspect") { reviewedTicket = null; elements["hitl-review-details"].textContent = ""; }
        controls(); approvalNotice("서버에서 요청 범위와 서명 JWT 권한을 확인하고 있습니다. 자동 재요청은 없습니다.");
        try {
            let response;
            if (kind === "list" || kind === "inspect") {
                response = await fetch(kind === "list" ? "/v1/hitl/proposals" : "/v1/hitl/requests/" + encodeURIComponent(input.ticket_id), {
                    method: "GET", headers: {Accept: "application/json", Authorization: "Bearer " + bearer}, signal,
                    credentials: "omit", cache: "no-store", redirect: "error", referrerPolicy: "no-referrer"});
            } else if (kind === "create") response = await post("/v1/hitl/requests", {proposal_id: selected.proposal_id}, signal);
            else {
                const signature = await signApproval(input, decision);
                if (ticket !== generation || signal.aborted) return;
                response = await post("/v1/hitl/requests/" + encodeURIComponent(input.ticket_id) + "/review", {
                    nonce: input.nonce, proposal_sha256: input.proposal_sha256, policy_sha256: input.policy_sha256, decision, signature}, signal);
            }
            if (ticket !== generation) return;
            if (!response.ok) { await approvalFailure(response, ticket); return; }
            const value = await response.json(); if (ticket !== generation) return;
            if (!value || value.scope !== APPROVAL_SCOPE || value.real_actions_executed !== 0) throw new Error("INVALID_RESPONSE");
            if (!sessionLifetime(value.token_expires_at)) return;
            if (kind === "list") {
                if (value.automatic_actions_enabled !== false || value.real_actions_executed !== 0 || !Array.isArray(value.proposals) || value.proposals.length > 128) throw new Error("INVALID_RESPONSE");
                const items = value.proposals.map(actionProjection);
                if (new Set(items.map(item => item.proposal_id)).size !== items.length) throw new Error("INVALID_RESPONSE");
                proposals = items; elements["hitl-proposal"].textContent = ""; elements["hitl-proposal"].value = "";
                const placeholder = document.createElement("option"); placeholder.value = ""; placeholder.textContent = "서버 등록 제안을 선택하세요"; elements["hitl-proposal"].append(placeholder);
                for (const item of items) { const option = document.createElement("option"); option.value = item.proposal_id; option.textContent = `${item.proposal_id} · ${item.action_type} · ${item.target}`; elements["hitl-proposal"].append(option); }
                approvalNotice(`서버 등록 제안 ${items.length}개를 받았습니다. 요청 생성·승인·집행은 수행하지 않았습니다.`);
            } else if (kind === "create" || kind === "inspect") {
                const result = ticketProjection(value, kind === "create");
                if (kind === "create") {
                    if (result.proposal_sha256 !== selected.proposal_sha256 || result.action.proposal_id !== selected.proposal_id) throw new Error("INVALID_RESPONSE");
                    elements["hitl-ticket-details"].textContent = ticketText(result); elements["hitl-generated-nonce"].value = value.nonce;
                    elements["hitl-ticket-output"].hidden = false;
                    approvalNotice("승인 요청을 생성했습니다. nonce는 이번 수신만 표시합니다. 연결을 해제하고 다른 승인자가 별도로 검토해야 합니다.");
                } else {
                    const current = approvalForm(false);
                    if (current === null || current.nonce !== input.nonce || ["ticket_id", "proposal_sha256", "policy_sha256"].some(key => result[key] !== input[key] || current[key] !== input[key])) throw new Error("INVALID_RESPONSE");
                    reviewedTicket = result; elements["hitl-review-details"].textContent = ticketText(result);
                    approvalNotice("서버의 검토 대상을 조회했습니다. 내용·해시·수명을 확인하고 승인 또는 거부를 별도로 선택하세요.");
                }
                approvalLifetime(result.expires_at);
            } else {
                if (value.ticket_id !== input.ticket_id || value.proposal_sha256 !== input.proposal_sha256 || value.policy_sha256 !== input.policy_sha256 ||
                    value.status !== (decision === "APPROVE" ? "APPROVED" : "REJECTED") || value.nonce_consumed !== true || !utcTime(value.expires_at) ||
                    value.execution_mode !== reviewMode || Date.now() >= Date.parse(value.expires_at)) throw new Error("INVALID_RESPONSE");
                elements["hitl-review-result"].textContent = `서버 보고: ${value.status === "APPROVED" ? "승인" : "거부"} 기록 · ${value.execution_mode} · nonce 소비됨 · 실제 집행 0`;
                approvalNotice("서명 JWT 주체의 검토 기록을 받았습니다. 이는 발급자 신뢰 범위의 권한 확인이며 실제 사람 신원 보증·AI 채택·조치 집행이 아닙니다.");
            }
        } catch (_error) {
            if (ticket === generation) { reviewedTicket = null; elements["hitl-review-details"].textContent = ""; approvalNotice("승인 응답이나 결속을 확인하지 못했습니다. nonce·오류 원문을 표시하거나 자동 재요청하지 않습니다.", "error"); }
        } finally {
            if (input) input.nonce = "";
            if (ticket === generation) {
                if (requestTimer !== null) window.clearTimeout(requestTimer);
                requestTimer = null; busy = false; controller = null; controls();
            }
        }
    }
    elements["connection-form"].addEventListener("submit", event => {
        event.preventDefault();
        const value = elements["access-token"].value.trim();
        elements["access-token"].value = "";
        if (busy) return;
        if (bearer) return notice("다른 토큰을 사용하려면 먼저 연결을 명시적으로 해제하세요. 새 입력은 지웠습니다.", "error");
        disconnect("토큰을 연결하려면 새 토큰을 입력하세요.");
        if (!secureOrigin()) return notice("TLS 연결에서만 토큰을 사용할 수 있습니다.", "error");
        if (value.length > 8192 || !/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(value)) {
            return notice("JWT 형식의 토큰을 입력하세요. 입력값은 지웠습니다.", "error");
        }
        bearer = value;
        if (!tokenRetentionHint(value)) return;
        controls();
        notice("토큰을 메모리에 준비했습니다. 서버의 인증·권한 확인은 요청 시 수행합니다.");
    });
    elements["analysis-form"].addEventListener("submit", async event => {
        event.preventDefault();
        if (busy) return;
        let message = elements.question.value;
        elements.question.value = "";
        if (!bearer || !secureOrigin()) return notice("TLS 연결에서 토큰을 먼저 연결하세요.", "error");
        if (!message.trim() || message.length > 8192) return notice("분석할 내용을 1~8192자 안에서 입력하세요.", "error");
        closeRestoration();
        clearPlaintext();
        discardRestoration();
        consumed = false;
        serverConsumed = false;
        const ticket = ++generation;
        controller = new AbortController();
        const signal = controller.signal;
        requestTimer = window.setTimeout(() => disconnect("응답 대기시간이 끝나 브라우저 대기를 중단했습니다. 서버 실행 취소를 확인한 것은 아닙니다."), 330000);
        busy = true;
        controls();
        notice("가명화·보안 검사 후 분석을 요청하고 있습니다. 입력은 지웠습니다.");
        try {
            const pending = post("/v1/chat/completions", {model: MODEL, messages: [{role: "user", content: message}], stream: false}, signal);
            message = "";
            const response = await pending;
            if (ticket !== generation) return;
            if (!response.ok) {
                notice(failure(response.status, false), "error");
                return;
            }
            const result = completion(await response.json());
            if (ticket !== generation) return;
            elements["masked-result"].textContent = result.content;
            elements["result-state"].textContent = result.decision === "MASK" ? "가명화된 입력의 결과" : "검사 통과 입력의 결과";
            elements["model-state"].textContent = "서버 보고: 모델 실행 " + (result.model ? "예" : "아니오") + " · 독립 검증 아님";
            descriptor = result.restoration;
            elements["restoration-state"].textContent = descriptor ? "복원 유효시간: " + descriptor.expires_at + " · 서버가 권한과 수명을 다시 확인합니다." : "서버가 원문 복원 정보를 제공하지 않았습니다.";
            armExpiry();
            notice("가명화된 결과를 받았습니다. 원문 복원은 별도 버튼에서 권한을 확인합니다.");
        } catch (_error) {
            if (ticket === generation) notice("연결 또는 응답을 확인하지 못했습니다. 원문과 오류 내용을 표시하지 않으며 자동 재요청하지 않습니다.", "error");
        } finally {
            message = "";
            if (ticket === generation) {
                if (requestTimer !== null) window.clearTimeout(requestTimer);
                requestTimer = null; busy = false; controller = null; controls();
            }
        }
    });
    elements.restore.addEventListener("click", async () => {
        if (busy || !bearer || consumed || !unexpired() || !secureOrigin()) {
            clearPlaintext();
            return notice("유효한 일회 복원 정보가 없습니다. 가명화 결과는 유지됩니다.", "error");
        }
        const selected = descriptor;
        consumed = true;
        clearPlaintext();
        const ticket = ++generation;
        controller = new AbortController();
        const signal = controller.signal;
        requestTimer = window.setTimeout(() => disconnect("복원 응답 대기시간이 끝났습니다. 서버 실행 취소를 확인한 것은 아니며 원문을 표시하지 않습니다."), 30000);
        busy = true;
        controls();
        notice("서버에서 원문 복원 권한을 확인하고 있습니다. 같은 요청은 다시 보내지 않습니다.");
        try {
            const response = await post("/v1/chat/completions/" + encodeURIComponent(selected.request_id) + "/restore",
                {input_sha256: selected.input_sha256, output_sha256: selected.output_sha256}, signal);
            if (ticket !== generation) return;
            if (!response.ok) return notice(failure(response.status, true), "error");
            const result = await response.json();
            if (ticket !== generation) return;
            if (!result || typeof result.content !== "string" || result.content.length > 65536 || result.one_time !== true ||
                result.request_id !== selected.request_id ||
                (result.input_sha256 !== undefined && result.input_sha256 !== selected.input_sha256) ||
                (result.output_sha256 !== undefined && result.output_sha256 !== selected.output_sha256) || !unexpired()) throw new Error("INVALID_RESPONSE");
            elements["plaintext-result"].textContent = result.content;
            elements["plaintext-panel"].hidden = false;
            serverConsumed = true;
            notice("허용된 원문을 이번 화면에 한 번 표시했습니다. 저장·보고서 전송은 하지 않습니다.");
        } catch (_error) {
            if (ticket === generation) {
                if (requestTimer !== null) window.clearTimeout(requestTimer);
                requestTimer = null;
                clearPlaintext();
                notice("복원 응답을 확인하지 못했습니다. 원문은 표시하지 않으며 자동 재요청하지 않습니다.", "error");
            }
        } finally {
            if (ticket === generation) {
                if (requestTimer !== null) window.clearTimeout(requestTimer);
                requestTimer = null;
                busy = false; controller = null;
                elements["restoration-state"].textContent = "이 복원 요청은 다시 보낼 수 없습니다. 가명화 결과는 유지됩니다.";
                controls();
            }
        }
    });
    elements["hide-plaintext"].addEventListener("click", () => { clearPlaintext(); notice("복원 원문을 화면에서 지웠습니다."); });
    elements["hitl-list"].addEventListener("click", () => approvalRequest("list"));
    elements["hitl-request-form"].addEventListener("submit", event => { event.preventDefault(); return approvalRequest("create"); });
    elements["hitl-review-form"].addEventListener("submit", event => { event.preventDefault(); });
    elements["hitl-inspect"].addEventListener("click", () => approvalRequest("inspect"));
    elements["hitl-approve"].addEventListener("click", () => approvalRequest("review", "APPROVE"));
    elements["hitl-reject"].addEventListener("click", () => approvalRequest("review", "REJECT"));
    elements["hitl-clear"].addEventListener("click", () => { if (!busy) { clearApproval(); controls(); } });
    elements["hitl-proposal"].addEventListener("change", () => {
        const selected = proposals.find(item => item.proposal_id === elements["hitl-proposal"].value);
        elements["hitl-proposal-summary"].textContent = selected ? actionText(selected) : "서버 목록에서 제안을 선택하세요.";
        controls();
    });
    for (const id of ["hitl-ticket-id", "hitl-review-nonce", "hitl-proposal-sha", "hitl-policy-sha"]) {
        elements[id].addEventListener("input", () => {
            reviewedTicket = null; elements["hitl-review-details"].textContent = "";
            elements["hitl-review-result"].textContent = "입력이 바뀌었습니다. 검토 대상을 다시 조회하세요. · 실제 집행 없음";
            controls();
        });
    }
    elements.disconnect.addEventListener("click", () => disconnect("연결과 민감 입력·원문을 지웠습니다."));
    elements.cancel.addEventListener("click", () => disconnect("브라우저 대기를 중단하고 민감 입력·원문을 지웠습니다. 서버 실행 취소를 확인한 것은 아닙니다."));
    window.addEventListener("pagehide", () => disconnect("페이지를 떠나 토큰과 민감정보를 지웠습니다.", true));
    window.addEventListener("beforeunload", () => disconnect("페이지를 떠나 토큰과 민감정보를 지웠습니다.", true));
    document.addEventListener("visibilitychange", () => { if (document.hidden) disconnect("화면이 숨겨져 토큰과 민감정보를 지웠습니다.", true); });
    controls();
    if (!secureOrigin()) notice("TLS 연결에서만 토큰과 질의를 전송할 수 있습니다.", "error");
})();
