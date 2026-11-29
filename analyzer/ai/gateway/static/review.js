(() => {
    "use strict";
    const MODEL = "qwen2.5:7b-instruct-q4_K_M";
    const HASH = /^[a-f0-9]{64}$/;
    const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
    const elements = Object.fromEntries(["connection-form", "access-token", "connect", "disconnect", "connection-state",
        "analysis-form", "question", "analyze", "cancel", "notice", "result-state", "model-state", "masked-result",
        "restoration-state", "restore", "plaintext-panel", "plaintext-result", "hide-plaintext"].map(id => [id, document.getElementById(id)]));
    let bearer = "", generation = 0, controller = null, busy = false, descriptor = null, consumed = false,
        serverConsumed = false, expiryTimer = null, requestTimer = null;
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
        elements.connect.disabled = busy || !secureOrigin();
        elements["access-token"].disabled = busy || !secureOrigin();
        elements.question.disabled = busy || !secureOrigin();
        elements.restore.disabled = busy || !bearer || consumed || !unexpired() || !secureOrigin();
        elements["analysis-form"].setAttribute("aria-busy", String(busy));
        elements["connection-state"].textContent = bearer ? "토큰 메모리 준비 · 서버 미확인" : "토큰 미연결";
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
    elements["connection-form"].addEventListener("submit", event => {
        event.preventDefault();
        const value = elements["access-token"].value.trim();
        elements["access-token"].value = "";
        if (busy) return;
        disconnect("토큰을 연결하려면 새 토큰을 입력하세요.");
        if (!secureOrigin()) return notice("TLS 연결에서만 토큰을 사용할 수 있습니다.", "error");
        if (value.length > 8192 || !/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(value)) {
            return notice("JWT 형식의 토큰을 입력하세요. 입력값은 지웠습니다.", "error");
        }
        bearer = value;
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
    elements.disconnect.addEventListener("click", () => disconnect("연결과 민감 입력·원문을 지웠습니다."));
    elements.cancel.addEventListener("click", () => disconnect("브라우저 대기를 중단하고 민감 입력·원문을 지웠습니다. 서버 실행 취소를 확인한 것은 아닙니다."));
    window.addEventListener("pagehide", () => disconnect("페이지를 떠나 토큰과 민감정보를 지웠습니다.", true));
    window.addEventListener("beforeunload", () => disconnect("페이지를 떠나 토큰과 민감정보를 지웠습니다.", true));
    document.addEventListener("visibilitychange", () => { if (document.hidden) disconnect("화면이 숨겨져 토큰과 민감정보를 지웠습니다.", true); });
    controls();
    if (!secureOrigin()) notice("TLS 연결에서만 토큰과 질의를 전송할 수 있습니다.", "error");
})();
