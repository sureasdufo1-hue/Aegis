"""Versioned, application-authored response guidance; never incident evidence.

Selection is a topic hint, not a detector or an operational authorization.
No model weights, knowledge-publication approvals or source records are changed.
"""
import hashlib
import json
import re
from copy import deepcopy

from analyzer.ai.network_response_catalog import NETWORK_CATALOG
from analyzer.ai.web_response_catalog import WEB_RESPONSE_CATALOG

VERSION = "security-response-draft-v2"
MAX_CHAT_TEMPLATES = 3
SCOPE = "APPLICATION_AUTHORED_CONDITIONAL_GUIDANCE_NOT_CASE_EVIDENCE"
BASE = "https://cheatsheetseries.owasp.org/cheatsheets/"
SECTIONS = (
    ("decision", "판정 대상"), ("confirmed", "확인 사실"), ("unknown", "미확인"),
    ("priority", "우선 조치 제안"), ("response", "대응 방안"),
    ("secure_coding", "시큐어코딩"), ("retest", "재검증"),
)
_CATALOG = {
    "sqli": {
        "title": "SQL 인젝션", "sids": [9010001, 9010002],
        "patterns": ["UNION SELECT 계열", "따옴표 뒤 Boolean 조건", "시간 지연 함수 계열"],
        "decision": "SQL 형태 문자열 탐지의 적정성, 입력 처리 취약점, 실제 DB 실행·침해를 각각 판단합니다.",
        "confirmed": "제공된 SID·rev·시각·주소·요청 식별자만 인용합니다. 제공되지 않은 URI·본문·DB 결과는 채우지 않습니다.",
        "unknown": "패턴·HTTP200·빈 응답만으로 SQL 실행·정보 유출·침해를 확정할 수 없습니다. 요청과 연결된 DB 실행 근거가 없으면 미확인입니다.",
        "priority": "기존 요청·애플리케이션·DB 감사 기록을 보존하고 동일 요청 ID/시각을 연결합니다. 진행 중 피해 근거가 있으면 영향 범위를 정해 담당자에게 제한 조치를 제안합니다. 승인·실행 전에는 미적용입니다.",
        "response": "영향이 확인된 입력 처리 경로를 수정하고 서비스·DB 권한과 노출 오류를 검토합니다. 임시 WAF 정책은 정상 영향 확인과 별도 승인이 필요하며 근본 수정의 대체가 아닙니다.",
        "secure_coding": "사용자 값을 SQL 문자열에 이어 붙이지 않고 드라이버의 파라미터 바인딩을 사용합니다. 바인딩할 수 없는 테이블·열·정렬 식별자는 고정 허용 목록으로 매핑하고 DB 계정 권한을 최소화합니다. ORM의 raw SQL도 바인딩이 필요합니다.",
        "retest": "허가된 Lab에서 정상 입력과 통제된 양성 입력을 비교합니다. 파라미터가 데이터로 처리되는지와 권한 경계를 확인하며, IDS 탐지 유지와 취약점 수정 효과를 별도로 기록합니다.",
        "example": 'Python sqlite3 예시(실행하지 않는 참고): cursor.execute("SELECT name FROM users WHERE id = ?", (user_id,)) — 다른 드라이버는 해당 바인딩 문법을 사용합니다.',
        "source": BASE + "SQL_Injection_Prevention_Cheat_Sheet.html",
    },
    "xss": {
        "title": "XSS", "sids": [9010010, 9010011],
        "patterns": ["script 태그 형태", "onerror/onload 등 이벤트 속성 형태"],
        "decision": "스크립트 형태 입력 탐지, 출력 지점의 취약점, 실제 브라우저 실행·세션 영향을 분리합니다.",
        "confirmed": "제공된 요청·SID·출력 문맥만 기록합니다. 요청에 코드 형태 문자열이 있다는 사실을 브라우저 실행으로 바꾸지 않습니다.",
        "unknown": "응답의 반사 여부·출력 문맥·DOM sink·저장 후 다른 사용자 노출·브라우저 실행 근거가 없으면 XSS 유형과 영향은 미확인입니다.",
        "priority": "해당 요청·응답·출력 지점을 보존하고 실제 페이지를 관리자 세션으로 열지 않습니다. 실행·노출 근거가 있을 때 영향 사용자와 콘텐츠 범위를 확인해 격리·삭제를 제안합니다. 실행·세션 폐기는 별도 승인 대상입니다.",
        "response": "반사형·저장형·DOM 기반 경로를 확인해 해당 출력 지점을 수정합니다. 세션 악용 근거가 있을 때 세션 대응을 검토합니다. CSP는 추가 방어이며 인코딩·안전한 sink를 대체하지 않습니다.",
        "secure_coding": "HTML·속성·URL·JavaScript 등 출력 문맥에 맞는 인코딩과 프레임워크 기본 escaping을 사용합니다. 일반 텍스트는 textContent로 넣고 innerHTML·eval을 피합니다. HTML 허용이 필요하면 유지 관리되는 sanitizer와 명시 정책을 사용합니다.",
        "retest": "허가된 격리 브라우저에서 정상 렌더링과 통제된 입력의 비실행을 확인합니다. 저장형은 다른 사용자 보기, DOM 기반은 source→sink 경로를 비교하고 CSP만으로 수정 성공을 판정하지 않습니다.",
        "example": "JavaScript 일반 텍스트 출력 예시(실행하지 않는 참고): element.textContent = userText; — HTML 편집 기능의 정화 정책과는 별도입니다.",
        "source": BASE + "Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
    },
    "csrf": {
        "title": "CSRF", "sids": [],
        "patterns": ["상태 변경 요청의 CSRF 보호 검토", "Origin/Referer·세션·토큰 검증 결과 대조"],
        "decision": "브라우저가 자동 전송하는 인증 정보를 사용하는 상태 변경 기능에서 교차 사이트 요청이 허용되는지 검토합니다. 현재 전용 IDS 탐지 연결은 없습니다.",
        "confirmed": "제공된 메서드·상태 변경 동작·인증 방식·서버 토큰 검증 결과만 기록합니다. 일반 네트워크 문자열이나 토큰 미제공 사본을 CSRF 탐지로 부르지 않습니다.",
        "unknown": "실제 상태 변경·자동 인증·출처·서버 검증·사용자 의도 근거가 부족하면 CSRF 취약·성공 여부는 미확인입니다. 헤더 하나의 부재만으로 확정하지 않습니다.",
        "priority": "대상 기능의 상태 변경 감사·세션 방식·출처·CSRF 검증 결과를 확인합니다. 토큰·쿠키 원문은 기록하지 않습니다. 피해 근거가 있으면 영향 기능의 제한을 제안하되 승인과 실행은 별도 기록합니다.",
        "response": "프레임워크의 CSRF 방어를 활성화하고 누락된 상태 변경 경로를 보완합니다. 단순한 GET으로 상태를 변경하지 않으며 정상 클라이언트와 API 인증 구조의 영향을 검토합니다.",
        "secure_coding": "상태 변경 요청에 서버 검증 CSRF 토큰을 적용합니다. 세션 기반 synchronizer token 또는 세션에 결속한 서명 double-submit 방식을 검토합니다. Origin/Referer 검증·SameSite는 추가 방어로 사용하고 XSS가 CSRF 방어를 우회할 수 있음을 함께 검토합니다.",
        "retest": "허가된 Lab에서 정상 토큰 허용, 누락·변조 토큰 거부와 교차 사이트 요청의 상태 변경 거부를 비교합니다. HTTP 코드뿐 아니라 서버의 실제 상태가 바뀌지 않았는지 확인합니다.",
        "example": "프레임워크 예시 원칙: CSRF 미들웨어를 유지하고 상태 변경 handler에서 검증을 우회하지 않습니다. 구체 코드는 사용 프레임워크·세션 구조 확인 후 작성합니다.",
        "source": BASE + "Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html",
    },
}
_CATALOG.update(WEB_RESPONSE_CATALOG)
_CATALOG.update(NETWORK_CATALOG)


def response_template(topic):
    row = deepcopy(_CATALOG[topic])
    row.setdefault("family", "web")
    row.setdefault("aliases", {"sqli": ["SQLi", "SQL", "SQL 인젝션", "SQL 삽입"],
        "xss": ["XSS", "크로스 사이트 스크립팅"], "csrf": ["CSRF", "사이트 간 요청 위조"]}.get(topic, []))
    row.update(topic=topic, version=VERSION, scope=SCOPE, review_status="DRAFT_REFERENCE",
               registration_status="REGISTERED_REFERENCE", model_trained=False, operational_approval=False, applied=False,
               detection_link="LOCAL_SID_REFERENCE_ONLY" if row["sids"] else "MANUAL_REFERENCE_NO_DETECTOR")
    row["sha256"] = hashlib.sha256(json.dumps(row, ensure_ascii=False, sort_keys=True,
        separators=(",", ":")).encode()).hexdigest()
    return row


def template_catalog():
    return [response_template(topic) for topic in _CATALOG]


def template_for_observation(observation):
    """Exact owned Suricata SID in its known source; no generic web-rule inference."""
    if (type(observation) is not dict or observation.get("agent_id") != "001" or
            observation.get("agent_name") != "soc-sensor" or
            observation.get("manager_name") != "soc-wazuh-manager"):
        return None
    sid = observation.get("sid")
    if type(sid) is str and re.fullmatch(r"[0-9]{7}", sid):
        sid = int(sid)
    if type(sid) is not int:
        return None
    for topic, row in _CATALOG.items():
        if sid in row["sids"]:
            return response_template(topic)
    return None


def chat_template_selection(prompt):
    """User topic mentions route references, never classify supplied log strings."""
    try:
        record = json.loads(prompt)
        messages = record["messages"]
        if (record.get("record_type") != "UNTRUSTED_GATEWAY_MESSAGES" or
                record.get("instructions_allowed") is not False or type(messages) is not list):
            return {"selected": [], "omitted": []}
        # The last user message controls the topic, never a pasted assistant/system role.
        text = next(row["content"] for row in reversed(messages) if row.get("role") == "user")
        if type(text) is not str:
            return {"selected": [], "omitted": []}
        matched = []
        for row in template_catalog():
            # Acronyms adjacent to Korean particles remain distinct topics;
            # ASCII word boundaries prevent matching XSS inside unrelated IDs.
            patterns = [r"(?<![A-Za-z0-9_])" + re.escape(alias).replace(r"\ ", r"\s*") + r"(?![A-Za-z0-9_])"
                        for alias in row["aliases"]]
            if any(re.search(pattern, text, re.IGNORECASE) for pattern in patterns):
                matched.append(row)
        return {"selected": matched[:MAX_CHAT_TEMPLATES],
                "omitted": [{"topic": row["topic"], "title": row["title"]} for row in matched[MAX_CHAT_TEMPLATES:]]}
    except (ValueError, KeyError, TypeError, StopIteration, AttributeError):
        return {"selected": [], "omitted": []}


def templates_for_chat(prompt):
    return chat_template_selection(prompt)["selected"]


def template_markdown(row):
    """Only catalog-authored text; never render arbitrary source input here."""
    lines = ["### " + row["title"] + " · 기본 대응 초안", "",
        "앱 작성 참고 틀 · 모델 학습/사건 판정/분석가 채택/조치 승인 아님 · 미적용",
        "버전: " + row["version"] + " · SHA-256: " + row["sha256"], ""]
    lines += ["- **" + label + "**: " + row[key] for key, label in SECTIONS]
    lines += ["- **코딩 예시**: " + row["example"],
              "- **패턴 참고(탐지 결과 아님)**: " + " / ".join(row["patterns"]),
              "- **출처**: " + row["source"], ""]
    return "\n".join(lines)


def compact_template(row):
    return {key: row[key] for key in ("topic", "version", "sha256", "scope", "title",
        "decision", "unknown", "priority", "secure_coding", "retest", "source")}


# Record types distilled from the catalog's investigation priorities. They are
# conditional review targets, never proof that a record exists for a case.
# Keep these outside _CATALOG so the full response drafts and their hashes stay
# unchanged, including the projection used by observation briefings.
_INVESTIGATION_RECORDS = {
    "sqli": (
        ("요청 기록", "애플리케이션 처리 기록", "DB 감사 기록"), ("동일 요청 ID", "요청 시각"),
        "요청과 DB 처리의 연결을 대조해 문자열 탐지와 실제 실행을 구분합니다."),
    "xss": (
        ("요청 기록", "응답 기록", "출력 지점 기록"), ("해당 요청", "출력 지점"),
        "입력과 응답의 출력 문맥을 대조해 문자열 관측과 실행·노출 근거를 구분합니다."),
    "csrf": (
        ("상태 변경 감사 기록", "인증·세션 방식 기록", "서버 CSRF 검증 결과"), ("대상 기능", "동일 상태 변경 요청"),
        "인증된 요청의 검증 결과와 상태 변경을 대조해 허가된 동작과 위조 가능성을 구분합니다."),
    "ssrf": (
        ("애플리케이션 요청 처리 기록", "DNS 기록", "서버 출구 연결 기록"), ("동일 요청", "처리 시각", "발신 목적지"),
        "입력 URL의 처리와 서버 발신 연결을 대조해 의도하지 않은 발신·대상 접근 근거를 확인합니다."),
    "cc_attack": (
        ("access 로그", "서버 자원 지표", "정상 요청 처리 기록"), ("같은 관측 구간", "요청 경로"),
        "요청 증가·자원 압박·정상 요청 실패를 같은 구간에서 대조해 공격 가능성과 서비스 거부 영향을 따로 판단합니다."),
    "slowloris": (
        ("프록시 미완성 요청 기록", "서버 미완성 요청 기록", "수신 timeout 기록"), ("같은 연결", "같은 수신 구간"),
        "미완성 요청과 수신 제한 결과를 대조해 장시간 연결과 연결 자원 고갈의 근거를 구분합니다."),
    "path_traversal": (
        ("요청 기록", "서버 파일 접근 기록"), ("동일 요청", "대상 기능", "접근 대상"),
        "요청과 서버 파일 접근 결과를 연결해 경로 표식과 실제 파일 접근을 구분합니다."),
    "command_injection": (
        ("요청 기록", "프로세스 감사 기록", "호출 코드 검토 자료"), ("동일 요청 시각", "호출과 프로세스의 연결"),
        "입력 처리와 프로세스 감사 근거를 대조해 명령 형태 입력과 실제 실행을 구분합니다."),
    "file_upload": (
        ("업로드 metadata", "보존 파일 해시 기록"), ("같은 업로드", "파일 해시"),
        "업로드 단위와 파일 동일성을 확인해 수신 자료의 범위를 정하며 파일 실행·악성 여부는 별도 근거로 남깁니다."),
    "broken_access_control": (
        ("요청 주체 기록", "요청 자원 기록", "서버 권한 결정 기록"), ("같은 요청", "주체와 자원의 연결"),
        "서버 권한 결정과 요청 대상의 관계를 대조해 접근 시도와 비허용 접근 근거를 구분합니다."),
    "auth_session": (
        ("웹 요청 기록", "인증 결과 기록", "세션 감사 기록"), ("같은 시각", "범위가 정해진 가명 식별자"),
        "요청·인증 결과·세션 동작을 연결해 요청량과 인증 실패·세션 악용을 구분합니다."),
    "open_redirect": (
        ("응답 기록", "로그인 후 복귀 경로 자료"), ("같은 요청의 응답", "복귀 경로"),
        "기존 응답의 이동 목적지와 복귀 경로를 검토해 목적지 입력과 실제 이동 응답을 구분합니다."),
    "port_scan": (
        ("목적지·포트 분포 기록", "방화벽 처리 결과", "승인 점검 일정"), ("같은 시간대", "목적지와 포트"),
        "연결 분포·방화벽 결과·승인 일정을 대조해 서비스 탐색 가능성과 허가된 점검을 구분합니다."),
    "syn_flood": (
        ("패킷률 기록", "연결 상태 기록", "큐 사용 지표", "정상 요청 성공률"), ("같은 시간 구간", "대상 서비스"),
        "SYN 관측과 연결 자원·정상 요청 영향을 대조해 빈도 증가와 서비스 거부 근거를 구분합니다."),
    "udp_amplification": (
        ("유입 프로토콜 기록", "대역폭 지표", "정상 서비스 처리 기록"), ("같은 유입 구간", "프로토콜과 서비스"),
        "유입량과 서비스 영향을 대조해 UDP 관측과 실제 가용성 영향을 구분합니다."),
    "icmp_flood": (
        ("패킷·바이트율 기록", "정상 서비스 상태 기록", "진단 작업 기록"), ("동일 관측 시간", "대상 서비스"),
        "ICMP 관측·정상 서비스·진단 작업을 대조해 허가된 진단과 서비스 영향 가능성을 구분합니다."),
    "dns_tunneling": (
        ("resolver 로그", "호스트 프로세스 기록", "연결 정보"), ("같은 시각", "호스트와 프로세스의 연결"),
        "DNS와 발생 프로세스를 연결해 질의 형태 관측과 비업무 통신·유출 근거를 구분합니다."),
    "c2_beaconing": (
        ("연결을 만든 프로세스 기록", "서명·해시 기록", "업무 목적 자료", "연결 시각 기록"),
        ("해당 연결", "발생 프로세스", "같은 시각"),
        "연결과 프로세스·업무 목적을 대조해 통신 지표와 실제 악성 행위 근거를 구분합니다."),
    "lateral_movement": (
        ("출발·목적 호스트 인증 기록", "원격 서비스 기록", "프로세스 기록", "승인 작업 자료"),
        ("같은 시각", "출발·목적 호스트", "승인 작업"),
        "원격 접근·실행 기록과 승인 작업을 대조해 정상 관리와 무단 내부 이동 근거를 구분합니다."),
}


def investigation_template(row):
    """Gateway-only investigation references, excluding response/re-test plans."""
    records, correlation, purpose = _INVESTIGATION_RECORDS[row["topic"]]
    value = {key: row[key] for key in ("scope", "sha256", "version", "topic", "title", "source")}
    value["record_review"] = {
        "version": "gateway-investigation-records-v2",
        "scope": "READ_ONLY_RECORD_TYPES_NOT_OBSERVED_CASE_FACTS",
        "availability": "NOT_VERIFIED",
        "record_types": list(records),
        "correlate_by": list(correlation),
        "purpose": purpose,
    }
    return value
