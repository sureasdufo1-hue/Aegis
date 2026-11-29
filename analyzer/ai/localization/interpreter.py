"""
Security Event Korean Interpreter & Semantic Enrichment Service.
Translates complex English security signatures and incidents into plain Korean,
clearly distinguishing between 'Detection' and 'Confirmed Compromise'.
Maintains an in-memory SHA-256 cache to guarantee instant response and zero redundant overhead.
"""

import hashlib
import json
from datetime import UTC, datetime
from typing import Any

from analyzer.ai.localization.korean_dict import (
    ATTACK_STAGE_MAP,
    MITRE_TECHNIQUE_MAP,
    SEVERITY_MAP,
    SIGNATURE_MAP,
)


class InterpretationCache:
    def __init__(self, max_size: int = 500):
        self._cache: dict[str, dict[str, Any]] = {}
        self.max_size = max_size

    def get(self, key: str) -> dict[str, Any] | None:
        return self._cache.get(key)

    def set(self, key: str, value: dict[str, Any]) -> None:
        if len(self._cache) >= self.max_size:
            # Simple eviction of oldest item
            first_key = next(iter(self._cache))
            del self._cache[first_key]
        self._cache[key] = value

    def clear(self) -> None:
        self._cache.clear()


class SecurityEventInterpreter:
    def __init__(self):
        self.cache = InterpretationCache()

    def _generate_cache_key(self, raw_text: str, context_type: str, **context: Any) -> str:
        content = json.dumps([context_type, raw_text, context], sort_keys=True, ensure_ascii=False)
        return hashlib.sha256(content.encode("utf-8")).hexdigest()

    def interpret_alert(self, signature: str, category: str = "", severity: str = "MEDIUM", mitre_id: str | None = None) -> dict[str, Any]:
        cache_key = self._generate_cache_key(signature, "alert", category=category,
                                             severity=severity, mitre_id=mitre_id)
        cached = self.cache.get(cache_key)
        if cached:
            return cached

        sig_info = SIGNATURE_MAP.get(signature)
        sev_info = SEVERITY_MAP.get(severity.upper(), SEVERITY_MAP["MEDIUM"])
        mitre_info = MITRE_TECHNIQUE_MAP.get(mitre_id) if mitre_id else None
        manager_c2 = signature.startswith(
            "SOC-INDICATOR: C2-related network indicator observed; execution and compromise not established ["
        ) and signature.endswith("]")
        manager_volume = signature.startswith(
            "SOC-ANOMALY: Network SYN or HTTP login-request volume threshold matched; authentication outcome not established ["
        ) and signature.endswith("]")
        manager_bounded_syn = signature.startswith(
            "SOC-VOLUME: Bounded TCP SYN packet threshold matched; scan intent and compromise not established ["
        ) and signature.endswith("]")
        bounded_syn = signature in {
            "SOC-RECON: Bounded TCP SYN burst observed",
            "SOC-VOLUME: Bounded TCP SYN burst observed",
        }
        c2_indicator = manager_c2 or signature in {
            "SOC-MALWARE: Interactive Reverse Shell Session Established (/bin/sh prompt detected)",
            "SNORT-MALWARE: Reverse Shell Session Activity (/bin/sh)",
        }

        # Match only the known network-volume signatures before legacy wording
        # in the dictionary or generic AUTH/SSH/BRUTE keyword interpretations.
        syn_volume = signature in {
            "SOC-ANOMALY: SSH-port TCP SYN packet volume threshold matched (5 packets in 30 seconds)",
            "SOC-ANOMALY: High-Frequency SSH Connection Threshold Exceeded (Potential Brute Force Attempt)",
            "SOC-ATTACK: SSH Brute Force Attack - High Frequency Connection Threshold Exceeded",
        }
        post_volume = signature in {
            "SOC-ANOMALY: HTTP POST request volume to login URI threshold matched (10 requests in 60 seconds)",
            "SOC-ANOMALY: High-Volume HTTP POST to Login Endpoint (Potential Web Auth Brute Force)",
        }
        # A canonical wrapper is an observation label, not source authentication.
        # Its embedded signature must not override that label via keyword guesses.
        if manager_bounded_syn or bounded_syn:
            bounded_info = SIGNATURE_MAP["SOC-VOLUME: Bounded TCP SYN burst observed"]
            korean_title = bounded_info["ko_title"]
            security_meaning = bounded_info["explanation"]
            if manager_bounded_syn:
                security_meaning += " 제공된 Manager 형식의 표현 일치는 원천의 신원·진실성을 검증하지 않습니다."
            checks = [bounded_info["investigation_guide"]]
            # Historical T1046/category labels cannot turn a packet count into
            # evidence of service discovery. Preserve the original signature.
            mitre_info = None
        elif manager_volume:
            korean_title = "SYN·로그인 URI HTTP POST 빈도 조건의 원천 분류"
            security_meaning = (
                "제공된 Manager 형식의 설명은 SYN 또는 로그인 URI HTTP POST의 빈도 조건 분류입니다. "
                "표현 일치는 원천의 신원·진실성을 검증하지 않습니다. "
                "고유 인증 시도 수·계정·비밀번호 조합이나 인증 성공·실패는 이 관측으로 확인되지 않습니다."
            )
            checks = ["원본 PCAP과 규칙의 빈도 조건을 읽기 전용으로 대조하고, 인증 결과는 대상 호스트의 별도 원문으로 확인"]
            mitre_info = None
        elif manager_c2:
            korean_title = "C2 관련 네트워크 지표의 원천 분류"
            security_meaning = (
                "제공된 Manager 형식의 C2 관련 네트워크 지표 분류입니다. "
                "표현 일치는 원천의 신원·진실성을 검증하지 않습니다. "
                "실제 셸 실행·악성코드 감염·C2 세션 수립·데이터 유출·침해 성공은 확인되지 않았습니다."
            )
            checks = [("원문·PCAP과 대상 호스트의 프로세스·로그·연결 기록을 읽기 전용으로 대조하십시오. "
                       "격리·차단 등 조치는 별도 승인과 검증이 필요합니다.")]
        elif syn_volume or post_volume:
            korean_title = "SSH 포트 TCP SYN 패킷 빈도 관측" if syn_volume else "로그인 URI 대상 HTTP POST 요청 빈도 관측"
            security_meaning = (
                "TCP SYN 패킷 빈도 조건과 일치했습니다. 재전송을 포함할 수 있는 패킷 관측입니다."
                if syn_volume else "로그인 URI로 향하는 HTTP POST 요청 빈도 조건과 일치했습니다. 정상 요청도 포함될 수 있습니다."
            )
            security_meaning += " 고유 인증 시도 수·계정·비밀번호 조합이나 인증 성공·실패는 이 관측으로 확인되지 않습니다."
            checks = ["원본 PCAP과 규칙의 빈도 조건을 대조하고, 인증 결과는 대상 호스트의 별도 원문으로 확인"]
            # Historical rule metadata is a source label, not authentication
            # evidence. It must not reintroduce password-guessing assertions.
            mitre_info = None
        elif sig_info:
            korean_title = sig_info["ko_title"]
            security_meaning = sig_info["explanation"]
            checks = [sig_info["investigation_guide"]]
        else:
            # Generic fallback interpretation based on keywords
            sig_upper = signature.upper()
            if "SCAN" in sig_upper or "RECON" in sig_upper:
                korean_title = f"네트워크 정찰 및 스캔 활동 탐지 ({signature})"
                security_meaning = "공격자가 내부망의 자산이나 열린 포트를 탐색하기 위한 사전 정찰 트래픽입니다."
                checks = ["출발지 IP의 과거 스캔 이력 및 방화벽 차단 여부 확인"]
            elif "SQL" in sig_upper or "INJECTION" in sig_upper:
                korean_title = f"웹 취약점(인젝션) 공격 시도 탐지 ({signature})"
                security_meaning = "웹 애플리케이션의 데이터베이스 질의를 비인가 조작하려는 공격 패턴입니다."
                checks = ["웹 서버의 실제 HTTP 응답 코드(200 OK vs 403/500) 및 페이로드 분석"]
            elif "BRUTE" in sig_upper or "AUTH" in sig_upper or "SSH" in sig_upper:
                korean_title = f"인증 무차별 대입 공격(Brute Force) 탐지 ({signature})"
                security_meaning = "다수의 계정/비밀번호 조합을 대입하여 인증을 우회하려는 시도입니다."
                checks = ["인증 서버 로그에서 실제 로그인 성공(Accepted) 여부 점검"]
            elif "SHELL" in sig_upper or "MALWARE" in sig_upper or "TROJAN" in sig_upper:
                c2_indicator = True
                korean_title = f"셸·악성코드 관련 네트워크 지표 관측 ({signature})"
                security_meaning = (
                    "네트워크 지표 또는 셸 관련 문자열이 탐지 규칙 조건과 일치한 관측입니다. "
                    "실제 셸 실행·악성코드 감염·C2 세션 수립·데이터 유출·침해 성공은 확인되지 않았습니다."
                )
                checks = [("원문·PCAP과 대상 호스트의 프로세스·로그·연결 기록을 읽기 전용으로 대조하십시오. "
                           "격리·차단 등 조치는 별도 승인과 검증이 필요합니다.")]
            else:
                korean_title = f"보안 경보 이벤트: {signature}"
                security_meaning = f"네트워크 침입탐지 규칙 '{signature}'에 부합하는 패킷이 감지되었습니다."
                checks = ["패킷 페이로드 및 송수신 호스트의 정상 업무 트래픽 여부 대조"]

        # Add MITRE context if known
        if mitre_info:
            label = "원천 제공 ATT&CK 참고 정의(실제 행위 확인 아님)" if c2_indicator else "관련 ATT&CK 기법"
            checks.append(f"{label}: {mitre_id} ({mitre_info['name_ko']}) - {mitre_info['desc']}")

        result = {
            "source_signature": signature,
            "korean_title": korean_title,
            "plain_korean_summary": f"[{sev_info['ko']}] {korean_title}",
            "security_meaning": security_meaning,
            "compromise_status": "경보 발생 상태 (공격의 침해 성공 여부는 응답 로그 추가 검증 필요)",
            "recommended_checks": checks,
            "severity_ko": sev_info["ko"],
            "severity_desc": ("원천이 제공한 경보 우선순위입니다. 스캔 의도·인증 결과·침해 판정을 뜻하지 않습니다."
                              if manager_bounded_syn or bounded_syn else
                              "원천이 제공한 경보 우선순위입니다. 인증 결과나 침해 판정을 뜻하지 않습니다."
                              if manager_volume or syn_volume or post_volume else sev_info["desc"]),
            "generated_at": datetime.now(UTC).isoformat(),
        }

        self.cache.set(cache_key, result)
        return result

    def interpret_incident(self, incident: dict[str, Any]) -> dict[str, Any]:
        inc_id = incident.get("incident_id", "UNKNOWN-INC")
        cache_key = self._generate_cache_key(
            inc_id, "incident", src_ip=incident.get("src_ip", "Unknown"),
            target_ips=incident.get("target_ips", []), attack_stages=incident.get("attack_stages", []),
            highest_severity=incident.get("highest_severity", "HIGH"))
        cached = self.cache.get(cache_key)
        if cached:
            return cached

        src_ip = incident.get("src_ip", "Unknown")
        target_ips = incident.get("target_ips", [])
        attack_stages = incident.get("attack_stages", [])
        highest_sev = incident.get("highest_severity", "HIGH")

        stages_ko = []
        for s in attack_stages:
            st_info = ATTACK_STAGE_MAP.get(s)
            stages_ko.append(st_info["ko"] if st_info else s)

        sev_info = SEVERITY_MAP.get(highest_sev, SEVERITY_MAP["HIGH"])

        summary = (
            f"출발지 IP '{src_ip}'와 관측 대상({', '.join(target_ips)}) 관련 경보에서 "
            f"다단계 상관 후보가 생성되었습니다. "
            f"경보의 분류 단계: {' -> '.join(stages_ko)}. 추가 검증이 필요합니다."
        )

        checks = [
            f"출발지 {src_ip}의 원문·PCAP과 정상 업무 트래픽 대조",
            f"관측 대상({', '.join(target_ips)})의 호스트 로그·프로세스 등 독립 증거 점검",
            "관련 경보의 대상·시각·원문을 대조하고 대응 조치는 별도 승인·검증 후 검토",
        ]

        result = {
            "incident_id": inc_id,
            "korean_title": f"다단계 경보 상관 후보 ({src_ip} -> {len(target_ips)}개 관측 대상)",
            "plain_korean_summary": summary,
            "attack_stages_ko": stages_ko,
            "highest_severity_ko": sev_info["ko"],
            "security_meaning": (
                "경보의 단계와 시간적 근접성을 기준으로 묶은 상관 후보입니다. "
                "공격 성공·비인가 사용·침해 여부는 원문·PCAP과 대상 호스트의 독립 증거로 추가 검증해야 합니다."
            ),
            "compromise_status": (
                "상관 후보: 추가 검증 필요 (침해·계정 도용 미확정)"
            ),
            "recommended_checks": checks,
            "generated_at": datetime.now(UTC).isoformat(),
        }

        self.cache.set(cache_key, result)
        return result
