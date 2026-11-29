# 🎯 06. 탐지 룰셋 엔지니어링 및 엔진 비교 (Detection Engineering)

> **기준 문서**: SOC Architecture HLD v1.0 / LLD v1.0  
> **적용 규정**: AGENTS.md Section 12 (Suricata), Section 13 (Snort), Section 20 (MITRE ATT&CK)  

---

## 1. 듀얼 IDS 엔진 역할 분담 (Dual-Engine Architecture)

| 구분 | Primary IDS: Suricata 8.0.6 | Secondary IDS: Snort 3.12.2.0 |
|---|---|---|
| **운영 모드** | **실시간 인라인/패시브 모니터링** (`AF_PACKET`) | **오프라인 PCAP 교차 검증 및 룰 비교 분석** |
| **패킷 캡처** | `nic-monitor` (무IP 인터페이스, Promiscuous mode) | PCAP 파일 재생 (`-r traffic.pcap`) |
| **출력 텔레메트리** | `eve.json` (EVE JSON v2 포맷, Wazuh 연동) | `alert_json.txt` (Snort 3 JSON Logger) |
| **SID 할당 대역** | `9000000` ~ `9099999` | `9100000` ~ `9199999` |
| **멀티스레딩** | 고성능 파이프라인 (Worker 스레드 모델) | 멀티스레드 패킷 처리 엔진 |

---

## 2. 5대 위협 카테고리별 룰셋 매핑 (Rule Mapping Matrix)

### 2.1 정찰 및 스캔 탐지 (Reconnaissance & Discovery)
* **MITRE ATT&CK**: `T1046` (Network Service Discovery), `T1595` (Active Scanning)
* **Suricata Rules**: [`suricata/rules/9000-network-recon.rules`](file:///C:/Users/user/Documents/ChatGPT/Suricata-Snort-SOC-Lab/suricata/rules/9000-network-recon.rules)
  * `9000001`: Nmap Stealth NULL Scan (`flags:0`)
  * `9000002`: Nmap Stealth XMAS Scan (`flags:FPU`)
  * `9000003`: Nmap Stealth FIN Scan (`flags:F`)
  * `9000010`: Nikto 웹 취약점 스캐너 식별 (`http.user_agent; content:"Nikto"`)
* **Snort Rules**: [`snort/rules/9100-local.rules`](file:///C:/Users/user/Documents/ChatGPT/Suricata-Snort-SOC-Lab/snort/rules/9100-local.rules)
  * `9100020`: Nmap Stealth NULL Scan
  * `9100021`: Nmap Stealth XMAS Scan

### 2.2 웹 애플리케이션 공격 (Web Exploitation)
* **MITRE ATT&CK**: `T1190` (Exploit Public-Facing Application), `T1083` (File and Directory Discovery)
* **Suricata Rules**: [`suricata/rules/9010-web-attacks.rules`](file:///C:/Users/user/Documents/ChatGPT/Suricata-Snort-SOC-Lab/suricata/rules/9010-web-attacks.rules)
  * `9010001`: SQL Injection UNION SELECT 탐지 (`http.uri; content:"union"; content:"select"`)
  * `9010021`: LFI 민감 파일(`/etc/passwd`) 접근 탐지
  * `9010040`: Apache Log4j RCE JNDI Lookup (`http.header; pcre:"/\$\{jndi:(ldap|rmi|dns):\/\//i"`)
* **Snort Rules**: [`snort/rules/9100-local.rules`](file:///C:/Users/user/Documents/ChatGPT/Suricata-Snort-SOC-Lab/snort/rules/9100-local.rules)
  * `9100010`: Web SQL Injection UNION SELECT
  * `9100013`: Apache Log4j JNDI RCE Exploit

### 2.3 무차별 대입 인증 공격 (Credential Access)
* **MITRE ATT&CK**: `T1110` (Brute Force), `T1110.001` (Password Guessing)
* **Suricata Rules**: [`suricata/rules/9020-auth-bruteforce.rules`](file:///C:/Users/user/Documents/ChatGPT/Suricata-Snort-SOC-Lab/suricata/rules/9020-auth-bruteforce.rules)
  * `9020001`: SSH 고빈도 SYN 연결 임계치 초과 (`threshold:type both, count 5, seconds 30`)
  * `9020010`: 웹 로그인 폼 POST 요청 폭증 탐지 (`/login`, `count 10, seconds 60`)

### 2.4 C2 관련 네트워크 지표 (실행·침해 미확정)

* **Suricata source**: [9030-malware-c2.rules](../../suricata/rules/9030-malware-c2.rules). `9030001/r2`는 Lab 도메인을 포함한 장문 DNS 질의, `9030002/r2`는 긴 첫 DNS label 패턴이다. DNS 터널링·Base64 디코딩·실제 유출을 증명하지 않는다. `9030011/r2`는 외부4444 방향, `9030020/r2`는 HTTP URI/header, `9030025/r1`·`9030026/r1`은 TLS SNI/인증서 문자열 조건이다.
* **같은 목적의 문자열 규칙**: Suricata `9030010/r3` ↔ [Snort `9100030/r3`](../../snort/rules/9100-local.rules). 내부 TCP 연결 시작자가 외부 목적 포트 `4444:9999`로 보내는 established `to_server` 흐름에서 `/bin/sh` 문자열을 관측한다. 연결 역할은 PCAP의 SYN/SYNACK로 확인하며, HOME_NET 주소만으로 확정하지 않는다.
* 두 r3의 설명은 `Outbound TCP /bin/sh String Indicator (Execution Unconfirmed)`다. 문자열은 셸 프로세스 실행·대화형 세션·제어권 획득·침해 성공의 증거가 아니다. Snort 소스에 DNS 대응 SID `9100035`는 없으며 엔진 간 전체 등가성을 주장하지 않는다.
* **방향 대조**: 정상/표식 및 내부/외부 연결 시작 방향을 같은 PCAP으로 offline 비교한다. 이전 r2의 `from_server`와 새 r3의 결과는 별도 보존하고, 대상 SID 수와 다른 경보 수를 구분한다. 합성 PCAP 결과를 실제 트래픽이나 운영 배포의 증거로 승격하지 않는다. 실제 결과는 해당 실행 증거에서만 판정한다.
* **분석 경계**: 규칙의 ATT&CK metadata는 원천 참고이며 현재 사건의 공식 행위 매핑이 아니다. Wazuh `100104`의 조사 우선순위도 조치 승인을 뜻하지 않는다. [조사 플레이북04](../../playbooks/04_malware_c2_investigation.md)에서 시각·신원·패킷·host 근거와 별도 조치 승인을 대조한다.

---

## 3. Suricata vs Snort 문법 비교 요약

| 기능 | Suricata 8.0.6 문법 | Snort 3.12.2.0 문법 |
|---|---|---|
| **HTTP URI 검사** | `http.uri; content:"/admin";` | `http_uri; content:"/admin";` |
| **HTTP 헤더 검사** | `http.header; content:"User-Agent";` | `http_header; content:"User-Agent";` |
| **정규표현식 매칭** | `pcre:"/\$\{jndi:/i";` | `pcre:"/\$\{jndi:/i";` |
| **임계치(Threshold)**| `threshold:type both, track by_src, count 5, seconds 10;` | `detection_filter:track by_src, count 5, seconds 10;` |
| **메타데이터 태깅** | `metadata:attack_technique T1190, severity High;` | `metadata:service http;` |
