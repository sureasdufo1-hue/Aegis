# Aegis SOC Detection & Monitoring Lab

> **4VM 실측 기반 Dual-IDS(Suricata 8 · Snort 3) · Wazuh 4.14.7 · ELK 8.19.20 · 자율 기만 방어(Fast/Slow-Path) · AI 보안 게이트웨이(DLP · Prompt Canary · HITL) · CTEM 자가 보안 감사 통합 SOC 플랫폼**

![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-Loopback%20SOC-009688?logo=fastapi&logoColor=white)
![Suricata](https://img.shields.io/badge/Suricata-8.0.6-E95420)
![Snort](https://img.shields.io/badge/Snort-3.12.2.0-CC0000)
![Wazuh](https://img.shields.io/badge/Wazuh-4.14.7-00A9E0)
![ELK](https://img.shields.io/badge/ELK-8.19.20-005571)
![MITRE](https://img.shields.io/badge/MITRE%20ATT%26CK-19.2-B91C1C)

---

## 1. 프로젝트 개요

**Aegis SOC Lab**은 단순한 탐지 규칙 모음이나 합성 데모 대시보드가 아니라, **실제 4-VM 격리 네트워크(`soc-attacker` → `soc-gateway` → `soc-sensor` / `soc-victim`)에서 발생한 패킷·호스트 로그를 수집하고, 탐지 → 자율 기만 차단 → AI 보안 검증 → CTEM 자가 보안 감사 → 3-State 증거 보고서까지 하나의 파이프라인으로 연결한 엔드투엔드 SOC 플랫폼**입니다.

### 핵심 설계 원칙
- **No Unverified Claims (`NOT VERIFIED` 정직 표기):** 실측 근거(SHA-256 원문, PCAP, Wazuh 문서 ID)가 없는 추정은 확정으로 표시하지 않습니다.
- **Deterministic First, AI Second:** 실시간 차단·정책 검증은 밀리초 단위 결정론적 엔진(Fast-Path)이 맡고, 로컬 LLM(Qwen2.5 7B)은 비동기 브리핑(Slow-Path)으로 분리해 AI 지연·환각이 방어를 망치지 않도록 설계했습니다.
- **Fail-Closed Defense-in-Depth:** 보호 자산 화이트리스트, `SafeWriteBoundary`, `TrustedHostMiddleware`, 사전 RAG ACL, 단일 사용 HITL 서명 등 모든 보안 경계를 기본 거부(Fail-Closed)로 구현했습니다.

---

## 2. 전체 아키텍처

```mermaid
flowchart LR
    subgraph LAB["4VM 격리 네트워크 (VMware Workstation)"]
        ATK["soc-attacker\n10.77.20.20"] --> GW["soc-gateway\nnftables (aegis_deception)"]
        GW --> VIC["soc-victim\n10.77.30.20\nWeb + Decoy + TCP 3000 Honey-Port"]
        GW -. "Mirror" .-> SEN["soc-sensor\nSuricata 8.0.6 / Snort 3"]
    end

    subgraph SIEM["SIEM & Log Pipeline (Docker)"]
        SEN --> WAZ["Wazuh 4.14.7\nManager + Indexer"]
        VIC --> WAZ
        WAZ --> ELK["ELK 8.19.20\nLogstash → ES → Kibana"]
    end

    subgraph CORE["Aegis SOC Core & AI Security"]
        WAZ --> FP["Fast-Path Containment\n(47.83ms nftables TTL Auto-Block)"]
        FP --> GW
        FP -. "Async Queue" .-> SP["Slow-Path AI Briefing\n(Qwen2.5 7B / Deterministic Fallback)"]
        GWAPI["AI Security Gateway (TLS 1.3)\nJWT · DLP · RAG ACL · Prompt Canary · HITL 2-Key"] --> WAZ
    end

    subgraph CONSOLE["Aegis SOC Console (127.0.0.1:8878)"]
        UI["VisionOS Sky Glass Dashboard\n관제 · 조사 작업대 · 자산 통합"]
        CTEM["Security Intelligence (CTEM)\nsecurity-audit run-1→run-2 · 3-State HTML/MD Report"]
    end

    WAZ --> UI
    ELK --> UI
    SP --> UI
    GWAPI --> UI
    CTEM --> UI
```

---

## 2.5 주요 화면 미리보기 (VisionOS Sky Glass SOC Console)

| 통합 관제 대시보드 (기만 함정 · AI 카나리아 · 실시간 차트) | 보안 인텔리전스 메인 (CTEM `run-1 → run-2` · 커버리지 원장) |
|---|---|
| ![통합 관제 대시보드](docs/images/01_soc_dashboard_overview.png) | ![CTEM 보안 인텔리전스](docs/images/02_ctem_security_intelligence.png) |

| `security-audit` 3-State 공식 HTML 보고서 | Wazuh · ELK 실시간 수집 로그 조회 |
|---|---|
| ![3-State 공식 HTML 보고서](docs/images/03_security_audit_3state_report.png) | ![수집 로그 조회](docs/images/04_soc_collection_logs.png) |

---

## 3. 핵심 구현 성과 (실측 검증 기반)

| 영역 | 구현 내용 | 실측 검증 결과 |
|---|---|---|
| **① Dual-IDS + SIEM + ELK** | Suricata 8.0.6 실시간 탐지 + Snort 3.12.2.0 오프라인 교차 검증 + Wazuh 4.14.7 + ELK 8.19.20 파이프라인 | 4VM 실측 패킷·PCAP·EVE·Wazuh 문서 SHA-256 대조, Kibana 자동 갱신 및 조사 업무 연결 완료 |
| **② 자율 기만 방어 (Fast/Slow-Path)** | Gingerbread 미끼 파일 + Synthetic Honey-Token + **비웹 TCP 3000 Fake SSH Honey-Port** (`SID 9031001–9031005`, `Wazuh 100140–100143`) | **Fast-Path `47.83ms`** 격리 테이블(`inet aegis_deception`) `nftables` 커널 TTL 자동 차단 및 15초 후 자동 복구(`200 OK`) 실측 + Slow-Path 비동기 AI 브리핑 |
| **③ AI 보안 게이트웨이 & Prompt Canary** | TLS 1.3 프롬프트 검사, PII 마스킹/Secret 차단, JWT→RAG 사전 ACL, Base64/Hex/URL 디코딩 **Prompt Canary 유출 탐지**, HITL 2-Key 서명 승인 | `/v1/prompt/inspect` `36.68~41.98ms (<50ms)`, Base64 카나리아 유출 **`403 AI_DECEPTION_CANARY_LEAK` (원문 유출 0건)**, 자가 승인 `403` / 재사용 `409` |
| **④ CTEM 자가 보안 감사 & 3-State 보고서** | Cloudflare `security-audit` 6단계 정식 감사 수행(`run-1`), 취약점 패치 및 회귀 테스트(`run-2`), **보안 인텔리전스 메인 허브 & HTML/Markdown 보고서** 통합 | `run-1` 리드 **3건 전원 패치·해소**(보호 자산 CIDR/IPv6 우회, WebSocket CSWSH, TrustedHost 누락), 8/8 커버리지 원장 `100% covered`, 오탐 1건 독립 검증 기각(`rejected`) |
| **⑤ 실전 클라우드 운영 (Highpass) · 허니팟 EDL 선제 차단 · CIS 하드닝** | Azure 분리 VM에 **Highpass 풀스택(`HTTPS/Caddy + API + PostgreSQL + Orthanc mTLS + OHIF`)** 및 **격리 허니팟(`Cowrie + Web/MCP/Ollama`, Outbound DENY)** 배포 → SQLite TI(GeoIP/ASN) → `table inet aegis_edl` 커널 무인 차단 + 암호화 SSH 역방향 터널 Wazuh SIEM 연동 + 원클릭 런처(`scripts/aegis_ops.ps1`) & Webhook 알림 | 실제 외부 공격자 **8개 IP 자동 선제 차단 & 커널 패킷 드롭 실측(`DROP_PKTS=2`)**, L7 탐침/인젝션 **Wazuh `100161`·`100162` 실시간 탐지**, 무중단 CIS 하드닝으로 **Wazuh SCA `50% → 75%` (+84 Pass)** 달성 ([리허설 증적](docs/06-operations/RED_BLUE_LIVE_REHEARSAL_2026-12-02.md)) |

---

## 4. 3분 원클릭 로컬 데모 실행

4VM이나 Docker, 별도 개인 설정 파일 없이도 **로컬 Python 환경만으로 SOC 콘솔과 CTEM 자가 보안 감사(`run-1 → run-2`)·3-State 보고서를 바로 체험**할 수 있습니다.

```bash
# 1. 의존성 설치
pip install -r requirements.txt

# 2. 원클릭 로컬 데모 콘솔 실행 (읽기 전용 · 127.0.0.1:8878)
python scripts/run_demo_console.py
```

브라우저에서 **`http://127.0.0.1:8878/`** 접속 후 다음 화면을 바로 확인할 수 있습니다:
- **대시보드:** VisionOS Sky Glass 테마(Midnight 다크 전환 지원), 실측 차트, 기만 방어·AI 카나리아 현황
- **인텔리전스 (CTEM 메인):** `run-1 → run-2` 자가 보안 감사 개선 비교(3건 해소), 3-State 판정 Trace 드로어, 커버리지 원장, **HTML / Markdown 공식 보고서** 즉시 열람
- **회귀 테스트 실행:**
  ```bash
  pytest tests/test_security_audit_remediations.py tests/test_security_audit_console.py tests/test_deception_containment.py -v
  ```

---

## 5. 핵심 트러블슈팅 & 아키텍처 의사결정 하이라이트

보안 시스템을 직접 구축하고 운영·감사하면서 마주친 실전 문제와 해결 과정입니다.

1. **로컬 LLM(Qwen2.5 7B · 8K)의 지연·환각 한계 → Fast-Path / Slow-Path 분리 설계**
   - AI 분석을 차단 경로에 직접 넣으면 수 초의 지연과 환각 리스크가 발생합니다.
   - Zero-FP 기만 경보(`100141`–`100143`)는 결정론적 Fast-Path(`analyzer/deception_containment.py`)가 **`47.83ms`** 만에 커널 TTL `nftables` 차단을 완료하고, AI 브리핑은 백그라운드 워커 큐(`analyzer/deception_pipeline.py`)가 비동기 처리(오프라인 시 결정론적 Fallback)하도록 분리했습니다.
2. **Wazuh JSON 동적 필드 상관 오류 (`<same_source_ip />` 미작동)**
   - 커스텀 JSON 경보의 `src_ip` 빈도 상관 규칙(`100142`)이 `<same_source_ip />` 태그에서 동작하지 않는 원인을 분석해 Wazuh 동적 필드 매칭 문법인 `<same_field>src_ip</same_field>`로 교정하고 4VM 실측으로 검증했습니다.
3. **자가 보안 감사(`run-1 → run-2`)를 통한 P0 보호 자산 우회 발견 및 오탐 기각**
   - `PolicyValidator`가 허용하는 CIDR 입력(`/32`, `/24`, `/128`)과 비정규 IPv6(`0::1`)가 `is_protected_asset()`의 문자열 비교를 우회하는 결함을 자가 감사에서 발견해 정규화된 `ipaddress` 객체·포함 검사로 패치했습니다(`commit 255ef4a`).
   - 동시에 HTML 템플릿 XSS 후보는 독립 검증 에이전트가 도달 불가능(`503`) 및 실측 경로 `html.escape()` 적용을 입증해 오탐(`rejected`)으로 기각함으로써 **오탐을 부풀리지 않는 감사 규율**을 구현했습니다.
4. **수집 로그 조회 409 락 충돌(`COLLECTION_LOG_READ_BUSY`) 해소**
   - 프론트엔드 위젯들이 `/api/console/collection-logs`를 동시에 중복 호출해 논블로킹 락 충돌이 발생하던 문제를 단일 상태 동기화 구조로 정리했습니다(`commit 4ad1896`).

---

## 6. 저장소 구조

| 경로 | 역할 |
|---|---|
| `analyzer/deception_containment.py` · `deception_pipeline.py` | Zero-FP 기만 경보 기반 `nftables` TTL 자율 차단(Fast-Path) & 비동기 AI 브리핑(Slow-Path) |
| `analyzer/honeypot_ti_store.py` · `edl_firewall_sync.py` · `highpass_telemetry.py` · `public_alerts.py` · `live_alerter.py` | SQLite TI(GeoIP/ASN), 원자적 `nftables` EDL 동기화, Highpass 운영 SRE/FP 튜닝, 교차 사건 상관분석, SSRF 차단 Webhook 알림 |
| `scripts/aegis_ops.ps1` · `run_highpass_wazuh_tunnel.py` · `infrastructure/hardening/cis_ubuntu24_highpass.sh` | 4대 실시간 파이프라인 원클릭 런처, 암호화 Wazuh 역방향 터널, 무중단 CIS Ubuntu 24.04 하드닝 스크립트 |
| `wazuh/rules/highpass_prod_rules.xml` · `docs/06-operations/RED_BLUE_LIVE_REHEARSAL_2026-12-02.md` | Highpass 운영 전용 Wazuh 커스텀 룰(`100160–100165`) 및 Red/Blue 라이브 방어 리허설 실측 증적 보고서 |
| `analyzer/ai/gateway/` · `deception_canary.py` · `sensitive_inspection.py` | TLS 1.3 AI 보안 게이트웨이 (HS256 JWT, DLP/PII 마스킹, 사전 RAG ACL, Prompt Canary, HITL 2-Key) |
| `analyzer/ai/policy/` · `approvals/` · `actions/` | P0 보호 자산 화이트리스트, 결정론적 정책 검증기, 이중 통제 승인 저장소 |
| `dashboard/app.py` · `service_boundary.py` · `security_audit_reader.py` | FastAPI 루프백 SOC 콘솔, `SafeWriteBoundary`, `TrustedHostMiddleware`, CTEM 감사 로더·보고서 렌더러 |
| `dashboard/static/` · `dashboard/templates/console.html` | VisionOS Sky Glass UI, CTEM 인텔리전스 허브 (`innerHTML`/`eval` 0건, 엄격 CSP) |
| `suricata/` · `snort/` · `wazuh/` | Suricata 8 / Snort 3 / Wazuh 4.14.7 탐지·기만 규칙 및 Docker Compose |
| `scripts/run_demo_console.py` · `run_soc_console.py` · `run_ai_gateway.py` | 원클릭 데모 런처 및 표준 호스트 운영 런처 |
| `docs/02-architecture/` · `docs/03-design/` · `docs/CHANGELOG.md` | ADR, LLD 설계 문서 및 전체 실행·검증 이력([CHANGELOG.md](docs/CHANGELOG.md)) |
| `tests/` | 320+ 자동화 회귀 테스트 (`test_security_audit_*`, `test_deception_*`, `test_gateway_*` 등) |

---

## 7. 기술 스택 기준

| 계층 | 구성 |
|---|---|
| 가상화 / 컨테이너 | VMware Workstation Pro (4VM) · Docker Desktop (WSL2) |
| 네트워크 / 호스트 탐지 | Suricata 8.0.6 · Snort 3.12.2.0 (libDAQ 3.0.27) · Wazuh 4.14.7 |
| 로그 수집 / 시각화 | Elasticsearch · Logstash · Kibana 8.19.20 · Aegis SOC Console (FastAPI) |
| AI / 보안 감사 | Qwen2.5 7B Q4_K_M (Ollama 0.33.3) · MITRE ATT&CK 19.2 · `security-audit` 3-State CTEM |

> 전체 일자별 상세 실행·검증 이력은 [docs/CHANGELOG.md](docs/CHANGELOG.md)에서, 면접 발표자료는 [Aegis_SOC_Portfolio_Deck.pptx](docs/portfolio/Aegis_SOC_Portfolio_Deck.pptx), 3-State 공식 감사 보고서는 [Aegis_SOC_Security_Audit_Report_run-2.pdf](docs/portfolio/Aegis_SOC_Security_Audit_Report_run-2.pdf), 웹 포트폴리오는 [docs/index.html](docs/index.html)에서 확인할 수 있습니다.
