<div align="center">

# AEGIS SOC
### 탐지는 실시간으로. 차단은 결정론적으로.

**실제 인터넷 운영 서버(Azure Highpass) · 격리 클라우드 허니팟 · 커널 EDL 무인 차단 · 제한적 리눅스 방화벽 CLI · Wazuh SIEM · AI 보안 게이트웨이 · CTEM 자가 보안 감사 통합 관제 플랫폼**

<p>
  <a href="docs/portfolio/Aegis_SOC_보안관제_실운영_포트폴리오_김범희.pdf"><img src="https://img.shields.io/badge/Portfolio_PDF-28_Pages-2563EB?style=for-the-badge&logo=adobeacrobatreader&logoColor=white" alt="Portfolio PDF" /></a>
  <img src="https://img.shields.io/badge/Azure_Live-Highpass_%2B_Honeypot-0078D4?style=for-the-badge&logo=microsoftazure&logoColor=white" alt="Azure Live" />
  <img src="https://img.shields.io/badge/CIS_Hardening-50%25_→_75%25-16A34A?style=for-the-badge" alt="CIS 75%" />
  <img src="https://img.shields.io/badge/CTEM_Audit-100%25_Covered-0F766E?style=for-the-badge" alt="CTEM 100%" />
</p>

<p>
  <img src="https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white" alt="Python" />
  <img src="https://img.shields.io/badge/FastAPI-Loopback_SOC-009688?logo=fastapi&logoColor=white" alt="FastAPI" />
  <img src="https://img.shields.io/badge/Suricata-8.0.6-E95420" alt="Suricata" />
  <img src="https://img.shields.io/badge/Snort-3.12.2.0-CC0000" alt="Snort" />
  <img src="https://img.shields.io/badge/Wazuh-4.14.7-00A9E0" alt="Wazuh" />
  <img src="https://img.shields.io/badge/ELK-8.19.20-005571" alt="ELK" />
  <img src="https://img.shields.io/badge/MITRE_ATT%26CK-19.2-B91C1C" alt="MITRE" />
</p>

<p>
  <a href="docs/portfolio/Aegis_SOC_보안관제_실운영_포트폴리오_김범희.pdf"><strong>📄 포트폴리오 PDF (28쪽)</strong></a> ·
  <a href="#-30초-핵심-요약">30초 요약</a> ·
  <a href="#-한눈에-보는-실측-성과">실측 성과</a> ·
  <a href="#-3단-분리-보안-아키텍처">아키텍처</a> ·
  <a href="#-라이브-콘솔-갤러리-midnight-war-room">화면 갤러리</a> ·
  <a href="#-3분-원클릭-실행">빠른 실행</a>
</p>

<br />

<img src="docs/images/midnight_screens/crops/crop_overview.jpg" alt="Aegis SOC Midnight Dashboard" width="96%" />

</div>

---

## 🎯 30초 핵심 요약

**Aegis SOC**는 가짜 합성 데이터를 띄우는 데모가 아니라, **실제 인터넷에 공개된 운영 웹 서비스(`Highpass`)를 24시간 보호·관제·하드닝하기 위해 처음부터 끝까지 직접 구축한 실전형 SOC 플랫폼**입니다.

1. **선제 기만 차단 (Deception → Kernel EDL):** 격리된 Azure 허니팟(Outbound DENY)이 인터넷 스캐너를 먼저 포착해 SQLite TI(GeoIP/ASN)에 누적하고, 30초마다 실제 운영 서버의 격리 커널 테이블(`table inet aegis_edl`)에 무인 차단합니다.
2. **인간 분석가 제어 (Firewall CLI Terminal + 원클릭 버튼):** 어느 탭에서나 `` Ctrl+` ``로 열리는 하단 리눅스 스타일 방화벽 터미널(`iptables`/`nft` 화이트리스트 파서 · OS 셸 미사용)과 인라인 글래스 필 버튼으로 영구/임시 차단을 안전하게 제어합니다.
3. **관제망 격리 & SIEM 통합:** 가정/사설망의 로컬 Wazuh SIEM 포트를 외부에 열지 않고 **암호화 SSH 역방향 터널**로 Azure 운영 서버의 웹·HIDS·CIS 스캔 로그를 직결했습니다.
4. **AI 보안 & 자가 보안 감사(CTEM):** 실시간 차단은 결정론적 Fast-Path(`47.83ms`)에 맡기고 AI는 비동기 브리핑(Slow-Path)으로 분리했으며, **Prompt Canary · TLS DLP · RAG ACL · HITL 2-Key**와 **6단계 자가 보안 감사(`run-1 → run-2`)**까지 완주했습니다.

---

## 📊 한눈에 보는 실측 성과

> 모든 수치는 합성이 아닌 **2026-11 ~ 12 실측 로그 · 커널 카운터 · Wazuh DB · 회귀 테스트** 기준입니다.

| 핵심 영역 | 실측 지표 | 검증 근거 |
|---|---|---|
| **클라우드 실운영 (Highpass)** | **`HTTP 200 UP` · `7/7 Healthy` · `TLS D-89` · `146.5ms`** | Let's Encrypt HTTPS · OIDC · SPIFFE mTLS · 오탐 111건 분리 |
| **기만 센서 · SQLite TI · EDL** | **누적 `5,622+`건 · `57`개 외부 공격자 · Fast-Path `47.83ms`** | 격리 허니팟 → `table inet aegis_edl` 무인 차단 & 커널 `DROP` 실측 |
| **방화벽 CLI 터미널 & 원클릭** | **OS 셸 0건 · `manual_perm_v4` 영구 병합 · Self-DoS 0건** | `iptables -A/-D/-L` 파서 · 운영자 IP 보호 · 단위/E2E **19 passed** |
| **Wazuh SIEM & CIS 하드닝** | **Agent `ID 003 Active` · CIS SCA `50% → 75%` (+84 Pass)** | SSH 역방향 터널 · 룰 `100160~100165` 실탐지 · 서비스 무중단 경화 |
| **AI 보안 게이트웨이** | **TLS DLP `36.68~41.98ms` · Prompt Canary `403` (유출 0건)** | Base64/Hex/URL 디코딩 탐지 · RAG 사전 ACL · HITL 2-Key Fail-Closed |
| **CTEM 자가 보안 감사** | **`run-1` 리드 `3/3` 전원 해소 · 커버리지 `8/8 (100%)`** | 보호 자산 CIDR/IPv6 우회·CSWSH·TrustedHost 패치 · 오탐 1건 기각 |

---

## 🏗️ 3단 분리 보안 아키텍처

공개 서비스, 격리 허니팟, 사설 SOC 관제망을 물리·논리적으로 분리하고 **외부 포트 개방 없는 역방향 터널·단방향 Pull**로만 연결했습니다.

```mermaid
flowchart LR
    EXT["🌐 외부 인터넷\n실제 사용자 · 스캐너 · 봇"]

    subgraph AZ["☁️ Azure Cloud (japaneast · 리소스 그룹/NSG/SSH 키 완전 분리)"]
        PROD["🛡️ prod-highpass-01\nHighpass 7종 컨테이너 (HTTPS 443)\nCaddy · API · PostgreSQL · Orthanc mTLS\n커널 방화벽: table inet aegis_edl"]
        TRAP["🍯 vm-aegis-honeypot\nOutbound DENY 격리 센서\nCowrie SSH · Nginx · /mcp · Ollama"]
        TRAP -. "허니팟 탐지 IP → 30초 EDL 자동 차단" .-> PROD
    end

    subgraph SOC["🏠 로컬 사설 SOC 관제망 (외부 포트 개방 0개)"]
        SIEM["📡 soc-wazuh-manager\nWazuh 4.14.7 · Agent ID 003 Active\nRules 100160~100165 · CIS SCA 75%"]
        CONSOLE["🖥️ Aegis SOC Console (127.0.0.1:8878)\n4대 축 통합 UI · SQLite TI · 방화벽 CLI 터미널\nAI Gateway (DLP·Canary·HITL) · CTEM 감사"]
        LAB["🧪 로컬 4VM 스테이징 랩\nSuricata 8.0.6 · Snort 3 · ELK 8.19.20"]
    end

    EXT -->|"HTTPS 443"| PROD
    EXT -->|"22 / 80 / 11434"| TRAP
    PROD ==>|"암호화 SSH 역방향 터널\n(10.77.10.10:1514-1515)"| SIEM
    TRAP -. "30초 단방향 SSH Pull" .-> CONSOLE
    PROD -. "30초 단방향 SSH Pull & nft -f -" .-> CONSOLE
    SIEM --> CONSOLE
    LAB --> CONSOLE
```

---

## 🖥️ 라이브 콘솔 갤러리 (Midnight War Room)

> 모든 화면은 합성 데이터가 아닌 실제 운영 콘솔(`127.0.0.1:8878`)의 실시간 캡처입니다. (`Daylight` / `Midnight` 테마 전환 지원)

| 1. 전 탭 공용 방화벽 CLI 터미널 (`iptables -L -n -v`) | 2. Deception SOC · Watchlist (글래스 필 인라인 차단) |
|---|---|
| ![방화벽 터미널 드로어](docs/images/console_screens/11_firewall_terminal_drawer.png) | ![Deception SOC](docs/images/midnight_screens/crops/crop_deception_top.jpg) |

| 3. 경보·사건 (교차 상관분석 + 원클릭 차단) | 4. SQLite TI (국가·ASN·상위 표적) & 실시간 커널 EDL |
|---|---|
| ![경보 사건](docs/images/midnight_screens/crops/crop_alerts.jpg) | ![SQLite TI EDL](docs/images/midnight_screens/crops/crop_deception_ti.jpg) |

| 5. 조사 작업대 (GeoIP/ASN · 원본 타임라인 · 인라인 차단) | 6. 실시간 실증 원장 (`EV-LIVE-01~05 VERIFIED`) |
|---|---|
| ![조사 작업대](docs/images/midnight_screens/crops/crop_investigation.jpg) | ![실증 기록](docs/images/midnight_screens/crops/crop_evidence.jpg) |

| 7. AI for Sec · CTEM 자가 보안 감사 (`run-2` 100%) | 8. Sec for AI (Prompt Canary · TLS DLP · HITL) |
|---|---|
| ![CTEM 자가 감사](docs/images/midnight_screens/crops/crop_ctem.jpg) | ![Sec for AI](docs/images/midnight_screens/crops/crop_sec_for_ai.jpg) |

---

## 📄 포트폴리오 PDF & 핵심 증적 문서

| 문서 | 설명 | 링크 |
|---|---|---|
| **전체 포트폴리오 PDF (28쪽)** | 문제정의 · 3단 경계 설계 · 실운영 구축 · 방화벽 CLI · Red/Blue 리허설 · 회고 | [Aegis_SOC_보안관제_실운영_포트폴리오_김범희.pdf](docs/portfolio/Aegis_SOC_보안관제_실운영_포트폴리오_김범희.pdf) |
| **Red/Blue 라이브 리허설 보고서** | Wazuh `100161/100162` 실탐지, `nftables` `DROP_PKTS=2`, CIS `50%→75%` 증적 | [RED_BLUE_LIVE_REHEARSAL_2026-12-02.md](docs/06-operations/RED_BLUE_LIVE_REHEARSAL_2026-12-02.md) |
| **전체 개발·검증 이력** | 4VM 랩부터 Azure 실운영·CTEM 자가 감사까지의 전체 변경 기록 | [docs/CHANGELOG.md](docs/CHANGELOG.md) |

---

## 🚀 3분 원클릭 실행

### 1) 로컬 데모 콘솔 체험 (4VM · Docker 없이 Python만으로 즉시 실행)
```bash
pip install -r requirements.txt
python scripts/run_demo_console.py
```
브라우저에서 **`http://127.0.0.1:8878/`** 접속 후 우측 하단 **`>_ 방화벽 터미널 (iptables)`** 또는 `` Ctrl+` ``로 CLI 터미널을 바로 체험할 수 있습니다.

### 2) 실운영 4대 파이프라인 일괄 제어 (Windows PowerShell)
```powershell
# 상태 점검 (콘솔 · 역방향 터널 · Highpass 수집 · 허니팟 EDL 동기화)
.\scripts\aegis_ops.ps1 status

# 4대 파이프라인 일괄 기동 / 중지 / Webhook 알림 테스트
.\scripts\aegis_ops.ps1 start
.\scripts\aegis_ops.ps1 test-alert
.\scripts\aegis_ops.ps1 stop
```

### 3) 핵심 보안·방화벽 회귀 테스트 실행
```bash
pytest tests/test_firewall_cli.py tests/test_edl_firewall_sync.py tests/test_live_alerter.py tests/test_security_audit_remediations.py -q
```

---

<details>
<summary><strong>🔧 핵심 트러블슈팅 & 아키텍처 의사결정 5선 (펼쳐보기)</strong></summary>

1. **로컬 LLM 지연·환각 한계 → Fast-Path / Slow-Path 분리:** Zero-FP 기만 경보(`100141–100143`)는 결정론적 엔진이 `47.83ms` 만에 커널 TTL 차단하고, LLM 브리핑은 비동기 워커 큐(오프라인 Fallback 포함)로 분리했습니다.
2. **웹 터미널 Command Injection & Self-DoS 원천 방지:** OS 셸을 열지 않고 `shlex` 기반 화이트리스트 파서 + `nft -c -f -` 사전 검증 + 운영자 IP/내부망/광역 CIDR 차단 거절 가드레일을 구현했습니다.
3. **자가 보안 감사(`run-1 → run-2`)로 P0 보호 자산 우회 패치:** `is_protected_asset()`의 문자열 비교를 `ipaddress` 정규화·포함(`overlaps`) 검사로 교체(`255ef4a`)하고, 도달 불가능한 오탐 1건은 독립 검증으로 기각해 증거 규율을 지켰습니다.
4. **Wazuh 4.14.7 정적 예약 필드(`status`) 충돌 해결:** `highpass_prod_rules.xml`의 `<field name="status">` 충돌을 `<match>"status":4/5</match>`로 교정해 `wazuh-analysisd` 무오류 기동 및 `100161/100162` 실시간 탐지를 검증했습니다.
5. **운영자 IP 노이즈 분리(FP 튜닝):** 초기 Highpass 점검 시 본인 운영자 IP의 4xx 111건이 외부 위협으로 합산되던 문제를 `operator_ips` 분리 필터로 해결해 실제 외부 공격만 선명하게 관제하도록 개선했습니다.

</details>

<details>
<summary><strong>📁 저장소 구조 한눈에 보기 (펼쳐보기)</strong></summary>

| 경로 | 역할 |
|---|---|
| `analyzer/firewall_cli.py` · `edl_firewall_sync.py` | 제한적 리눅스 방화벽 CLI 파서, 영구/임시 정책 원장, `table inet aegis_edl` 원자적 동기화 |
| `analyzer/deception_containment.py` · `deception_pipeline.py` · `honeypot_ti_store.py` | Zero-FP 기만 자동 차단(Fast-Path), 비동기 AI 브리핑(Slow-Path), SQLite TI(GeoIP/ASN) |
| `analyzer/highpass_telemetry.py` · `public_alerts.py` · `live_alerter.py` | Highpass SRE·FP 튜닝 수집, 공개 자산 교차 사건 상관분석, SSRF 차단 Webhook 알림 |
| `analyzer/ai/gateway/` · `policy/` · `approvals/` | TLS 1.3 AI 보안 게이트웨이(JWT·DLP·RAG ACL·Prompt Canary·HITL 2-Key), 보호 자산 가드 |
| `dashboard/app.py` · `service_boundary.py` · `static/` · `templates/` | FastAPI 루프백 SOC 콘솔, `SafeWriteBoundary`, Midnight/Daylight UI, 하단 방화벽 터미널 |
| `scripts/aegis_ops.ps1` · `run_highpass_wazuh_tunnel.py` · `generate_aegis_portfolio_pdf.py` | 4대 파이프라인 원클릭 런처, 암호화 Wazuh 역방향 터널, 28쪽 포트폴리오 PDF 생성기 |
| `infrastructure/hardening/cis_ubuntu24_highpass.sh` · `wazuh/rules/` | 무중단 CIS Ubuntu 24.04 하드닝 스크립트 및 Highpass·기만 커스텀 Wazuh 룰셋 |
| `docs/portfolio/` · `docs/images/midnight_screens/` · `docs/06-operations/` | 28쪽 포트폴리오 PDF, Midnight 콘솔 스크린샷, Red/Blue 리허설 증적 문서 |

</details>
