# EV-ANALYSIS-002 — 출처·게이트·PCAP 결함 수정과 재계획 검증

| 필드 | 값 |
|---|---|
| Evidence ID | EV-ANALYSIS-002 |
| Requirement | AGENTS.md 9/17/18/23/28; 사용자 요청: 합성·실측 구분, 잘못된 PASS, PCAP 무결성·카빙 수정 및 목적에 맞춘 재계획 |
| Design | 승인 Hyper-V·무IP 센서·고정 버전 유지; docs/ai/ADR-001~004 유지 |
| Implementation Phase | 기존 Phase 0~30의 증거/앱 검증을 보완하는 코드 수정. 새 배포 단계가 아님 |
| Test | 전체 pytest 회귀, PCAP 해시 대조, Node 인라인 JS 구문·KPI 동작 검사, 기본 master gate 검토 |
| Scenario | 합성 오염·변조 해시·무일치/정확/역방향5tuple·거짓 PASS·출처별 상관분석·UNKNOWN UI |
| Timestamp | 검토일 2026-11-23 Asia/Seoul. 기계 수집 시각은 pcap-integrity.json의 observed_at 참조 |
| Component | Python 앱/파서/시뮬레이터/게이트 검사기, JS 템플릿, 문서 |
| Expected | 합성·미확인 자료가 실측 PASS를 만들지 않고, 검증된 실제 일치 패킷만 반환 |
| Actual | 302 passed / 1 skipped / 1 warning; PCAP 6/6 manifest 일치(SYNTHETIC); master runtime BLOCKED(exit 2) |
| Result | PASS — 코드 회귀·정적/오프라인 검증 범위에 한정 |
| PCAP | pcaps/metadata/pcap_manifest.json, pcap-integrity.json; 전부 오프라인 합성 |
| Rule | 기존 정규 규칙 유지. 실제 suricata -T/snort -T 및 탐지 성공 NOT VERIFIED |
| Incident | 해당 없음 — 실제 사고/공격을 수행하지 않음 |
| ATT&CK | 해당 없음 — 코드 검증 기록을 공격 기법으로 매핑하지 않음 |
| Git Commit | 기반 HEAD 3db8b8af434e824f664f72f4a31957a8afa9f00d + 미커밋 변경. 신규 커밋 없음 |

## Phase Result

Phase: 선행 결함 수정·목적에 맞춘 실행 계획안
Status: PASS — 코드 회귀·문서 제안 범위

### Completed

- SYNTHETIC/RUNTIME/UNKNOWN 출처·원본 경로, 격리 합성 로그, 기본 제외/명시 opt-in, 출처별 상관분석 분리.
- 고정 운영 상태·가짜 카운터 제거, 시나리오 보고서/CTI의 합성 표시, 격리 감사 기록의 DRY_RUN 표시.
- 실행 기록·시간·기준선·해시·선행 게이트 검토, 증거 없을 때 runtime BLOCKED, 합성 데모의 simulation/runtime 구분.
- PCAP hash/형식 검증·변조 거부·실제 tuple 필터·파생 바이트 다운로드·자동 샘플 대체 제거.
- AI for Security × Security for AI × Security Intelligence 실행 계획안 작성. DRAFT이며 기존 승인 설계를 대체하지 않음.

### Runtime Values

- 로컬 Python 3.13.14, Node v24.18.0.
- 기존 requirements.txt의 누락된 개발 의존성 cryptography를 .venv에 설치함. 핵심 IDS/SIEM/모델 버전은 변경하지 않음.
- 실제 VM·인터페이스·미러링·IDS·Wazuh 경로는 NOT VERIFIED. 로컬 Ollama health 시험은 offline으로 skip.

### Tests

```powershell
$env:LLM_PROVIDER='mock'
$env:AEGIS_ALERT_DRY_RUN='true'
.\.venv\Scripts\python.exe -B -m pytest tests/ -q -p no:cacheprovider
```

- 결과: 302 passed, 1 skipped, 1 warning in 33.32s. 원문: regression-tests.txt.
- skip: 실제 로컬 Ollama health 확인 불가. warning: 기존 Starlette/httpx deprecation. 모델 추론 품질 검증은 수행하지 않음.
- 인라인 script 2개를 Node로 구문 분석하고 실제 updateKpiDisplay를 stub DOM에서 실행: 0건 보존·미측정 KPI NOT VERIFIED·PCAP 실패시 샘플 fallback 제거 확인.
- 기본 master gate 실제 실행: offline-gate-review.json, exit 2/BLOCKED. 정적 정책·문서 구조 성공은 runtime 성공과 분리됨.

### Evidence

- [regression-tests.txt](regression-tests.txt): 전체 코드 회귀 출력.
- [offline-gate-review.json](offline-gate-review.json): 기본 registry 누락 상태와 정적 검사 범위.
- [pcap-integrity.json](pcap-integrity.json): 실제 파일·manifest SHA-256 대조. provenance=SYNTHETIC.
- 새 테스트: tests/test_data_provenance.py, test_dashboard_provenance.py, test_evidence_gates.py, test_pcap_integrity_regression.py 및 기존 관련 회귀.

### Issues

- SOURCE-OF-TRUTH CONFLICT와 승인 Hyper-V runtime 증거 부재는 해소되지 않음. 해당 인프라/통합 게이트는 BLOCKED.
- Docker IDS/legacy 배포 경로·Wazuh 바인딩·자격증명 정리는 새 계획의 후속 작업이며 이번에 실행·배포하지 않음.
- 실제 사건을 받는 보고서·실제 외부 TI·AI Gateway/DLP 구현과 모델 평가·도구 세션 격리는 후속 백로그. 현재 시나리오 보고서는 합성 템플릿.
- 카빙은 classic Ethernet PCAP/16MiB, 프로세스 캐시32개/32MiB 범위. 재시작 후 파생 URL은404 가능.
- 과거 마커 없는 혼합 로그를 진짜/가짜로 자동 복구할 수 없음. UNKNOWN으로 보존하고 수집 이력을 재확인해야 함.

### Changes

네트워크·서비스·VM·방화벽 변경 없음. 실제 공격·외부 알림 발송 없음. 기존 dirty app/template/remote 파일·사용자 파일은 보존함. runtime 원문과 역사 로그를 삭제·재작성하지 않음.

### Git

Branch: main
Commit: 신규 커밋 없음
SHA: 기반 3db8b8af434e824f664f72f4a31957a8afa9f00d, 작업 결과는 미커밋 diff

### Gate

Gate: 코드 회귀/PCAP 오프라인 무결성 검증
Result: PASS

Gate: 승인 프로파일의 GATE-NET-01 / GATE-E2E-01 / 최종 릴리스
Result: BLOCKED — 실제 실행 증거 부재 및 기준선 충돌

### Next Phase

docs/04-deployment/AI_SECURITY_INTELLIGENCE_REPLAN_2026-11-23.md의 검토용 실행 제안에 따라 배포 진입점 정합화와 승인 Core SOC 실측을 먼저 구체화한다. 본 기록은 IMPLEMENTATION COMPLETE 선언이 아니다.
