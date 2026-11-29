# 비인증 관측의 원천 기반 브리핑·실행 구간·Snort 참고 연결

2026-11-29 KST. [EV-INTEL-033](../../evidence/EV-INTEL-033/metadata.md)의 실행 기록이다([공개 요약](../../evidence/EV-INTEL-033/summary.json)·[소스 해시](../../evidence/EV-INTEL-033/source-hashes.json)). 승인 VMware 구조와 Suricata8.0.6/Snort3.12.2.0/libDAQ3.0.27/Wazuh4.14.7, Qwen2.5 7B-Instruct Q4_K_M/Ollama0.33.3/8192 문맥을 유지했다. 새 실제 모델 출력은 저장 전 거부됐으며 **생성 품질·15초 SLA는 FAIL**이다. 회귀·보존·화면 연결 결과와 구분한다.

## 구현과 기존 계약 보존

- 새 비인증 명시 GENERATE에만 `OBS_SOURCE_GROUNDING_V1`을 적용한다. 원천 필드로 만든 요약 S1과 미확인 U번호를 모델 wire에서 선택하고 앱이 원천 문장으로 해석한다. **요약은 서버가 정리한 사실이고 두 질문·이유만 모델이 작성한다.** 고정 질문이나 수정 문장을 모델 원문으로 대체하지 않는다.
- 서명의 HTTP/C2/SQL 단어를 행위 증거로 바꾸지 않는다. 주소의 필드 역할·등록 후보·Manager/원천 시각·과거/수집 시점 참고를 구분하고 읽기 전용 질문을 검사한다. [이전 의미 품질 FAIL](../../evidence/EV-INTEL-032/metadata.md)은 보존한다.
- 순수 prepare의 기본 경로와 기존 SYSTEM/AUTH_SYSTEM/VERSION, 인증 입력 지문은 유지한다. 새 캐시는 canonical draft SHA와 정책 marker가 일치할 때만 같은 모드로 재구성한다. 생성 전 거부는 기존 head/초안/검토를 보존하고 실제 생성 실패는 FAILED head로 남긴다.
- 검토된 질문·저장 답변에서 개선 후보를 만드는 consumer도 검증된 초안의 같은 정책으로 prepare한다. 입력/참조/검토/질문/답변/플레이북 핀 검사를 해제하지 않았다.
- native 숫자6항목과 요청·응답/별도 신원 확인 구간을 분리한다. 누락은 null이며 0으로 만들지 않는다. metadata AVAILABLE은 품질·성능 인수가 아니다.
- Windows 검토 저장기의 긴 목적 파일명에서 파생한 임시명이 경로 한도를 넘는 결함을 `.ai-review-<uuid>.tmp`로 수정했다. 같은 디렉터리의 exclusive 생성·파일 신원·잠금·fsync·원자 교체·실패 보존은 유지한다.

## 검사 결과와 이전 실패

private 실행 폴더는 `runtime/ai-briefing-grounding-performance-2026-11-29`다. 아래 회차는 서로 중복되므로 합산하지 않는다.

| 범위 | 관측 결과 |
|---|---|
| 첫 전체 묶음 `pytest-bundle-01.xml` | 447 PASS / 16 FAIL 보존. 11건은 실제 consumer 정책 불일치, 5건은 Snort 주석 시험 fixture 불일치였다. 후자는 제품 주석 결함으로 집계하지 않는다. |
| feedback 영향 검사 `narrow02-feedback.xml` | 37 PASS. 새 초안 정책·개선 후보 결속과 잘못된 marker의 거부를 포함한다. |
| 분리 소스05 | Windows 검토 임시경로와 누락된 과거 snapshot 의존성 문제를 보존했다. OS 긴 경로 설정이나 테스트 경로 축소로 제품 결함을 숨기지 않았다. |
| 검토 저장기 `narrow06-reviewpath.xml` | 2 PASS. simulated MAX_PATH의 append/read·원자 교체 실패·원문/무관 파일 보존을 확인했다. |
| 최종 분리 소스 `pytest-staged-07.xml` | **132 PASS, 별도 subtest9 PASS, 실패0**, 17.71초. 범위 한정 회귀이며 전체 프로젝트 인수가 아니다. |

## 실제 고정 모델 요청1회 — FAIL 유지

기존 미검토 SSH SYN 빈도 관측 업무 `cca10089-ae1e-4bf5-952e-7e2be0123455` 개정2를 사용했다. 인증 실패나 공격 성공 시험이 아니다. 모델 시작·요청은 승인된 bounded 실행1회이며 자동 재시도·추가 다운로드·GPU/호스트 설정 변경은0이다.

실행은 `COMPLETED_OUTPUT_REJECTED`, 고정 사유 `OBSERVATION_AUTH_QUESTION_INVALID`로 끝났다. 이 공용 사유명은 SSH 인증 실패의 판정을 뜻하지 않는다. **새 초안·검토는 없고 새 FAILED head만 남았다.** 출력 원문은 저장하지 않았으므로 한국어 종결형·읽을 자료·확인 동사 등 어느 세부 조건이 실패했는지는 미확인이다. 당시 schema에 두 질문의 `\?$` 조건은 이미 있었다. “물음표 schema가 빠졌다”는 원인 단정은 근거가 없다.

| 실제1회 숫자 | 값 |
|---|---:|
| native 전체 | 120652.4443 ms |
| 실제 transport 요청·응답 구간 | 120786.0541 ms |
| 모델 적재 | 4316.369 ms |
| 입력 처리 | 66239.778999 ms / 1837 tokens |
| 생성 | 50076.539 ms / 273 tokens |
| 입력/생성 속도 | 약27.73 / 5.45 token/s |

원 duration은 native ns 카운터다. 위 transport 구간은 별도 신원 확인 timer가 아니며, 이 실행의 신원 확인 구간 값은 미제공이다. 전체 앱 응답시간이나 순수 추론 시간으로 재명명하지 않는다. **15초 SLA FAIL**이며 CPU 관측과 긴 입력/생성 구간은 가속 검토의 근거일 뿐 GPU 사용이나 CPU의15초 달성 가능성을 증명하지 않는다.

같은 실제 입력의 compact request body는10060B, legacy는10004B로 **56B 증가**했다. wire의 선택 ID가 출력 문장을 줄일 수 있어도 이번 입력 압축·속도 향상을 주장하지 않는다. 추가 모델 요청은 하지 않았다. 소유 서버27560은 exit1/cache 보존으로 기록됐고, 후행11434 listener0만 확인했다. 정상 exit0 종료로 표현하지 않는다.

## 실제 관제 화면·보고서와 보존

[Snort 대응 규칙 실행](AUTH_SNORT_COUNTERPART_EXECUTION_2026-11-29.md)·[EV-SNORT-011](../../evidence/EV-SNORT-011/metadata.md)의 고정 오프라인 참고를 기존 두 업무 카드와 보고서에 연결했다. 범위는 `SAME_RULE_REVISION_OFFLINE_REFERENCE`이며 같은 사건·같은 패킷 결속은 미입증이다. 선택 SID는 임계값 미만/도달에서0/1이지만 HTTP 입력의 전체 경보는1/2다. 다른 비교 SID 경보를 포함하며 record 수를 인증 시도·실패 수로 해석하지 않는다. 이 주석은 기존 AI 입력/출력/검토에 포함되지 않는다.

`console-deployed-readback.private.json`의 실제 API/보고서 조회와 IAB에서 두 카드 및 실패 상태를 확인했다. 기존8878 콘솔 PID19708을 같은 설정의 loopback8878 PID27252로 교체했고 모델은 `NOT_REQUESTED`/시작false다. 브라우저에서는 새 생성·검토를 누르지 않았다.

`preservation-final-audit.private.json`은 보호11파일과 기존 cache9파일이 모두 byte/SHA 동일함을 확인했다. 기존 인증 ACCEPT와 입력 `50ce…`·초안 `5b38…`가 유지됐고, 자산 `origin=all` 보고서82539B/SHA `622fa78ddececfb550c5d1c38694efe6e8b6536423a4350608f7eca75d296e15`도 동일하다. 원 업무·이전 FAIL·원천 NOT_VERIFIED/침해 UNRESOLVED·조치 승인0을 유지한다.

## Phase Result

Phase: 비인증 원천 기반 브리핑·숫자 성능 metadata·오프라인 참고의 기존 조사 연결.
Status: **FAIL** — 실제 새 출력 수용·15초 SLA 미통과. 한정 회귀/보존/조회 PASS와 별도다.

### Completed
- source-ID adapter·두 모델 질문·정책별 cache/feedback 결속·숫자 구간 표시·검토 임시경로 수정·오프라인 참고 연결.

### Runtime Values
- 고정 모델/0.33.3/8192, 실제 요청1·native120652.4443ms·생성273tokens,11434 listener0,8878 모델 비활성.

### Tests
- 최종 분리 소스132 PASS와 별도 subtest9 PASS. 원447/16 및 분리 소스05 실패를 보존하며 회차를 합산하지 않는다.

### Evidence
- EV-INTEL-033, EV-SNORT-011, 위 private 실행 영수증과 최종 API/IAB 보존 조회.

### Issues
- 실제 질문의 실패 세부 조건은 원문 비저장으로 미확인. 의미 품질·15초 SLA·가속 효과·전체 Release 미인수.

### Changes
- 원천·판정·AI 검토·운영 승인 분리 유지. 이번 AI 경로의 운영 Suricata/Wazuh 규칙·조치·VMware/고정 버전·GPU 설정 변경0. Snort 대응2규칙의 실제 반영·오프라인 결과는 EV-SNORT-011 별도 기록이다.

### Git
Branch: main  
Commit: 이 문서를 포함한 전달 commit  
SHA: Git 이력 참조 — 기존 HEAD를 새 전달 SHA로 임의 표기하지 않는다.

### Gate
Gate: 공식 runtime gates 및 새 실제 브리핑 품질/SLA.  
Result: 공식 **10 PASS / 4 BLOCKED 유지**, 새 native 품질/SLA FAIL. runtime-gates SHA `a719ee5bfe9ca0c711c766d139e11201afa81137901bc38b6da28d03fb985be7`. 전체 **IMPLEMENTATION IN PROGRESS**.

### Next Phase
추가 원문 저장 대신 내용 없는 세부 실패 코드를 나눠 질문 형식·의미 조건과 schema를 정합화한다. 그 뒤 입력·생성 구간과 자원 근거에 맞춘 bounded 가속 제안을 검토한다. 원 실패를 보존하고 무조건 재추론하거나 CPU15초 달성을 약속하지 않는다.
