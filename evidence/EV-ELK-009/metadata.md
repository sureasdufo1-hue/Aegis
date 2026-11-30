# EV-ELK-009 — 재기동 후 선택15문서 보존 대조

**PASS — 선택 metadata의 한정 보존 대조.** 현재 원장·기존 sealed 증거를 변경하지 않는다. 전체 재시작/회전·무손실·8시간 운영 인수를 뜻하지 않는다.

Evidence ID: EV-ELK-009  
Requirement: 이전 실행의 선택 문서와 같은 원천 해시가 같은 backing에 보존되는지 확인  
Design: 승인 ADR024/025·동일 reader/CA·계정/역할·exact backing, 기존 operation01 한정 세션  
Implementation Phase: window03→operation01 재기동 이후 선택 보존 자료 읽기  
Test: 기존 제한 reader로 고정 operator `_search` **1회**, 별도 인증/관리자 fallback 없음  
Scenario: EV001의5문서+EV004의5문서+operation01 새 정상 인증5문서, 총15개의 기존 ID/해시  
Timestamp: UTC2026-11-29T23:28:13.651266~23:28:13.671767  
Component: Elasticsearch8.19.20, `.ds-logs-wazuh.alert-default-2026.11.29-000001`  
Expected: 선택15개의 document ID·event.id·source_record_sha256 유지, 누락·불일치 범위 명시  
Actual: 완결 검색 전체15/반환15, 선택15개 일치·누락0·추가0·중복 hit ID/source hash0  
Result: **PASS — 이15문서의 해당 시점 ID/해시 보존만**  
PCAP: NOT VERIFIED; 원 패킷/원문/손실률 인수 아님  
Rule: 기존 자료의 ID/해시만 조회, 신규 규칙·공격·SSH 없음  
Incident: source review NOT_VERIFIED·accepted=false·UNRESOLVED 유지  
ATT&CK: NOT VERIFIED; 정상 host 관측에 강제 매핑 없음  
Git Commit: 초안 작성 시 확정 전달 SHA를 추정하지 않음

## 조회·판정 범위

정확한 기존 backing 한 개와 `aegis.source_id=wazuh-manager-alerts`, `aegis.provenance=NOT_VERIFIED`를 필터로 사용했다. `size=100`, `track_total_hits=true`, `_source`는 **event.id와 aegis.source_record_sha256 두 필드**뿐이다. 실제 반환15개가 정확 total15개와 같고 timeout/shard 실패가 없어 이 검색 범위의 완결성을 확인했다. metadata에는 ES의 고정 index·문서 ID만 추가로 보존했다. 원문·계정·본문·자격값은 조회/투영하지 않았다.

EV001/EV004의 앞10개는 operation01 기동보다 먼저 존재했던 자료다. operation01의 뒤5개는 그 기동 이후 생성한 대조 자료다. 따라서 현재15개 모두의 존재/일치를 확인한 사실과 앞10개의 재기동 이후 보존 사실을 구분한다. 뒤5개까지 재기동 전에 존재했거나 향후 재시작을 통과했다고 주장하지 않는다.

이것은 보존 날짜들을 함께 보는 **운영자 선택 자료 대조**이며 public reader/API의900초 기간 정책을 넓힌 기능이 아니다. 기존 pinned reader profile을 그대로 사용했고 원 계정/역할·CA·backing·설정은 변경하지 않았다. 별도 effective-role 재조회·관리자 fallback·shared console cache 접근도 없었다.

최초 사전검사는 새5행의 `selected_events`가 리스트가 아닌 envelope임을 처리하지 못해 ES 요청0으로 중단했다. `selected-record-preservation-01.private.json`의 BLOCKED와 원 SHA를 보존했다. 교정은 해당 nested `events` 경로를 읽는 것뿐이며 기대 집합을 줄이거나 기존 판정을 바꾸지 않았다. 실제 `_search`는 교정 단계의1회다.

최종 영수증은 제외 경로 `runtime/elk-followup-2026-11-29/operation01/selected-record-preservation-02.private.json`에 있다. 크기 **13,465B**, SHA-256 **`74b7f12b37a2873fcf95484e54a1fa5cf8545566d431ef59c31616b2d7dfdfc1`**이다. 최초 사전검사 영수증은4,395B·SHA `0de8bc73e7f0f2c55b6e28e97401ed754e1c8a5bf670dd47475fd0d4309229a2`다. 입력인 EV001/EV004 공개 자료와 operation01 새5행 영수증의 bytes/SHA도 최종 영수증에 결속했다.

## 인수하지 않은 것

- 최초 bulk400 거부5개는 이 기대15개와 다른 자료다. 복구·재전송 성공으로 재분류하지 않는다.
- 이 작업에서 추가 Logstash 재시작은 요청하거나 실행하지 않았다. 이후 재시작·회전·queue 손실·모든 원천 레코드의 무손실은 입증하지 않았다.
- 검색에 없는 과거 원문·미적격/합성 입력·현재 침해·원천 적격성·전체 E2E는 판단하지 않았다.
- 새 모델·source/role/config/서비스·업무 API/원장 변경은0이며 정식10 PASS/4 BLOCKED와 원 FAIL은 유지한다.

## 후행: Logstash 중단·재기동 후 같은15개

Root는 별도 [EV-ELK-011](../EV-ELK-011/metadata.md)의 실제 Logstash 중단·설정 검사·동일 ID 재기동 이후 같은15개를 다시 확인했다. 이 검색은 기존 제한 reader로 선택 ID15개·동일 source/provenance·동일 backing·두 `_source` 필드만 요청한1회다. HTTP200, exact total15/반환15, timeout=false·failed shards0이며15개 모두 document ID=event.id·기존 원천 SHA가 유지됐다. 다른 새 문서의 전체 수나 손실률을 측정한 검색이 아니다.

영수증 `runtime/elk-followup-2026-11-29/operation01/selected-record-preservation-after-logstash-restart02.private.json`은8,411B, SHA `c0fdff630c41a2de6f906b277b3871f361ff1f4134cbd0e1485ee15ba9979d77`다. 이는 **이번에는15개 모두 Logstash 재기동 전후 존재함**을 확인한 것이며, ES/Kibana의 추가 재시작·장애 복원·신규 입력 재처리의 무손실을 뜻하지 않는다. 최초 조회와 이 후행 조회를 합쳐 실제 검색은2회이며 최초 사전검사는 여전히0회다.

## Phase Result

Phase: 선택 metadata 보존 대조  
Status: PASS — 위15개 ID/해시 범위만  
Completed: 이전10개와 새5개를 구분했고, 후행 Logstash 재기동 후15개를 대조했다.  
Runtime Values: 동일 backing·기존 제한 reader·source NOT_VERIFIED.  
Tests: 실제 제한 검색2회·선택15개 일치; 사전자료 독해 실패 원본 보존.  
Evidence: 본문 private 영수증2개와 최초 사전검사 영수증.  
Issues: 전체 무손실·회전·최종 정지·원천 검토·전체 SOC는 미인수.  
Changes: 선별 증거 metadata만 추가; 원문·정식 원장·과거 FAIL 불변.  
Git: main; 전달 commit은 후행 실행 보고에서 기록.  
Gate: 선택 보존 PASS, 정식10 PASS/4 BLOCKED 유지.  
Next Phase: 새 무해 IDS 자료의 ELK 전달과 표준 운영 진입점.
