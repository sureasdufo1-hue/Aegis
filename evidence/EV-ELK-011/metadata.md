# EV-ELK-011 — 동일 Logstash 중단·설정 검사·복귀

Evidence ID: EV-ELK-011  
Requirement: 수집기 중단을 정상0건으로 표시하지 않고 같은 구성으로 복귀  
Design: ADR024/025·기존 operation01·고정8.19.20·동일 exact ID/볼륨  
Implementation Phase: ELK 수집 운영의 한정 중단·재기동  
Test: 소유 Logstash1개 stop → 독립 runtime PARTIAL → native `-t` → 동일 ID start → AVAILABLE  
Scenario: 새 입력 생성 없이 수집기1개만 중단; ES/Kibana/Wazuh/VM은 중단하지 않음  
Timestamp: 각 create-only private 영수증의 실제 UTC 관측 시각  
Component: soc-logstash-81920, 표준8878의 `/api/elk/collector-runtime`  
Expected: 중단 시 unavailable·카운터 없음, 설정 검사 성공 후 동일 ID·새 started_at  
Actual: stop exit0, runtime HTTP200/PARTIAL·Logstash UNAVAILABLE·pipelines[], native Configuration OK/exit0, 동일 ID start·새 started_at·HTTP200/AVAILABLE  
Result: PASS — 이 중단/복귀와 API 표시 범위만  
PCAP: 해당 없음; 새 탐지·트래픽 생성 없음  
Rule: 변경0  
Incident: 기존 source NOT_VERIFIED·accepted=false·UNRESOLVED  
ATT&CK: 해당 없음  
Git Commit: 전달 commit은 후행 실행 보고에서 기록

## 실제 작업과 한계

Root는 종료 기한·guard PID14172·최근 자원 표본과 고정 이미지/이름/ID를 확인한 뒤 소유 Logstash만 정상 정지했다. 독립 수집 상태 API는 나머지 구성요소와 함께 PARTIAL을 반환했고, 멈춘 Logstash의 pipeline 카운터는 빈 목록이었다. 이벤트 접수·업무·모델을 호출하지 않았다. 이번 CUA 연결은 `service_info` 시간 초과로 실패했으므로 **이 단계의 새 브라우저 화면 관측은 미확인**이다. 이전 실제 화면과 현재 API 실측을 구분한다.

이전 승인된 native 설정 검사 helper를 서로 다른 임시 이름·출력 이름으로만 복사했다. 고정8.19.20 이미지, pull=never, 기존 mount, readonly source, memory3GiB의 `--rm` 설정 검사만 수행했다. Configuration OK/exit0 이후 같은 소유 ID를 시작했다. 설정·자격·역할·이미지·볼륨·네트워크·VM 변경은 없고, 검사 임시 컨테이너를 새 상시 서비스로 세지 않는다. 원 helper와 원 영수증은 유지했다.

후행 runtime API의 AVAILABLE은 세 구성요소와 native pipeline metadata가 관측됐다는 뜻이다. 전체 수집 정상·오류0·무손실·고유 사건 수·침해 인수는 아니다. 새 Logstash 실행의 카운터를 이전 실행 누계와 합산하지 않는다. [EV009](../EV-ELK-009/metadata.md)의 선택15개는 재기동 이후에도 같은 ID/원천 SHA를 유지했다. 이 작업 중 새 외부 입력을 의도 생성하지 않았으므로 중단 중 새 자료의 복구를 시험했다고 주장하지 않는다.

| Private artifact (operation01/) | Bytes | SHA-256 |
|---|---:|---|
| logstash-stop-observation02.private.json | 10004 | `10d28526b4c3c487d42e9c522da30aab8697fed45f24464d9e50bd95bbc62b81` |
| logstash-config-restart02.private.json | 2632 | `eb57e82ab8797880f700f777091821b7838aafc4bcc8696ec90f64c18f72037d` |
| logstash-restart-post02.private.json | 5421 | `5a7efb1d85e57289997a5af98464edf4ba58f9e432c68efede4adc2b6a54e5f8` |
| selected-record-preservation-after-logstash-restart02.private.json | 8411 | `c0fdff630c41a2de6f906b277b3871f361ff1f4134cbd0e1485ee15ba9979d77` |

## Phase Result

Phase: 소유 Logstash의 한정 중단·복귀  
Status: PASS — native 설정 검사·동일 ID 재기동·API PARTIAL/AVAILABLE만  
Completed: 멈춘 수집기를 숫자0으로 표현하지 않았고 구성/저장 자료를 보존했다.  
Runtime Values: same Logstash ID `9f9d49d5fb3d46b4e21868f21c5e686739d34360bbdb7ebe9dc92f9951fbf52e`.  
Tests: native `-t` exit0·독립 runtime HTTP200 두 상태·선택15개 재조회.  
Evidence: 본문 영수증4개·native 설정 검사 로그.  
Issues: 새 UI 관측·중단 중 새 입력·crash/회전/PQ 복구·전체 무손실은 미검증.  
Changes: 소유 Logstash stop/start·설정 검사 임시 컨테이너만; 구성 변경0.  
Git: main; 원문·자격·runtime 파일은 commit하지 않음.  
Gate: 한정 운영 확인 PASS, 정식10 PASS/4 BLOCKED·이전 FAIL 유지.  
Next Phase: 승인된 무해 IDS 자료의 실제 ELK 전달.
