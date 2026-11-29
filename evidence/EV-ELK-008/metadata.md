# EV-ELK-008 — 새 정상 인증 수신·수집기 화면·자동 갱신

**IMPLEMENTATION IN PROGRESS.** 같은 구성의 기동·새 정상5건·선택 UI의 한정 양성만 확인했다. 8시간 전체 운영·무손실·최종 정지/복귀는 미인수다.

Evidence ID: EV-ELK-008  
Requirement: 새 정상 로그의 전달·수집 상태를 정직하게 표시하는 유한 SOC 운영  
Design: 승인 ADR024/025의 동일 기술·구성, 후속 포괄 진행 권한 아래 root가 선택한 유한 작업 세션  
Implementation Phase: operation01 같은3종 기동·새 정상 인증 메타데이터·선택 화면 대조  
Test: 준비/기동/SSH/기준·신규 조회 영수증 읽기, root의 실제 CUA 관측 보고  
Scenario: 새 정상 Sensor UTC date1회·재시도0; 새 공격/모델/업무 등록0  
Timestamp: 새 입력 UTC2026-11-29T23:09:46Z; 수신 조회23:12:58.841805Z; 새 작업 창23:03:12.265344~2026-11-30T07:03:12.265344  
Component: 기존 ELK8.19.20 3종·Wazuh4.14.7·표준8878 독립 collector 경로  
Expected: 같은 구성의 새 정상 수신·독립 collector와 같은 최근기간 화면의 실제 표시  
Actual: 같은3종 기동·새5건·이전 source hash 중복0·전체기간10→15·활성 collector와 Kibana 자동 갱신0→5 확인  
Result: **PASS — 기동·새5건 수신·선택 UI/자동 갱신 범위만; 8시간 전체 운영 미인수**  
PCAP: NOT VERIFIED; 패킷 인수 아님  
Rule: 원 Wazuh5502 두 건·5501 두 건·5715 한 건, level3; 새 규칙 없음  
Incident: 원천 NOT_VERIFIED·accepted=false·UNRESOLVED 유지  
ATT&CK: NOT VERIFIED; 정상 인증에 강제 매핑 없음  
Git Commit: 이 문서를 포함한 전달 commit의 Git 이력 참조; 확정 SHA 추정 없음

[실행 기록](../../docs/04-deployment/ELK_SOC_BOUNDED_OPERATION_2026-11-30.md)에 파일로 대조한 사실과 root의 실제 CUA 보고를 구분한다. **8시간은 사용자 직접 선택이 아니라 root 에이전트가 기존 계속 진행 권한 아래 고른 작업 한도**다. 이전30분 window03은 EV007의 종료·원 구성 복귀 사실로 보존하며 소급 연장하지 않는다. 변경 전 초안2개는 create-only로 별도 보존했다.

준비 영수증은7,549B·SHA-256 `5d6f68cef92d09c5a5c140a2efdef7dc6047f8d139aa58179f324ff6505fc595`다. readonly cold 사본은 ES5,222,400B / Kibana10,240B / Logstash67,123,200B로 확보했고 helper3개 exit0·복원 실행false다. 사본의 정확한 SHA는 실행 기록 표를 따른다. 이는 복원 시험 PASS가 아니다.

후행 startup/선택 영수증은 같은 exact ID·고정 image의3종 Running, 별도 readiness는 TLS ES green·Kibana HTTP200/available·원 active Trial, LS native `-t`는exit0/Configuration OK를 기록한다. 원 Trial·자격을 변경하지 않았고 표준8878은 operation 구성·모델 미요청으로 전환했다. 실행 명령 exit0만으로 이 결과를 추정하지 않았다.

새 정상 Sensor 작업 결과는 UTCdate23:09:46Z·인증true·exit0·로컬 종료true, 연결/명령 각각1·재시도0·자격 값 저장false다. 고정 host key/RejectPolicy·숨김 입력·메모리 자격을 사용했다. 과거 EV004의15:12 자료를 새 결과로 사용하지 않는다.

제한 조회에서 새5건의 source hash는 EV004와 중복0이고 모두 NOT_VERIFIED/accepted=false/UNRESOLVED다. 동일 제한 계정의 전체기간 `_count`는HTTP200·10→15였다. 선택5715 문서 ID는 `22a928b68a2eb635a6a9c6bf3a8b411f9ab1a6c9456f850af65aece3ecd201c8`, 원 레코드 hash는 `a82cdb0f6df3ce3f2d1edfdb2600399de6c63446a5e528519712ec0037336b49`다. 새5건 영수증은17,253B/SHA `b7ecd774ccd42841559ee7d5b4e5f31fae3903965cbcca90005442dd69d04344`다. 원 Manager raw 대조·PCAP 인수까지 수행했다고 주장하지 않는다.

독립 runtime 조회 전후 기존 업무 결속 CURRENT·새 입력 전 현재0을 확인했다. root CUA의 활성 collector 화면은23:10:12.761848Z AVAILABLE·3종 Running, 두 pipeline in/out5·memory 미계측·persisted대기0/10,269B·경보 documents.successes5·전체 오류 미계측이었다. 기본 OFF→명시조회 NOT_CONFIGURED·숫자 없음의 앞선 화면도 보존한다.

후행 독립 collector API 영수증은4,991B/SHA `ca1ebba54d067ab33a182cb292618ccc47495defb808c95acb655292c2882014`다. UTC23:14:42.945170Z HTTP200/AVAILABLE·pipeline각in/out5·경보 documents.successes5·오류 documents null·memory null을 확인했다. 초기 복합 health403/503과 현재 독립 경로의 성공은 별도다. 누락 오류를0으로 바꾸지 않는다.

root는 실제 Kibana 최근15분·60초 자동 갱신에서 수동 Refresh 없이0→5, 같은 최근15분 콘솔5건을 관측했다. 과거 기간5와 구분한다. **screenshot 파일0**이며 작성자가 화면을 재조작하지 않았다. core60·UI90 합성 검사 집합은 합산하거나 새 native 인수로 대체하지 않는다.

새5건의 업무 등록0·모델/공격/조치0이다. 원장은33records, EV006 업무 NEW/revision1을 유지한다는 root 보고를 기록하며 작성자가 다시 원장을 검증하지 않았다. 기존 업무/보고서는 별도 유지한다. 공개 자료에는 원문·계정·자격·개인신원·복구 tar·전체 native 응답을 포함하지 않는다. 최종 정지/복귀·8시간 전체 수집·무손실·새 무해 IDS 탐지 사례·선택한 재시작 보존 범위는 이 근거에서 미인수다.

EV005/006/007·원 FAIL·원장·승인 pin과 **정식10 PASS / 4 BLOCKED**를 유지한다. 전체 상태는 **IMPLEMENTATION IN PROGRESS**다. 이 기록 작성 과정의 추가 API·브라우저·서비스·SSH·모델·시험·원장 쓰기는 모두0이다.
