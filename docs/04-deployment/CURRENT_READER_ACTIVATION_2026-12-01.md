# 현재 날짜의 제한된 관제 조회 복구

Status: PASS — 같은 메타데이터 범위의 실제 읽기 연결·빈 조회창·UI 표시. 신규 경보/상관/조사 양성 E2E는 NOT VERIFIED. IMPLEMENTATION IN PROGRESS.

## 원인과 적용

실제 Wazuh Manager/Dashboard/Indexer3개 컨테이너는 Up2days였지만 콘솔 reader의 검토 종료는2026-11-30T00:00:00Z였고 선택 색인은11/28·11/29였다. 현재 시각은 한국12/1 새벽, UTC11/30이다. 한국 날짜만 보고12/1 색인을 추가하지 않았다.

CA·호스트명·고정 leaf 인증서 검증을 유지한 operator GET3개에서 기존 역할·매핑·정확11/30 색인 UUID를200으로 읽었다. 기존 역할은11/24·25·26·28·29의 권한만 있었다. 원 역할/매핑/구성·업무 journal 사본을 확보하고, 기존11/29의 DLS·FLS23개·read/get/search·masked_fields를 그대로 복사해 정확11/30 색인 한 개의 index_permission만 추가하는 검토서를 저장했다. 새 필드·source·계정·매핑·관리자 앱 연결을 추가하지 않았다.

변경 직전 역할/매핑을 다시 비교하고 PATCH1회200 후 역할 전체가 예상 객체와 같고 매핑은 원본과 같음을 확인했다. 원 권한은 모두 보존했다. patch-response receipt의 BLOCKED는 최종 대조 전의 중간 상태이고, 후행 role-after가 실제 대조 결과PASS다. 재PATCH·자동 재시도는0이다.

기존 자격증명·CA·admissions0과 동일 profile 정책을 사용하는 별도 reader.private.json/표준 console config를 준비했다. 앱 검토 기한은2026-11-30T17:51:10.896440Z, 한국12/1 02:51:10이다. 표시TTL60초·조회15분·한도100·모델/ELK off를 유지한다. 이 앱 검토 기한은 계정의 server-side 권한 자동 만료가 아니다. 추가한 날짜 권한은 지속되며, 현재 역할이 예상 SHA와 일치할 때만 마지막 추가 항목을 제거하는 원복 계획을 준비했다. 실행하지 않은 자동 권한 회수를 주장하지 않는다.

## 실제 실행과 표시

소유 콘솔의 live handle 확인→기존 stop-file 정상 종료/exit0→새 private config로 표준8878 loopback 재실행을 했다. load_host_reader 구성 검사와 실제 overview GET200·QUERY_CONNECTED/live_connected=true를 확인했다. Manager 시각17:07:25.408~17:22:25.408 UTC의 정확한 조회는total0/returned0/partial=false였다. 승인 현재 경보0·미검토 수신0·상관 후보0이며 전체 SIEM 무경보·안전·센서 전체 건강이 아니다.

CUA의 별도 현재 화면 조회에서는02:08:54~02:23:54 KST/표시0·정확조회0·한도100/60초 만료와 원천 미검토·전체 무경보가 아니라는 안내를 읽었다. 이 UI 조회를 앞선17:22 API 요청과 같은 영수증으로 합치지 않았다. 화면은 deliverable tab으로 유지했다. browser-observation.md는 도구 관측의 자체 메모이며 PCAP/원천 증거나 screenshot이 아니다.

업무 journal bytes 동일, 신규 조사/후보0·모델 호출0·Lab 시험 트래픽0·VM/IDS/방화벽/버전 변경0이다. 소프트웨어를 수정하지 않아 새 단위 시험 묶음을 만들지 않았다. 실제 TLS·권한 객체 대조·구성·조회·UI 범위만 인정하며 원천 인수·실제 탐지·전체 E2E로 확대하지 않는다.

원복은 기존 notification-channel config로 콘솔을 되돌리고 exact-match 역할에서 새11/30 항목만 제거하는 방식이다. 그 기존 config는 만료된 reader이므로 현재 연결 성공을 보장하는 원복이 아니다. 역할이 다른 작업으로 바뀌었다면 원복 PATCH를 실행하지 말고 대조한다. 원본·이전 FAIL·정식 게이트와 승인 VMware/모델/고정 버전은 유지한다. 다음은 승인 Lab의 새 관측을 이 현재 경로의 실제 조사로 연결하는 작업이다.

Evidence: [EV-INTEL-043](../../evidence/EV-INTEL-043/metadata.md). Git main / 기반20f12b8 / 실행 기록 커밋 참조. private 구성·credentials·전체 runtime 로그는 Git에 넣지 않는다.
