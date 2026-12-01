# EV-WAZUH-011

Evidence ID: EV-WAZUH-011

Requirement: JSON decoder 필드 초과의 원천·영향 수정과 현재 기능의 표준 실행·배포 경로 정리

Design: ADR013 VMware/3zone/패시브 sensor·고정 Wazuh4.14.7·기존 원천/판정 분리, [표준 실행 절차](../../docs/04-deployment/STANDARD_EXECUTION_AND_DEPLOYMENT.md)

Implementation Phase: 기존 Manager decoder 한계와 배포 구성 정합화, host 콘솔 표준 진입점

Test: 같은 보존 stats/alert의 native 전후 필드 비교, 적용 후 약46.47초 로그 offset/수신 관측, 실제 HEAD1회와 기존 자료/UI 대조, 소프트웨어74개·후행16개·최종 lint

Scenario: 실측 Suricata stats504필드와 기본256한계의 오프라인 재현; 후행 Lab 내부 정보성 HEAD 웹 수집1건. 두 실측/재현 범위를 구분한다. 없는 adapter를 선택한 시험은 합성 장애 구성이다.

Timestamp: native 후행2026-11-28T12:54:53.759026+00:00, production window12:55:46.579–12:56:33.049Z, 웹 Manager12:56:23.683+0000, 실제 browser 조회21:57:38 KST. 개별 정확 시각·SHA는 [선별 결과](summary.json)와 보호 원본을 따른다.

Component: Sensor Suricata8.0.6/기존 Wazuh Agent, Wazuh4.14.7 Manager/Indexer, 기존 Python 웹 서비스/journald, 표준 host launcher/관제 콘솔

Expected:504필드 표본의 후반248필드를 복구하고 기존 alert/web 분류를 유지하며 운영 로그 읽기가 선택 역사 자료에 막히지 않아야 함

Actual: 동일 stats256→504개·후반5개 복구·규칙86600 유지, 같은 alert52개/규칙100100 유지. 새 오류0의46.47초 구간에 Manager 수신/decoded 각각150 증가·drop0. 새 HEAD200의 journal→Manager100130/Agent002→정확 Indexer 문서1건→API/실제 화면 일치. 기존 사건·자산 응답 bytes와 AI 검토·업무·gate/모델 lock·EV010 SHA 유지.

Result: **PASS — 관측한 decoder 수정·기존 volume 배포와 host 실행 전환의 한정 범위**. 미래512초과 JSON·장기 부하·전체 로그 무손실·모든 stats의 필드별 색인·빈 volume 배포·전체 SIEM/E2E/Release는 NOT VERIFIED/BLOCKED 유지.

PCAP: 새 capture/replay/carving0. 기존 실측 EVE 원문 재현과 실제 정상 HEAD 로그를 사용. INFO server banner를 공격/침해로 승격하지 않음.

Rule: Suricata/Snort 규칙 변경0. Wazuh 기존 local_rules bytes 유지. 앞서 실측한 웹 decoder/규칙100130을 표준 Compose의 개별 read-only bind로 연결. vendor internal options는 유지하고 local `analysisd.decoder_order_size=512`만 적용.

Incident: 원 판정/검토·조치 승인 유지. 새 웹 행 `source_review=NOT_VERIFIED`, `counts_as_accepted_alert=false`. 모델 호출/자동 조치0.

ATT&CK: 새 매핑 없음

Git Commit: main / 기존 HEAD3db8b8af434e824f664f72f4a31957a8afa9f00d / 이번 stage·commit·push 없음

원문·설정 사본·native 출력·실패 영수증은 private runtime에 보존한다. 최초 helper assertion FAIL·최초 Compose admission 중단·이전 웹01–03 FAIL·EV010은 덮어쓰지 않았다. 현재 정식 gate ledger9 PASS/5 BLOCKED는 변경하지 않았다. [실행 기록](../../docs/04-deployment/JSON_DECODER_AND_STANDARD_EXECUTION_2026-11-28.md).
