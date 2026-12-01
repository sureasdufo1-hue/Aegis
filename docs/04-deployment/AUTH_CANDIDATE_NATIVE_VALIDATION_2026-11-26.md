# 인증 후보의 격리 Wazuh native 검사 결과

Date: 2026-11-26, Asia/Seoul. Project: **IMPLEMENTATION IN PROGRESS**.

고정 Wazuh4.14.7의 **미배포 규칙 후보**를 별도 network-none clone에서 검사했다. [WAZUH009](../../evidence/EV-WAZUH-009/metadata.md)의 실제 구성 검사·필수 DB 조회12회·11사례20개 합성 입력·전후 보호와 정리는 한정 PASS다. 실제 인증 공격이나 Agent→SIEM 연동, Suricata packet threshold, 운영 배포를 인수한 결과는 아니다.

## 실패를 보존한 재검증

[WAZUH008](../../evidence/EV-WAZUH-008/metadata.md)에 세 실행의 BLOCKED/FAIL을 보존했다. Docker capability 표시 차이, 원구성의 ar.conf 지원 파일 누락, 다음 이벤트의 MITRE 경고가 이전 Phase3로 들어간 판정기 경계와 WDB 누락을 순서대로 분리했다. 이전 결과를 덮어쓰거나 기대값을 결과에 맞춰 바꾸지 않았다.

새 실행은 기존 image 내부의 foreground WDB를 최소 의존성으로 사용했다. 원 production DB/key/API/cert를 탑재하지 않고 이미지에 이미 있는 catalog와 source 규칙/선택 nonsecret 설정만 사용했다. 설치 코드·실제 schema의 외부 ID 관계를 확인한 고정 SELECT를 exact owned socket으로 조회했다. 이는 새 인프라 설치나 승인 SIEM 변경이 아니다.

20개 fixture에서 known volume7개는100103 중립 경보, unknown SID1개는100100, host 실패6개는5760, 성공6개는5715였다. volume을 host outcome이나 계정 탈취로 바꾸지 않았고100110/100111은 없었다. vendor MITRE는 source metadata로 보존하며 공식19.2 행동 매핑이나 비인가 사용의 증거로 취급하지 않는다.

## 보호와 실제 한계

실제 image·namespace·resource·4RO bind·운영 volume/포트 부재를 inspect했다. exact source/observer·전후 Manager PID/설정·설치 파일 hash를 대조하고 소유 clone을 제거했다. analysisd의 요청된 SIGTERM exit1은 정확한 live/identity/dispatch/reap 증거가 있는 경우만 구분했다. 내부 후보 판단의 PASS 하나만으로 인수하지 않고 원 stdout/stderr·event 경계·DB 응답·정리도 확인했다.

첫 `-t`는 원 ossec.conf+후보+선택 nonsecret 지원 파일/clone 권한 문맥이다. 다음 기능 시험은 파생 ruleset/rule_test 문맥이며, 사례마다 새 analysisd/token을 사용하지만 WDB는 공유한다. 전체 Manager 복원·DB 상태독립·실제 시각창·성능을 증명하지 않는다. 이미지 catalog 버전을19.2로 간주하지 않는다. Kernel exe 링크 권한 거부는 그대로 NOT VERIFIED다.

Worker106/driver79 로컬 모의 회귀와 이번 실제 엔진 관측을 구분했다. 해당 검증 helper는 현재 ignored runtime에 있으며, 모의 테스트가 그 로컬 소스에 의존한다. **fresh checkout에서의 검증기 패키징/재현성은 별도 인수 전**이다. 공개 artifact는 민감 원본/큰 DB 대신 정확한 해시·요약·안전한 합성 출력만 포함한다.

## 다음 작업

1. 고정 Suricata8.0.6의 별도 후보에 대해 최신 Sensor identity/자원/ONLINE15를 재관측하고 private cache/log/PID·운영 RO 보호가 있는 native `-T`와 합성 PCAP 조건 대조를 준비한다.
2. [SIEM004](../../evidence/EV-SIEM-004/metadata.md)의 정확한5개 문서는 사용자 직접 인증서/로그인 처리가 끝나고 제어를 반환한 뒤 native Wazuh 화면에서 확인한다. 브라우저는 현재 사용자 제어 상태이며 자동 로그인/경고 통과로 대체하지 않는다.
3. 현재 사본/설정 검사/원복·기존 사건 대조를 갖춘 제한 배포와 실제 재검증을 진행한다. 실제 실패 로그인은 기존 안전 조건이 입증될 때까지 보내지 않는다.

VMware 네 역할·세 zone·고정 주소·무L3 passive sensor·고정 버전, 기존 Python 오판 제거와 source 계약, 원장9/5를 유지했다. 원문 저장 ADR018 선택·ES/Trial/writer 활성화·과거 UTF8 FAIL·전체 SIEM/TUNE/E2E/Release는 해소하지 않았다.
