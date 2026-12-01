# 인증 volume 후보의 Suricata native 검사

Date: 2026-11-26, Asia/Seoul. Project: **IMPLEMENTATION IN PROGRESS**.

고정 Suricata8.0.6의 미배포 후보를 실제 엔진에서 검사했다. **입력은 전부 합성 PCAP**이다. 전체 후보 구성 검사와 후보 두 규칙의 조건 검사를 구분한다. 운영 규칙·서비스·VMware 망·주소·버전은 변경하지 않았다.

| 범위 | 실제 결과 | 인수 경계 |
|---|---|---|
| [SURI010](../../evidence/EV-SURI-010/metadata.md), 시도01·02 | 자원 조건에서 GO 전에 BLOCKED. 엔진 호출0, 소유 unit 정리·ONLINE15 보호 확인 | 정확한 실패 자원 항목/값은 당시 보존되지 않아 NOT VERIFIED. 이후 성공으로 덮어쓰지 않음 |
| [SURI011](../../evidence/EV-SURI-011/metadata.md), 시도03 | 실제 `-V`8.0.6·전체 후보 `-T`5파일/52,602로드·실패0·생략0은 한정 PASS. 구성 검사59.06초, 첫 PCAP 처리51.99초. 다음 PCAP에서 시간 한도에 도달해 실행 전체 BLOCKED | 첫 PCAP의 대상 auth SID는0이고 **다른 SID9000005r1은1**. 이를 전체 경보0으로 보고하지 않음. 중단된 PCAP의 빈 EVE도 경보0으로 인정하지 않음 |
| [SURI012](../../evidence/EV-SURI-012/metadata.md), 시도04 | 명시적 `AUTH_RULES_ONLY` 프로필의 후보1파일/2규칙, `-V/-T/14×-r`16명령과 사전 기대12사례는 한정 PASS. 기대값 미정2사례는 BLOCKED | 원 source7은 참조 사본이며 이 프로필의 effective rules는 후보2개뿐. **전체 ET 상호작용·전체 규칙의14사례·운영 배포를 인수하지 않음** |

## 합성 입력과 실제 엔진의 구분

PCAP14개는 오프라인 byte 생성기의70,691B/643프레임이다. 캡처 시각은 고정된2020년 fixture 시각이며 현재 Lab 실측 트래픽이 아니다. 전체 EOF·각 SHA-256·체크섬·HTTP 길이/SEQ/ACK를 준비 단계에서 검사했다. 패킷 송신, 실제 로그인 실패, 계정 잠금/ban/PAM 변경은 수행하지 않았다.

사전 고정12사례에서 SYN4/5, POST9/10, 출발지 분리, 시간창 초과, 다른 포트/플래그/메서드/URI를 대조했다. SYN5는9020001r3 한 건, POST10은9020010r3 한 건이었고 나머지 고정 음성 조건의 대상 SID는0이었다. 이는 패킷/요청 volume 관측이며 인증 실패·고유 시도·비인가 사용·탈취의 증거가 아니다.

예상 수가 미정이던 같은 SEQ SYN 재전송은9020001 한 건, HTTP 재전송은 대상 경보0으로 관측됐다. 관측 후 기대값을 바꾸지 않았으므로 두 사례의 행동 판정은 BLOCKED다. SYN 재전송 관측을 고유 연결 수로 해석하지 않는다. HTTP는 cleartext80만 사용했으며443 TLS 복호화나 모든 URI 변형의 인수를 주장하지 않는다.

## 보호와 판정기 보완

최신 Sensor PID48708·원 source7·classification/reference 지원2개·Snort 기본 경로/설치 사본·캐시/소켓/PID·ONLINE15 가드를 전후 대조했다. monitor `ens38`의 L3 주소는 없었다. 각 시험은 별도 root 소유 RUN/unit, 실제 RO 입력 mount, private cache/log/PID 경로, capless/private network와 기존 자원·출력 제한을 사용했다. 시험 결과를 Wazuh의 운영 EVE 경로로 보내지 않았다.

01·02의 중단 뒤 불필요한 대용량 본문 보관을 줄였다. 03부터 원본·Snort prefix의 해시를64KiB씩 읽고 FD/경로/전체 byte·SHA 결속을 유지했다. 자원 기준은2GiB 여유·swap0·디스크1GiB+8MiB·PSI 기준을 유지했다. 이후 실패는 정확한 항목·표본·기준을 기록하도록 보완했다. 이전 두 실패의 누락값을 소급 추정하지 않는다.

PASS 파일만으로 성공을 인정하지 않도록 실제 unit의 InvocationID·종료 코드0/상태, 필수 stdout/stderr와 EVE의 내용·해시·누락을 확인했다. 04는 실제32스트림·14EVE를 다시 해석해 native1파일/2로드/실패0/생략0 및 대상/다른 SID와 decoder643을 대조했다. 수집99artifact/517,811B와 소유 unit 제거·최종 ONLINE15 full guard를 확인했다. 검증기의 로컬 fake 검사와 이 실제 엔진 관측은 별도다.

private helper는 현재 ignored runtime에 있다. fresh checkout 패키징·독립 재현성은 미인수다. namespace/권한 관측을 모든 시점의 탈출 불가능성 증명으로 확대하지 않는다. child의 권한상 읽지 못한 운영 경로는 privileged parent의 전후 실제 보호와 구분한다.

## Phase Result

Phase: Phase11 후보 조건 검사 / Phase12 합성 PCAP 준비.  
Status: **PASS — AUTH_RULES_ONLY의 사전 고정12사례와 해당 실행·증거 결속에 한정**.

### Completed

- 전체 후보 구성5파일/52,602의 실제 native 구성 검사와 후보2규칙의 조건 검사를 별도로 기록했다.
- 01·02·03의 BLOCKED와 원본을 보존하고04의 좁은 결과를 분리했다.
- 원천/입력·실제 출력·종료·소유 자원 정리와 운영 보존을 확인했다.

### Runtime Values

- Suricata8.0.6, 운영 PID48708 유지, monitor ens38 무L3, ONLINE15.
- 04 unit `soc-auth-suri-20261126-04.service`, InvocationID `918cf52ddd4f4a8bb868fd90d21fc524`, 실제 exit0 후 제거.
- 04 관측: 2026-11-26 01:33:37.522106–01:33:57.859966 KST. 전체 원격 실행/수집/정리 시간이며 순수 엔진 처리시간이 아니다.

### Tests

- 최신 제어·실패 표본·streaming 획득의 로컬48 PASS+5 subtests, 후보 전용 인수기의 fake61 PASS. 실제 서버/탐지 증거와 구분한다.
- 실제04 `-V`, `-T`, 별도 프로세스14 PCAP 읽기와 raw EVE 재집계. 12사례 PASS,2사례 BLOCKED.

### Evidence

- [EV-SURI-010](../../evidence/EV-SURI-010/metadata.md), [EV-SURI-011](../../evidence/EV-SURI-011/metadata.md), [EV-SURI-012](../../evidence/EV-SURI-012/metadata.md).
- 앞서 확보한 [Wazuh 후보의 별도 native 검사](AUTH_CANDIDATE_NATIVE_VALIDATION_2026-11-26.md)는 이 후보의 실제 Agent→SIEM 연동이나 운영 배포를 대신하지 않는다.

### Issues

전체 규칙14사례·실제 인증 안전 조건/상관·후보 배포와 실제 Wazuh 연결·native GUI는 BLOCKED다. 미선택 ADR018·실제 원문 저장/UTF8 이력·900초/네 키/Redis·C2 확정 경로·전체 SIEM/TUNE/E2E/Release도 해소하지 않았다.

### Changes

시험용 private 사본/실행기·streaming 조회·실제 artifact 인수·자원 실패 진단과 증거/문서만 추가했다. canonical Suricata/Wazuh 후보 배포, 서비스 재시작, VM·망·고정 버전 변경은 없다.

### Git

Branch: main. Commit: 새 커밋 없음. HEAD: `3db8b8af434e824f664f72f4a31957a8afa9f00d`. 기존 사용자 변경을 유지했다.

### Gate

Gate: 전체 운영 규칙/인증/배포/SIEM/TUNE/E2E/Release. Result: **BLOCKED**. [정식 원장](../../evidence/runtime-gates.json)의9개 최소조건 PASS/5개 BLOCKED와 SHA `82e249875f159adac7dd68c102d68bd83cf675141afddb34c66eba69f2f62d25`는 그대로다.

### Next Phase

전체 규칙의 동일 PCAP 검사는 측정된 `-T`59초+PCAP52초 비용을 기준으로 별도 unit에 사례 하나씩 배치하고 기존 한도를 유지한다. 후보 canonical 반영·제한 배포 전에는 최신 source/복구 사본/원복과 가드를 고정하고, 배포 후 실제 Lab 무해 트래픽·원 EVE·같은 Wazuh 사건을 확인한다. 실제 실패 로그인은 안전 조건이 증명되기 전 보내지 않는다.

native Wazuh GUI는 기존 사용자 제어 반환 후 같은5개 문서를 확인한다. [computer-use SKILL.md](C:/Users/user/.codex/plugins/cache/openai-bundled/computer-use/26.1120.50957/skills/computer-use/SKILL.md)의 “Do not automate user authentication dialogs.” 규정에 따라 인증/경고를 자동 통과시키지 않는다. 전체 프로젝트 완료로 선언하지 않는다.
