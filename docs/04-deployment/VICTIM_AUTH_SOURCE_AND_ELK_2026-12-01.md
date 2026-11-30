# Victim 인증 원천 정리와 ELK 조사 연결

Status: **PASS — 단일 SSH/웹 관측의 중복 경로 정리·Wazuh/ELK/화면/조사 연결 범위**. 전체 인증 튜닝·E2E·릴리스는 미완성이다. 실행 창 종료 관측은 아래에서 별도 구분한다.

## 원인과 변경

Victim의 현재 Wazuh4.14.7 설정은 auth.log/syslog와 필터 없는 journald를 함께 수집했다. 실제 SSH journal의 `SYSLOG_IDENTIFIER=sshd`, `_SYSTEMD_UNIT=ssh.service`와 shared 설정에 추가 localfile이 없음을 확인했다. 이전 EV-AUTH-003에서 동일 PID/message18개가 각 경로로 전달돼36개 경보가 된 원인에 부합한다.

기존 `/var/log/auth.log` syslog localfile은 그대로 두고, journald localfile에 식별자 `sshd`, `sshd-session`, `sshd-auth`만 제외하는 PCRE2 filter 한 개를 넣었다. 누락 식별자는 수집하고 python3·sudo·systemd 등 다른 식별자는 유지한다. rsyslog·SSH·웹·Manager·망·방화벽·모델·고정 버전은 변경하지 않았다.

배포 단위는 [Victim localfile fragment](../../wazuh/agents/victim-auth-source.localfile.xml)다. 기존 journal block을 **교체**하는 자료이며 auth.log 수집기를 추가하는 자료가 아니다. Wazuh의 [공식 journald filter 문법](https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/localfile.html#filter)을 참고했고, 설치된4.14.7 native에서 후보 `-t -c`와 설치 후 `-t` 모두 exit0을 확인했다. 최신 문서의 존재만으로 해당 버전 호환성을 추정하지 않았다.

원본 전체 bytes의 호스트 복구 사본과 guest create-only 사본 `/var/ossec/etc/aegis-auth-source-20261201/ossec.conf.before`를 확보했다. 원본 SHA는 `8d321fec8a35243707a3bff2c515eb97dd29b03c38a84f547d5142c49891785b`, 변경 후는 `d348a31b67ade20b69feb58e7a1146aea414a84ad6b33f82920b03dcd823be14`다. 기존 owner/group/mode를 유지한 원자 교체 후 **Victim Agent만** 재시작했다. SSH PID1509·웹 PID952는 유지됐고 Agent active/connected를 관측했다. 실패 시 원본 복귀 절차가 준비됐지만 실제 복원 성공 시험은 하지 않았다.

## 새 관측과 동일 레코드 연결

ELK 실행 상태에서 Attacker10.77.20.20→Victim10.77.30.20의 새 auth_none1회·비밀번호0회·자동 재시도0회와 무해한 웹 HEAD1회/200을 실행했다. 앞선10회 인증 시험을 재실행하지 않았다. 관리 SSH 접속은 별도이며 시험 횟수에 합산하지 않았다.

| 자료 | 새 SSH 관측 | 웹 수집 유지 대조 |
|---|---|---|
| Manager ID | `1796053261.245114` | `1796053262.245669` |
| native 분류 | 5710/5/sshd | 100130/3/soc-lab-python-http |
| Agent002 경로 | `/var/log/auth.log` | journald |
| 원천 대조 | auth.log 동일 행1개, 로컬 journal의 같은 PID/message1개 | journal 동일 MESSAGE1개/python3 |
| Manager 사본 | 고정 append 창에서 auth.log1·journal0 | journal1 |
| Wazuh Indexer ID | `_Q8dLaIB88Lf9FBi6gEq` | `_g8dLaIB88Lf9FBi6gEq` |
| 원 LF 포함 record SHA | `f1f5656077ec11180fbacac7fe4121d77d62b458d0024849f9db48b9d09824cc` | `f9fad4306318f6892b918323d8b2e4bf2dc984c1627c6f0f03fa7ea9a7f030cc` |
| ELK 문서 | `8c4eeb87bdee0618c3b3df288932eaa244164de73b2ab84c793e7fe9c3b5a040` | `8d9242cdd8139316275bc51fff64809ccd1312216e06af04c4b267045eccaba5` |

두 ELK 문서는 기존 backing index `.ds-logs-wazuh.alert-default-2026.11.29-000001`에 각각1건이다. 원문을 다시 직렬화해 해시를 만든 것이 아니라 Manager 파일의 실제 LF 포함 record bytes를 해시해 ELK의 `aegis.source_record_sha256`과 대조했다. auth.log 행 해시와 Manager JSON record 해시는 서로 다른 대상이다.

ELK 수신 시각은 SSH `15:41:04.098763495Z`, 웹 `15:41:04.099507793Z`다. Manager 기록 시각은 각각 `15:41:01.919Z`, `15:41:02.098Z`이며 패킷 발생 시각이 아니다. 문자열 native source port는 승인 metadata 계약에 따라 ELK에서 생략됐다. 별도 Wazuh Indexer의 port를 ELK native 필드에 소급 삽입하지 않았다.

## 화면·조사와 검색식 잔류 수정

표준8878 수집 화면에서 NOT_VERIFIED·Agent002·event.ingested UTC `15:41:00~15:41:10`의2행을 확인했다. 같은 기간의 실제 Kibana Discover에서 두 ID/hash·5710/100130을 읽었고 6패널 화면의 두 문서 목록도 확인했다. bar chart 패널 존재와 표의2건을 관측한 것이며 캔버스의 각 series 수치를 별도 계측하거나 screenshot으로 시각 품질을 인수한 것은 아니다.

기존 Discover 링크는 `_g`만 전달해 이미 열려 있던 탭의 이전 `_a` KQL이 남았다. 최초0건을 데이터 미수신으로 오판하지 않고, 링크에 명시적 provenance query·빈 local filters·정확한 data view·수신 시각 정렬을 전달하도록 고쳤다. dashboard도 현재 query/local filters를 명시한다. 실제 다른 검색식으로0건이 나온 상태에서 새 링크를 열자 수동 검색식 정리 없이2건으로 돌아왔다. 저장된 Kibana 객체나 사용자 자격·권한을 변경하지 않았다.

기존 작업 트리의 Agent/규칙 정확 일치 필터·Discover/조사 deep link도 관련 코드와 함께 검토한다. 숫자 문자열의 앞자리0 보존, 허용 필드 외 거부, late response 무효화, 선택/응답 일치 검사를 유지한다. 원천 미확인·실제 판정·AI 검토·조치 승인을 승격하지 않는다.

ELK의 SSH 문서만 신규 업무 `75fce098-5f43-42fd-8797-c27da3d623d4`에 접수했다. revision2 WAITING·인텔리전스·실제 보고서10162 bytes를 확인했다. 이전61 journal records는 그대로이고 이번 업무의2개만 추가돼63이다. 보고서에는 별도 실제 대조 결과와 미확인을 기록했고 모델 생성·조치·승인0을 유지했다.

## 실행 창·오류·원복

기존 ELK3종이 중지된 상태에서 동일3개 볼륨의 read-only cold 사본을 새로 확보했다. 같은 컨테이너 ID·image digest·볼륨·bridge·localhost HTTPS9201/5602·ES heap2GiB를 유지했다. 동일 source/private SHA와 보존 native Logstash 설정 검사 영수증을 재대조했다. 새 native 설정 검사를 수행했다고 주장하지 않는다.

기존 표준 실행기의 새 30분 창 종료 기한은 UTC `2026-11-30T16:07:39.731381+00:00`다. 처음 receipt 디렉터리가 없어 입력 단계에서 BLOCKED였고 컨테이너를 시작하지 않았다. 디렉터리를 준비한 후 같은 기한·같은 설정으로 재개했으며 첫 실패 기록은 보존했다. ES green/Trial, Kibana ready, Logstash collector AVAILABLE을 확인했다. RAM5GiB·C30GiB·I15GiB·ES data 절대1GiB 조건은 완화하지 않았다.

재기동 뒤 과거124개 record는 기존 ONLINE ±600초 조건으로 오류 stream에 분리됐다. native aggregation은 모두 `ONLINE_SOURCE_TIME_OUTSIDE_600_SECONDS`였다. 과거 자료를 새 실시간 경보로 승인하지 않았고 offset/PQ를 되감거나 오류 기록을 삭제하지 않았다. 처음 미래 종료 시각을 넣은 조회의503도 유지하고, 현재보다 이른 동일 선택으로200을 확인했다. 이를 서비스 재기동 성공으로 바꾸지 않았다.

실행 창 최종 상태: **STOPPED / DEADLINE_REACHED**, 실행기 exit0. UTC `2026-11-30T16:08:03.134319+00:00`의 ENDED는 소유3종 모두 observed_stopped=true다. 이후 native inspect에서도 ELK3종 정지·Wazuh3종 실행·동일3개 데이터 볼륨 존재를 확인했다. 볼륨·오류·offset·PQ·업무·이전 FAIL은 보존했다. 표준 콘솔은 소유 stop-file로 정상 종료한 뒤 같은 업무 설정의 ELK default-off·model-off로 복귀했다. bootstrap200의 elk_reader_configured=false/model_started=false, collector-runtime503/NOT_CONFIGURED를 확인했다. 만료된 Wazuh reader는 UNAVAILABLE로 유지했다. 경로를 잘못 입력한 최초 collector 조회404도 private 기록에 남기고 정확한 경로의 결과와 구분했다. Victim의 검증된 canonical 수집 개선은 유지한다.

## 검증 범위와 다음 단계

최종 영향 시험은 **133 PASS / 0 FAIL / 0 SKIP**이며 EV-AUTH-004에 기록한다. fragment10·이전 UI72는 이 묶음에 포함되므로 합산하지 않는다. Node 구문·영향 Python Ruff 검사도 통과했다. native Agent 설정 검사·실제 두 입력·원천/Manager/Indexer/ELK/화면/보고서 양성은 합성 검사와 별도다.

전체 무손실·다른 journal 서비스 전부·재시작 중 모든 로그·실제 반복 실패의 새 임계값·침해·정밀 지연·PCAP/Suricata/Snort·AI 생성·전체 E2E·릴리스는 미인수다. 기존 gate SHA `a719ee5bfe9ca0c711c766d139e11201afa81137901bc38b6da28d03fb985be7`, 제한 PASS10/BLOCKED4와 이전 FAIL을 유지한다. IMPLEMENTATION IN PROGRESS.

Evidence: EV-AUTH-004. Git: main, 기반 fd2a228, 이 문서의 추가 커밋 이력 참조.
