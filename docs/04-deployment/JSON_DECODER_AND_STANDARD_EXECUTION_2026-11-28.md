# JSON decoder 필드 한계와 표준 실행 경로 정합화

2026-11-28 KST. **이번 decoder 수정·기존 운영 volume을 유지한 표준 배포·host 실행 전환은 한정 PASS**. 같은 실측 입력의256→504개 복구, 새 오류 구간, 새 웹 로그 한 경로와 실제 UI를 확인했다. 전체 프로젝트는 **IMPLEMENTATION IN PROGRESS**다.

승인 VMware 구조·네 역할·세 zone·무L3 패시브 센서, Suricata8.0.6·Snort3.12.2.0/libDAQ3.0.27·Wazuh4.14.7·승인 모델/런타임을 유지한다. 새 포트·네트워크·제품·Docker socket mount·모델 호출을 추가하지 않았다. [앞선 웹 한 건의 전달 PASS](WEB_LOG_COLLECTION_EXECUTION_2026-11-28.md)와 운영 로그의 JSON 오류를 구분한다.

## 원인과 변경 전 실측

앞선 Manager 운영 로그에서 `Too many fields for JSON decoder`가 반복 관측됐다. 이번에 보존된 실제 Suricata stats 표본을 대조했으며 dynamic field504개와 기존 decoder 한계256개의 차이를 확인했다. 변경 전 같은 표본의 native logtest는256개만 반환해248개가 누락됐다. `stats.detect.alert`, `stats.detect.alert_queue_overflow`, `stats.detect.alerts_suppressed` 등 선택 후반 필드도 반환되지 않았다.

이 native 명령은 exit0이었지만 필드가 모두 해석됐다는 뜻은 아니었다. **exit0·규칙 발생·서비스 실행을 전체 JSON 디코딩 PASS로 사용하지 않는다.** 이 결과는 같은 보존 실측 입력의 오프라인 재현이며 새 실시간 경보가 아니다. 별도 alert 표본의52개 필드·기존 규칙100100 관측도 비교 자료로 보존한다. 모든 운영 오류 행이 이 stats 표본과 같은 원인이라고 확대하지 않는다.

고정 Wazuh4.14.7의 [JSON plugin 소스](https://raw.githubusercontent.com/wazuh/wazuh/v4.14.7/src/analysisd/decoders/plugins/json_decoder.c)는 상한을 넘은 각 필드를 건너뛰고 오류를 남기며 순회를 계속한다. 따라서 오류248행은 이벤트248건 손실이라는 뜻이 아니다. 이 표본에서는 후반248필드가 누락됐다. [같은 버전 기본 설정](https://raw.githubusercontent.com/wazuh/wazuh/v4.14.7/etc/internal_options.conf)의 기본256·허용32–1024를 확인했다.

기존 vendor internal options를 바꾸지 않고 [local internal options](../../wazuh/config/local_internal_options.conf)에 `analysisd.decoder_order_size=512` 하나만 선언했다. 이는 관측504개에 여유8개를 둔 한정 증가다. Agent 수집을 줄이거나 stats·과거 오류를 삭제하지 않았다. 임의의 미래 JSON 크기·전체 이벤트 무손실·성능을 보장하지 않는다.

## 표준 배포와 실제 적용

[canonical Wazuh Compose](../../wazuh/docker/docker-compose.yml)에 아래 세 개의 개별 read-only bind를 선언했다. 모두 `create_host_path:false`이며 기존 rules/decoder 디렉터리나 vendor internal options 전체를 가리지 않는다.

| 저장소 원본 | 목적 |
|---|---|
| `wazuh/decoders/soc_python_http.xml` | 앞서 한정 실측한 Python HTTP access decoder |
| `wazuh/rules/soc_web_access.xml` | 정보성 규칙100130과 정확한 Agent/journald 조건 |
| `wazuh/config/local_internal_options.conf` | JSON dynamic field 한계512의 로컬 override |

[호환 Compose 진입점](../../infrastructure/docker/docker-compose.wazuh.yml)은 같은 canonical 파일을 include한다. 기존 Manager에 수동으로 복사된 파일이 있다는 사실에 의존하지 않고 새 배포의 소스에도 같은 세 파일이 연결되게 했다. [좁은 배포·원복 절차](../../wazuh/docker/README.md)를 따른다.

적용 전 현재 Manager와 저장소의 기존 local rules는 각각3,908B, SHA-256 `da0fb41f32441ada34d674b94db1765c08a074998a06f52d0857f95d3ec754f7`로 같았다. 이전의 차이 가능성은 현재 divergence 사실로 기록하지 않는다. 기존 입력과 실제 해석한 Compose의 mount·환경·포트·메모리·네트워크 보존을 대조하고 native 문법 검사를 거쳤다.

21:51 KST 차수의 표준 Compose 실행은 Manager만 재생성했고 Indexer/Dashboard의 container ID는 유지됐다. 기존 private 입력과 운영 volume을 유지하고 새 파일 세 개의 mount를 추가했다. 적용 영수증의 PASS 범위는 **재생성과 mount 확인**이며 디코딩 완전성·로그 전달·서비스 전체 건강이 아니다. 최초 적용 시도의 BLOCKED 영수증도 보존했으며 당시 설정 쓰기·컨테이너 변경 시도는 없었다.

## 표준 host launcher

기존 private 회차별 launcher 대신 추적 가능한 [run_soc_console.py](../../scripts/run_soc_console.py)와 [bootstrap](../../dashboard/bootstrap.py)을 표준 진입점으로 준비하고8878로 전환했다. 신뢰된 로컬 실행 주체가 명시적으로 선택한 설정만 사용하며 private 설정 내용·자격·보관 경로를 공개하지 않는다. HTTP 요청으로 실행 파일·저장소·원천·명령을 선택하지 못한다.

등록된 역사 사례/AI 자료는 선택적 기능이다. 해당 자료나 후보를 확인하지 못하면 기능을 `UNAVAILABLE`로 표시하며 Manager 운영 로그 읽기를 함께 중단하지 않는다. 표준 실행기 자체는 VM·모델·Docker 서비스를 기동하거나 권한·방화벽을 바꾸지 않는다. Docker 읽기는 기존 host CLI를 통한 고정 경로이며 Docker socket을 앱에 mount하지 않는다.

전환 전 분리한 포트에서 정상 자료 구성과 선택 자료 실패 구성을 확인했다. 선택 자료 실패는 의도적으로 없는 adapter를 지정한 구성 시험이며 실측 장애로 표시하지 않는다. 정상 구성의 기존 사건/자산 비교는 같았고, 선택 자료가 실패한 구성에서도 실제 collection read는 AVAILABLE이었다. bootstrap의 `CONFIGURED`는 등록 상태이며 `runtime_verified=false`를 유지한다.

8878의 표준 실행 전환 뒤 기존 사건 응답47,015B·자산 응답1,943B가 변경 전과 byte 단위로 같았다. 기존 업무·AI 검토·모델 lock·정식 gate ledger·EV-WAZUH-010도 SHA가 같았다. 실제 브라우저에서 수집 조회와 채널 필터를 조작해 Agent001/002 Active 및 새 웹 규칙100130의21:56:23 KST 행을 확인했다. TTL60초·미확인 원천·승인 경보 제외 표시는 기존 계약을 유지하며 이번 UI 확인이 전체 센서 건강의 PASS는 아니다.

## 적용 후 실측

같은8750B stats 원문 SHA `40c88990b948d22479d42b176272e8765a4e0793b3d0aa5f0bf43dc94cea8c11`의 native 반환 필드는256→504개였다. 후반 선택5개 필드가 모두 복구되고 정보 규칙86600은 같았다. 같은 alert 원문은52필드·규칙100100으로 유지됐다. logtest는 보존 원문 재현이며 실시간 신규 경보 수에 넣지 않는다. CLI stderr의 오류0을 server 로그 오류0의 대용으로 사용하지 않았다.

21:55:46.579–21:56:33.049 KST 약46.47초 동안 같은 ossec.log inode/offset 이후 추가 byte0·새 JSON 오류0·새 ERROR0이었다. 그 구간 Manager 수신233→383, decoded232→382, dropped0→0과 모든 보고 queue usage0.00을 함께 확인했다. Sensor Agent의 해당 구간을 포함하는 분당 통계에서도 EVE 수집이 지속됐다. 약18분의 Sensor 전후 비교에서는 EVE 누적588→740·파일1,205,358B 증가·Agent connected/buffer0·collector drop0이었다. 이 두 시간창은 다르므로150/152를 손실률로 계산하지 않는다. 서로 다른4MiB sliding tail의 stats472/474도 누적 건수가 아니다. 원천·키·설정 보존을 대조했으며 전역 archives는 켜지 않았다. 개별 live stats의 Manager 필드 전체를 원문별로 추적했다는 주장은 하지 않는다.

Manager container는 이전312.5MiB/2GiB, 변경 후508.5MiB/2GiB로 관측됐고 후행 analysisd RSS는90,916KiB였다. 재생성 전후 부하가 같지 않으므로 차이 전체를 옵션 변경 효과로 단정하지 않는다. 이 옵션은 모든 이벤트의 필드 배열에 영향을 주므로 장기 부하·미래512초과 자료는 미확인이다.

21:56:22 KST Lab 내부 HEAD 요청1회가 HTTP200이었다. Victim 기존 PID952·동일 boot/unit의 journal MESSAGE와 Manager id `1795870583.88937`/Agent002/규칙100130/level3/journald를 대조했다. Indexer 문서 `cw46IqIB88Lf9FBihfa3`(인덱스 `wazuh-alerts-4.x-2026.11.28`)의 원문·metadata와 Manager가 일치했고 CA·hostname·leaf 검증을 유지했다. API와 실제 화면에 같은 Agent·규칙·시각이 표시됐다. `source_review=NOT_VERIFIED`, `counts_as_accepted_alert=false`, 침해 판정 미확인은 유지했다.

## 구현 묶음 확인과 남은 인수

소프트웨어 영향 검사는 두 묶음에서 각각 **74 passed**, **16 passed**였다. 두 실행의 개수는 별도 묶음이며 전체 프로젝트 인수 수치로 환산하지 않는다. lint 최종 결과는 `All checks passed!`였다. 최초 lint/적용 실패와 이전 웹 실측01–03 FAIL은 별도 원본으로 보존한다. 경고를 해결하기 위해 승인 버전을 자동 업그레이드하지 않았다.

| 항목 | 현재 결과 | 범위 |
|---|---|---|
| 변경 전 stats의256개 반환·248개 누락 | FAIL | 보존된504개 필드 표본의 native 오프라인 재현 |
| 표준 실행/배포 관련 소프트웨어 검사 | PASS |74개 및16개 묶음·최종 lint |
| Manager 표준 Compose 적용·세 read-only bind | PASS | 구성 보존·Manager만 재생성·mount 관측 |
| 표준8878 진입점 전환 | PASS | 정확한 소유 PID/명령 대조 후 전환·기존 사건/자산 응답 byte 동일 |
| 변경 후 동일 stats/alert의 native 필드·규칙 대조 | PASS | stats504/후반5개 복구·alert52/규칙100100 유지 |
| 새 운영 로그 구간의 JSON 오류 | PASS | 약46.47초·새 오류0·수신150 증가의 한정 구간 |
| 새 정보성 웹 로그 경로 | PASS | journal→Agent002→Manager→동일 Indexer 문서→API/브라우저 |
|8878 실제 UI·기존 자료 보존 | PASS | 수동 조회/채널 필터·같은 웹 행·기존 사건/자산/검토/업무 SHA 보존 |

초기 native helper는 CLI에 server 오류가 나올 것으로 잘못 기대해 assertion FAIL이었다. 출력256필드와 누락 사실은 이미 저장됐으며 helper 기대만 수정하고 해당 기록을 덮어쓰지 않았다. 첫 Compose admission은 문자열/정수 메모리 표현 차이로 변경 전에 중단됐으며 기존 영수증을 보존했다. trace helper 생성의 로컬 인용문 SyntaxError도 서비스/요청을 실행하지 못한 단계로 구분한다. 이런 실행 실패를 후행 PASS로 소급 변경하지 않는다.

원본 사건·AI 검토/업무 이력·이전 실제 웹 FAIL·정식 gate9 PASS/5 BLOCKED와 전체 SIEM/E2E/Release 상태는 유지한다. 이번 정상 웹 요청이나 INFO banner는 침해 입증이 아니다.

## Phase Result

Phase: JSON decoder 한계 수정과 표준 실행/배포 경로 정합화  
Status: **PASS — 이번 decoder 수정과 기존 배포/host 실행 경로의 한정 인수**

### Completed

- 실제 stats 표본504개와 기존 native 반환256개·누락248개를 구분해 원인을 재현했다.
- decoder 한계512의 로컬 override와 표준 Compose의 세 파일 bind를 추가했다.
- 기존 설정/구성 보존을 대조하고 Manager만 표준 구성으로 재생성했다.
- 표준 host launcher로8878을 전환하고 선택 역사 자료와 운영 로그 읽기의 기동 의존성을 분리했다.
- 영향74개·16개 검사와 최종 lint 성공을 원본 결과에서 확인했다.
- 같은 stats504개 복구·alert 분류 유지, 새 오류0 구간, 실제 웹 로그 한 경로와 브라우저 표시를 대조했다.

### Runtime Values

- Primary SIEM Wazuh4.14.7, 관측 stats dynamic field504, 변경 전 native 반환256, 로컬 override512.
- 표준 host 콘솔8878·loopback. 기존 Manager 포트·네트워크·자격/TLS 입력 유지.
- 적용21:51 KST Manager만 재생성. 이후 Agent001/002 Active, 웹200/규칙100130, Manager508.5MiB/2GiB 관측.

### Tests

- 변경 전 native 표본: 필드 누락 **FAIL** 보존. 명령 exit0과 구분.
- 소프트웨어74개·16개·최종 lint: 해당 범위 **PASS**.
- 적용 후 native·새 오류 구간·실제 UI: 위에 적은 입력/시간창/경로만 **PASS**.

### Evidence

[EV-WAZUH-011](../../evidence/EV-WAZUH-011/metadata.md)의 선별 결과와 SHA manifest를 따른다. 보호된 원문·사본·변경 전후 native 출력·운영 구간·구성 admission·적용·실패 영수증은 private runtime에 보존한다. 공개 자료에는 원문·자격·private 설정을 복사하지 않는다.

### Issues

512초과 미래 JSON·장기 부하·모든 로그 무손실·빈 volume 초기 배포·깨끗한 checkout의 전체 실행은 NOT VERIFIED다. 선택 역사 adapter는 명시한 private 자료에 의존하며 source 자체로 해당 자료를 배포하지 않는다. AI 신규 생성은 이 host profile에서 비활성이고 기존 초안/검토/보고서 읽기를 유지한다.

### Changes

표준 bootstrap/host launcher, Manager 세 개의 개별 read-only bind와 로컬512 옵션. 기존 local rules·Agent 등록 key·VMX·방화벽·제품/모델 pin·원 판정/AI 검토는 유지한다. 실제 적용은 Manager로 한정하며 Indexer/Dashboard를 재생성하지 않았다.

### Git

Branch: main  
Commit: 이번 commit/stage/push 없음  
SHA: 기존 HEAD `3db8b8af434e824f664f72f4a31957a8afa9f00d`. 기존 다수 변경/미추적 파일은 보존했다.

### Gate

Gate: 이번 decoder 수정과 표준 실행의 적용 후 인수  
Result: **PASS — 위 한정 범위**. 정식 gate ledger의9 PASS/5 BLOCKED는 수정하지 않았으며 전체 운영 인수로 확대하지 않는다.

### Next Phase

정리한 표준 host/Compose 진입점으로 기능 구현을 이어간다. 새 수집 원천을 연결할 때 원천 신원·시각·동적 필드 수와 독립 장애 범위를 확인한다. 새로운 필드 초과가 관측되면 원천을 귀속한 뒤 정책을 재검토하며 무조건 상한 확대·원문 삭제로 대응하지 않는다.
