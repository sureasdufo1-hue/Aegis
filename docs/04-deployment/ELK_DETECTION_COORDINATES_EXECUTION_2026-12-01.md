# ELK 탐지 좌표 전달 보완 실행 결과

Phase: 수집 metadata → 조사 문맥·보고서의 탐지 좌표 전달

Status: PASS — 아래 한정된 실측 경로. 전체 SOC는 IMPLEMENTATION IN PROGRESS.

## 변경과 원인

실제 Manager JSON은 EVE 포트·SID·revision을 십진 문자열로 제공했다. 기존 투영기는 JSON 정수 포트만 허용하고 원천 시각·SID·protocol을 선택하지 않아 이후 사건 비교에 필요한 좌표가 사라졌다. Manager 시각이나 Wazuh 규칙 ID를 대신 사용하지 않았다.

[설계 문제 기록](../02-architecture/DESIGN-ISSUE-ELK-DETECTION-COORDINATES-2026-12-01.md)에 따라 기존 HASH_ONLY envelope 안에 선택적인 `SURICATA_ALERT_COORDINATES_V1` 하위 계약을 추가했다. JSON decoder·suricata 그룹·alert 구조가 있는 경우에만 EVE 시각/SID/rev와 제한된 protocol을 선택한다. 십진 문자열은 정규 형식과 범위를 확인해 정수로 바꾸며 공백·부호·소수·선행 0·범위 초과는 생략한다. ONLINE 원천 시각에는 ±10분 조건을 적용한다.

엄격 ES template와 기존 backing index에 선택 필드를 추가하고, 기존 reader role에는 해당 네 필드만 추가했다. 문서 ID·create-only·원문 해시·기존 시각 역할·과거 None 관측은 유지한다. 기존 문서를 덮어쓰거나 재색인하지 않았다. 조사 문맥·인텔리전스 카드·보고서·수집 화면은 계약 marker가 있는 자료에만 새 좌표를 표시한다. 원문·payload·자유 서명은 복사하지 않는다.

## 실측

- 승인된 기존 ELK 8.19.20 이미지·컨테이너 ID·볼륨·localhost TLS 포트 유지. ES heap 2GiB 유지. VMware/IDS/Wazuh/모델 변경 없음.
- 기동 전 C: 78.81GiB, I: 35.21GiB 여유 확인. 기존 실행기의 RAM·저장소·TLS·시간 제한 유지.
- 기존 Logstash 이미지의 전체 설정 검사: exit 0, `Configuration OK`. 별도 임시 경로에서 검사했고 기존 PQ/sincedb는 쓰지 않았다.
- 기존 실행기의 ES readiness 직후, Kibana/Logstash 기동 전에 template·mapping·role을 백업하고 추가 필드만 적용했다. 실행기 자체는 수정하지 않았다.
- 승인된 Lab의 `10.77.20.20:50655 → 10.77.30.20:80`에 제어된 User-Agent를 넣은 HEAD **1건**: HTTP 200, 응답 body 0바이트. 실제 scanner 실행이나 외부 대상 접근 없음.
- Sensor EVE 경보 1건: SID **9000011**, rev **3**. 동일 Manager 레코드의 SHA-256과 ELK 문서의 source-record SHA-256 일치.
- EVE 원천 시각: `2026-11-30T21:25:55.458057000Z`.
- Manager 기록 시각: `2026-11-30T21:25:56.495Z`.
- ELK 수신 시각: `2026-11-30T21:25:57.923676890Z`.
- 제한 reader의 SID/rev·정수 포트·tcp·원천 시각을 조사 문맥과 Markdown 보고서에서 확인했다. 세 시각은 별도로 보존하며 서로 다른 호스트 시각을 지연 성능 측정으로 해석하지 않는다.
- 원천 검토 `NOT_VERIFIED`, accepted alert `false`, 침해 판정 `UNRESOLVED` 유지. AI 호출·새 조사 접수·조치 실행 0건.

## 검사·중단 기록

관련 pytest **213 PASS / 33 SKIP**, 기존 경고 1건. 로컬 Ruby 부재로 건너뛴 항목을 PASS에 더하지 않았다. Ruff·JavaScript 구문 검사 통과. 별도로 기존 이미지의 JRuby에서 보존 Manager 레코드 1건과 명시적 합성 부정 사례 2건을 실행했다. 이 재생 검사를 실시간 수집으로 표시하지 않았다.

초기 개발 검사 6 FAIL은 새 테스트를 넣으면서 기존 테스트의 후반 assertion 위치를 옮긴 오류였으며 수정 전 로그도 보존했다. 전체 Logstash 설정 검사의 앞선 실패 세 번은 검사 컨테이너 FFI/호스트명, 읽기 전용 PQ, 임시 PQ 용량 조건이었다. 검사 경로만 수정해 재검사했고 운영 PQ를 검사 대상으로 쓰지 않았다.

첫 배포 세션은 필드·권한 적용 뒤 ES가 생략하는 기본 `type: object`와 원본 JSON을 직접 비교한 assertion 때문에 중단됐다. 세 컨테이너의 정상 종료와 실패 기록을 보존했다. 의미상 동등한 object 매핑을 비교하는 배포 확인으로 두 번째 세션에서 적용·조회·전달을 확인했다. 기존 FAIL을 PASS로 덮어쓰지 않았다.

## 종료·원복 범위

두 번째 세션은 stop-file 요청으로 Logstash → Kibana → ES의 같은 컨테이너를 정상 종료했다. 볼륨·기존 문서·PQ/sincedb는 보존한다. 새 코드를 적재한 기본 콘솔은 `127.0.0.1:8878`, AI generation/ELK reader 모두 off로 재기동했고 기존 조사 조회 HTTP 200을 확인했다. 기존 77건 조사 journal SHA-256은 변경되지 않았다.

소스 복구 사본 및 template/mapping/role 적용 전후 자료는 비공개 runtime에 보존했다. 소스·role/template 원복은 보존 사본 기준으로 수행할 수 있으나, 이미 추가한 backing-index 필드는 제거를 위해 재색인하지 않는다. 원복 시 해당 필드를 쓰지 않고 남긴다. 자동 원복이나 데이터 삭제는 실행하지 않았다.

## 근거와 다음 작업

- [EV-INTEL-052](../../evidence/EV-INTEL-052/metadata.md)
- 비공개 실행 자료: `runtime/elk-detection-coordinates-2026-12-01/` (원문·자격 증명·보호 파일을 Git에 포함하지 않음).

이번 PASS는 한 건의 typed 좌표 전달 범위다. 브라우저 실화면·AI 생성·상관분석 판정·동일 PCAP Snort 비교·전체 E2E·릴리스 게이트는 이번 실행에서 검증하지 않았다. 다음 작업은 기존 상관분석 엔진에 새 ELK 좌표를 명시적으로 연결하고, 현재 시간창의 사건 묶음과 조사 화면을 구현하는 것이다. 수집 자료의 원천 승인·침해 판정·AI 검토·조치 승인은 계속 분리한다.
