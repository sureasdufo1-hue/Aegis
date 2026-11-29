# ADR-024 — 실측 ELK SOC 관제 첫 배포

Date: 2026-11-29 Asia/Seoul. Status: **ACCEPTED — A안**.

Decision authority: 현재 대화 사용자 직접 선택 “A안 승인: ELK 3종·30일 Trial 진행 (권고)”. 승인 내용 기록이며 정확한 사용자 클릭 시각을 추정하지 않는다.

Supersedes: 미승인 ADR018의 ES 단독 활성화/Trial 후보를 아래 구체적인3서비스 첫 배포 범위로 대체한다. 원 후보와 과거 미기동/FAIL 기록은 보존한다. 승인 결정과 실제 기동·보안·수집·화면 인수는 별개다.

## 결정이 필요한 이유

사용자는 실제 로그가 들어오는 ELK SOC 대시보드를 우선 목표로 선택했다. 구현은 진행한다. 다만 기존 [ADR018 후보](ADR-CANDIDATE-018-ELASTICSEARCH-ACTIVATION.md)의 유한 Trial과 Logstash의 기존8.17.3 pin 변경은 아직 선택되지 않았다. AGENTS.md §25의 **“Only an approved ADR may redefine the baseline.”**에 따라 이 두 선택과3서비스 기동 범위를 적용 전에 확정한다. 새로운 반복 승인 단계나 완료 판정을 만들기 위한 문서가 아니다.

## 선택안

| 안 | 구체적인 결정 | 결과/한계 |
|---|---|---|
| A — 권고 | ES·Kibana8.19.20 유지, Logstash8.17.3→8.19.20 정합; 아래 정확한3서비스·별도 볼륨·내부망·loopback 바인딩과 명시적인30일 Trial의 Lab 활성화 | 실제 적격성·license/만료·FLS·보안/자원 admission 확인 후 순서대로 배포. 영구 라이선스·구매·자동 갱신·전체 Release는 승인하지 않음 |
| B | 소스 구현과 기본 off를 유지하고3서비스/Trial 기동 보류 | 실제 ELK 관제 연결·native 화면/지속 수집 인수는 BLOCKED |

A를 채택하며 ADR018의 ES 단독 후보를 이 구체적인 첫 ELK 배포 범위로 대체한다. 기존 승인 모델·VMware·Suricata8.0.6·Snort3.12.2.0/libDAQ3.0.27·Wazuh4.14.7·ATT&CK19.2는 바꾸지 않는다. Basic으로 FLS를 제거하거나 admin을 앱 reader로 사용해 우회하지 않는다.

## 정확한 배포 대상

[후보 Compose](../../infrastructure/elk/approved-profile/docker-compose.yml), profile `elk-review`, project `soc-elk81920`를 사용한다. 실제 적용 전에 렌더링된 source·private 경로·이미지/CA·볼륨/포트 일치를 확인한다.

| 대상 | 이미지/바인딩 | 자원·저장 |
|---|---|---|
| soc-elasticsearch-81920 | 승인8.19.20 + 기존 RepoDigest e4797708…;127.0.0.1:9201→9200 | heap4GiB·limit6GiB; soc-es81920-validation-data |
| soc-kibana-81920 | Kibana8.19.20;127.0.0.1:5602→5601, HTTPS | limit2GiB; 새 soc-kibana81920-data |
| soc-logstash-81920 | Logstash8.19.20; 외부 수집 포트 없음 | heap1GiB·limit3GiB; 새 soc-logstash81920-data; 기존 Wazuh 로그 volume 읽기 전용 |

네트워크는 내부 `soc-es81920-validation-net` 한 개다. Wazuh host9200·443·1514/1515·Manager API, 기존8878 콘솔, 구 ELK container/volume은 변경하지 않는다. 새 Kibana/Logstash 정확 버전 이미지는 없으면 필요한2개만 받아 RepoDigest를 기록하고 실제 기동본을 대조한다. `latest`, 전체 이미지 업그레이드, 자동 pull/restart는 없다.

## 데이터·권한 범위

1. 첫 수집은 `/var/ossec/logs/alerts/alerts.json` 한 경로다. 원 Wazuh 수집·로그·원문을 수정하지 않는다. 기존 uid/gid/읽기권한을 확인하고 추가 그룹으로 읽기만 허용하며 root로 우회하지 않는다.
2. 새 ES에는 허용된 typed metadata와 원 레코드 hash/식별자만 보낸다. event.original/full_log/payload·자유문·자격·개인정보를 복사하지 않는다. 원문 참조/manifest 인수와 full UnifiedSecurityEvent는 이 fragment로 대체하지 않는다.
3. 원천 profile의 source binding·허용 Agent/Manager·출처·ONLINE/OFFLINE_REPLAY·SHA를 명시한다. 원입력은 신뢰 metadata를 덮지 못한다. 소스 시각과 실제 수신 시각을 분리하고 누락값/판정/국가/좌표를 만들지 않는다.
4. 대상은 `logs-wazuh.alert-default`, 별도 digest-only 오류 대상 `logs-wazuh.ingest_error-default`다. strict mapping/stream은 먼저 준비하고 writer는 자동 template/index 생성·수정·삭제 권한을 받지 않는다. 안정된 source binding+레코드 식별로 재수집 중복을 배제한다.
5. writer·Kibana service·대시보드 reader를 분리한다. reader는 검토한 정확한 backing·필드·기간·만료 범위에서 읽는다. 실제 FLS 양성/음성과 거부를 확인하기 전 인증/보안 PASS로 판정하지 않는다.
6. 기존 사건·자산·AI 검토/보고서와의 연결은 원 이벤트 ID·hash·시각 범위로 결속한다. 새 모델 기동·추론·자동 조치는 포함하지 않는다. same-IP만으로 사건을 합치지 않는다.

## 초기 자원·실행 범위

첫 기동 직전 host free RAM≥16GiB·C free≥30GiB·I free≥15GiB, Docker/WSL 예산과 기존 Wazuh 건강·명시한 포트/이름/새 empty volume을 확인한다. 이는 이번 후보의 보수적 admission이며 제품 용량/성능 보장이 아니다.3서비스 메모리 limit 합계11GiB이며 host 가용RAM과 Docker 상한은 중복 합산하지 않는다.

첫 native 인수는 최대45분의 소유 관측 창과 새 ES 저장 증가1GiB 한도에서 한다. host free RAM<5GiB·C<30GiB·I<15GiB·데이터 증가>1GiB·인증/원문노출/범위 위반이면 새 작업을 중단하고 이번 소유3서비스만 정상 정지한다. 시간/용량 제한은 관측을 통해 집행하며 강제 volume quota나 영구 무손실을 주장하지 않는다. 기존 원문 보존·불확실 결과·로그/사본/새 볼륨은 유지한다.

기존 원문 저장16문서/32MiB 인수 경로는 이 실행에서 호출하지 않는다. 대신 새 metadata 수집의 수신 시각·건수·실제 증가량·파싱 실패·재시작 중복을 관측한다. 지속 운영의 보존/용량 예산은 그 결과를 바탕으로 명시하며, 무제한 재수집·자동 삭제·전체 수집 확대를 이 승인으로 추정하지 않는다.

## 실제 완료 조건과 원복

- 실제3서비스·TLS·license/FLS·전용 권한을 먼저 확인한다.
- 새 실측 경보가 source→선택 ES 문서→같은 기간/필터의 Kibana 수치·상세→기존 조사/보고서로 이어져야 한다.
- 실측/보존/합성/미확인·수신문서/고유탐지·AI/분석가/조치 승인을 구분한다. 조회 실패는 null/미확인이며0건/RED로 오판하지 않는다.
- 같은 source 재수집·기동 후 중복·수집 중단/파싱 실패의 수치가 정직해야 한다. 그래프 객체 개수나 green만으로 PASS를 선언하지 않는다.
- 실패 시 소유3컨테이너만 정상 정지, 새 볼륨·offset·검토/오류/사본 보존. 기존 Wazuh·VM·콘솔·구 ELK에는 정지/삭제/마이그레이션을 하지 않는다.

승인 시점 상태는 소스 준비이며 native ELK 관제는 **BLOCKED / NOT VERIFIED**다. 기존 FAIL과 정식10 PASS/4 BLOCKED를 유지한다.
