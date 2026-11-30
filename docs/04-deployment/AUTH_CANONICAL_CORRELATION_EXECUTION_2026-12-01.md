# 중복 제거 후 실제 인증 상관 조사

Status: **PASS — 고정 인증 묶음·18행 원천/Manager/Indexer metadata 대조·상관 조사·보고서·표현 개선 범위**. 전체 인증 튜닝·Core·E2E·릴리스는 미인수다.

## 실행과 관측

기반 `4bd09a0`의 canonical SSH 수집 개선을 유지했다. 새 SSH 관리 연결에서 설치 Agent 설정 SHA `d348a31b67ade20b69feb58e7a1146aea414a84ad6b33f82920b03dcd823be14`와 Agent active, sshd/PAM/NSS·자동 ban 서비스 상태를 재확인했다. 고정 known_hosts/RejectPolicy·Gateway 경유로 기존 VMware Attacker10.77.20.20→Victim10.77.30.20만 사용했다. VM·네트워크·방화벽·sshd·Manager 규칙·고정 버전·모델은 바꾸지 않았다.

UTC `2026-11-30T16:11:36.365958+00:00`~`16:12:00.708311+00:00`에 유효 사용자 단일 실패1회·정상 대조1회·비존재 사용자 실패8회를 고정해 **한 번** 실행했다. 총 password 호출10·auth_none0·자동 재시도0·keyboard fallback0·쉘/명령 실행0이다. 정상1회 허용·실패9회 거부를 확인했고 각 trial channel과 관리 SSH를 닫았다. 관리 SSH는 시험 요청 횟수와 별도다. 원격 명령은 새 정책 조회와 원천 대조뿐이며 변경 명령은 없다.

같은 Manager alerts.json inode의 고정 append 구간에서 Agent002·sshd·출발 IP10.77.20.20의18개 경보를 선택했다. 전부 `/var/log/auth.log`이고 journald 사본0이다. 각 full_log는 서로 다르고 Victim auth.log의 동일 행과 각각1개씩 일치했다. 이는 해당 구간의 연결 증거이며 전체 유실0·모든 수집기의 무중복 보장은 아니다.

| 구분 | 요청/출력 수 | native 분류 |
|---|---:|---|
| 유효 사용자 실패 | password1, 실패 로그1 | 5760/5 1개 |
| 정상 대조 | password1, 성공 로그1 | 5715/3 1개 |
| 비존재 사용자 실패 | password8, Invalid user8행 + Failed password8행 | 5710/5 15개 + 5712/10 1개 |

설치 규칙 SHA는 `4c360a2693ded4dc272ff91d83e411a674bb185b52b7b6b480f81afe71b3b430`으로 기존과 같다. 5712는 frequency8/timeframe120/ignore60·same_source_ip·if_matched_sid5710이다. **중복 제거 후에도 요청 하나가 서로 다른 SSH 메시지를 남긴다.** 따라서 frequency8·firedtimes·경보 수를 비밀번호8회 임계값이나 침해 판정으로 바꾸지 않는다. 이번에 실제5720/5763은 관측되지 않았으며 양성 인수를 추가하지 않았다.

상관 경보는 Manager ID `1796055108.271782`, 기록 시각 `2026-11-30T16:11:48.154+0000`, 규칙5712/10이다. 원천 행 SHA(UTF-8, LF 제외)는 `34cdc53b81ae9ebc1b95aad392da63aecbcd992eaca577649736a374837db759`다. Manager JSON LF record hash와는 다른 대상이며 실제 record hash와 Indexer ID는 EV-AUTH-005 summary에 구분해 기록했다.

## Indexer·조사·구현

기존 CA·hostname·leaf pin의 Indexer9200에서 위18개 정확 ID·Agent002·고정 시각 구간만 metadata 조회했다. HTTP200/total18, ID·Manager 시각·규칙/level·Agent id/name·경로·decoder·요청한 srcip/srcport를 모두 대조했다. 앱 reader 권한·만료·role을 바꾸지 않았다. 첫 호출의 import 경로 오류는 네트워크 호출 전 실패였다. 후속 응답의 최초 검사는 조회하지 않은 Agent ip까지 전체 dict로 비교해 실패했다. **동일한 보존 응답의 요청된 projection만** 정합화했고 원 실패·응답을 보존했다. 재조회·새 인증 시험은 없다.

실제8878 수집 UI에서5712의 ‘반복 실패 상관’ 접수를 확인했다. 새 업무 `0f4a0574-d2e1-4e45-aefd-a2b9cdf0e93b`/관측 `obs-35966b118692394f54181886562a64cac2a5a65516ca5d9ece03094f5b9f7220`을 등록하고 revision2 WAITING으로 사실과 한계를 보존했다. 인텔리전스·자산 후보·관련 과거 사례는 현재 신원·사건 귀속·침해와 구분했다. source NOT_VERIFIED·UNRESOLVED·LOCAL_SELF_REPORTED·조치/승인0을 유지했다.

실측에서 드러난 ‘한 요청→여러 SSH 로그’ 경계를 수집 limitations·인텔리전스 unknowns·AI source-derived 요약에 명시했다. 실제 업무의 인텔리전스를 AI 입력으로 준비한 결과에도 같은 경계와 미확인이 포함됐다(201자 요약). 이는 입력 준비이며 **새 모델 생성은0**이다. 기존 모델 초안·검토·FAIL은 보존했다.

구현 묶음 후 관련 **144 PASS / 0 FAIL / 0 SKIP / 1 deprecation warning**, Ruff 통과다. 시험은 인증 projection·privacy·업무/API/UI·인텔리전스·AI 입력 계약의 합성 검사이며 실측 요청 수와 합산하지 않는다. 소유 콘솔만 stop-file로 정상 종료한 뒤 표준 실행기로 같은 journal·model-off·ELK-off 구성으로 재기동했다. 실제 UI에서 개정1 보존과 새 안내를 확인한 뒤 개정2·다운로드 보고서10353 bytes/SHA `51d0f32d6a3786b8a5af0442f36fab6d3e0beb2675a78e5960142f3e2fdafa62`를 확인했다. 이전63 journal records가 그대로이고 새 업무2개만 추가돼65다.

## 남은 범위

ELK3종은 직전 실행 창 종료 후 그대로 정지했다. 이번 새18개 경보의 ELK/Kibana 양성을 주장하지 않는다. PCAP·Suricata/Snort·정밀 시계/지연·정상 트래픽 전체 회귀·독립 요청 임계값·실제 침해·전체 튜닝·릴리스는 미확인이다. 새 검증 프레임워크·서비스·모델·다운로드는 추가하지 않았다. 초기 로컬 PowerShell quoting 실패도 실제 SSH 실행 전 실패로 구분했다.

기존 gate registry SHA `a719ee5bfe9ca0c711c766d139e11201afa81137901bc38b6da28d03fb985be7`, 제한 PASS10/BLOCKED4와 이전 FAIL을 유지한다. 후속 제품 작업은 보존 인증·웹·AI Gateway 관측을 교대 요약/조사 타임라인으로 연결하고 조사 종료·개선 후보의 실제 남은 항목을 줄이는 것이다. 이번과 동일한 인증 시험을 인수 범위 확대 없이 다시 반복하지 않는다.

Evidence: [EV-AUTH-005](../../evidence/EV-AUTH-005/metadata.md). Git: main, 기반4bd09a0, 추가 커밋 이력 참조. IMPLEMENTATION IN PROGRESS.
