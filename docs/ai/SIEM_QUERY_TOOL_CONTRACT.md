# 읽기 전용 SIEM 조사 도구 계약

작성일: 2026-11-25 KST. 승인 native Python·Wazuh4.14.7·기존 localhost9200 노출을 유지한다. 이 변경은 소스·합성 입력 회귀이며 실제 SIEM query/계정 생성·권한 변경·서비스 변경이나 AI runtime 인수가 아니다.

`SiemQueryTool()`의 기본 생성·등록은 파일이나 네트워크에 접근하지 않는다. 기존 Mock provider와 orchestrator 등록을 유지한다. 실제 실행은 trusted application의 constructor 설정으로만 준비하며 LLM 도구 인자에 endpoint·CA·계정·password·출처 선언을 노출하지 않는다.

## 전송·인증 경계

- 정확한 endpoint는 `https://127.0.0.1:9200`, 허용 메서드/경로는 `POST /wazuh-alerts-4.x-*/_search`뿐이다. HTTP·다른 host/port·userinfo·추가 경로·localhost 별칭은 거절한다. 기존 Indexer 인증서의127.0.0.1 SAN과 일치하는 경로다.
- 명시 public CA 파일과 그 SHA-256, 실제 leaf DER SHA-256이 필요하다. 지정 CA만 적재한 `SSLContext(PROTOCOL_TLS_CLIENT)`의 CERT_REQUIRED·hostname 검사·TLS1.2 이상을 사용하고 연결 뒤 leaf를 대조한다. 이 확인 전에는 Authorization을 전송하지 않는다. leaf 변경은 caller가 독립 검증해 pin을 갱신해야 하며 자동 신뢰하지 않는다.
- `read_only_username`·password는 caller가 메모리로 제공한다. 기본/관리자 계정을 넣지 않으며 알려진 privileged 이름은 거절한다. password·Authorization·응답 body·예외 원문은 로그나 오류에 출력하지 않는다. HTTP debug는0으로 고정한다.
- **계정 이름이나 소스 flag는 서버 역할의 증명이 아니다.** 별도 reviewed search-only principal과 정확한 index/필드 권한의 실제 인수 전 live 연결은 BLOCKED다. 이 작업은 현재 credential 원본을 읽어 연결하거나 새 계정을 만들지 않았다.
- HTTP proxy 환경변수·redirect·로컬 로그 fallback을 사용하지 않는다. 비200·압축 응답·잘못된 content type·잘린/초과 body는 실패한다. response 상한512KiB, event 상한64KiB, server query timeout2초, 별도 전체 I/O deadline5초다. deadline은 이 호출의 소유 socket만 닫으며 다른 프로세스/연결을 건드리지 않는다.

## 검색·원본 정규화

필수 도구 인자는 IPv4 한 개와 timezone이 명시된 `start_time`/`end_time`이며 밀리초 단위·최대24시간·미래 end 금지다. `limit`은 실제 integer1–25(기본10)이며 bool/string/초과를 조용히 clamp하지 않는다. CIDR·추가 인자는 거절한다.

검색 시간창의 기준은 **Manager 경보 timestamp**이며 실제 확인된 epoch_millis range를 사용한다. 원래 EVE timestamp를 Manager 시간 또는 조회 시각으로 대신하지 않는다. 결과는 다음을 구분한다.

| 값 | 출처 |
|---|---|
| `SecurityEvidence.timestamp` / `observed_facts.eve_timestamp` | 검증된 원본 `full_log` 안의 Suricata timestamp |
| `manager_timestamp` | 실제 Wazuh `_source.timestamp` |
| `queried_at` | 이 로컬 도구가 질의를 시작한 시각 |

`_source`는 id/timestamp/agent/manager/decoder/location/data/full_log/**전체 rule**과 기존 출처 분류기가 사용하는 합성 마커 필드를 명시적으로 요청한다. projection이 SYNTHETIC 선언을 제거해 RUNTIME으로 보이게 하지 않도록 실제 projection을 적용하는 거절/우선순위 시험을 둔다. 기존 Sensor001·soc-sensor, soc-wazuh-manager, JSON decoder와 `/var/log/suricata/eve.json`만 이 계약의 대상이다. 비Suricata host/auth 로그를 TCP/SID86601 등으로 추정해 변환하지 않는다.

전체 EVE와 decoded data의 key·값을 대조한다. Wazuh의 정수/decimal 문자열은 float를 거치지 않고 정확히 비교한다. 중복 JSON key·비정수 SID/port·원문/decoded 불일치·누락·unsupported protocol은 전체 결과를 실패시킨다. 지원 프로토콜은 IPv4 TCP/UDP/ICMP이며 ICMP에는 가짜 port를 만들지 않는다. SID/rev/signature/category/severity와 5tuple은 실제 원문 값만 사용한다.

인덱스는 `wazuh-alerts-4.x-YYYY.MM.DD`의 실제 날짜를 요구한다. 전체 `_index`·`_id`를 보존하고 두 값의 canonical tuple 전체 SHA-256을 evidence ID로 사용한다. 앞8문자나 flow만으로 event identity를 만들지 않는다. 중복 문서·경보 ID, partial/timeout/실패 shard·불일치 hit count는 거절한다. 제한한 검색 결과0은 해당 검색의 무일치이며 BENIGN 또는 전체 SIEM0 판정이 아니다.

MITRE는 원래 EVE metadata로 대체하지 않고 실제 `_source.rule.mitre`를 사용한다. 전체 rule을 요청한 결과의 실제 필드 부재와 projection 생략을 구분한다. 복수 technique ID는 observed_facts에 모두 보존하며 단일 technique 필드에 임의 하나를 고르지 않는다. raw full_log/packet은 AI 도구 결과에 복제하지 않고 hash와 원본 document 참조를 남긴다.

## 출처와 검증 한계

기본 출처는 UNKNOWN이다. EVE 모양·경로·TLS·문서 ID·raw의 RUNTIME 마커로 RUNTIME을 추론하지 않는다. 독립 수집자의 per-document `(index,id)` 출처 선언만 trusted application 설정으로 전달하며, 실제 합성 마커는 이를 SYNTHETIC으로 낮춘다. RUNTIME 선언은 runtime gate PASS의 증명이 아니다. [기존 AI 출처 계약](EVIDENCE_PROVENANCE_CONTRACT.md)을 유지한다.

회귀의 양성 응답은 EV-SIEM-003의 실제 Manager 원문과 doc identity를 메모리에서 조합한 **SYNTHETIC_CONSTRUCTED** 자료다. 실제 full Indexer HTTP 응답을 캡처했다고 주장하지 않는다. 기존 `_source_projection`은 그대로 별도 불완전 응답 거절 시험에 사용한다. fake HTTPS·시험용 CA·가짜 password를 사용하며 실제 CA trust handshake나 실제 권한을 검증한 것이 아니다.

실제 search-only 계정 권한·CA/leaf 최신 pin·완전한 response mapping·허용/거절 query와 동일 원본 결과·오류 시 비밀정보 미노출을 별도 실측하기 전 live SIEM 도구 및 AI 연동은 BLOCKED다. provider DLP·prompt injection·RAG/TI 인가는 이 도구 수정으로 인수하지 않는다.
