# 합성 인텔리전스·준비 상태·레거시 쓰기 경계

사용자가 승인한 비판적 검토의 첫 수정 묶음이다. 승인된 VMware·수동 관제·모델/버전·이벤트/원문 계약을 유지하며 기존 코드의 근거 없는 기본값과 사용하지 않는 HTTP 쓰기 경로를 제한한다. 새로운 인프라나 운영 승인 체계를 추가하지 않는다.

| 경계 | 구현 계약 |
|---|---|
| IOC 조회 | 외부 검증 feed가 구성되지 않은 기본 조회는 UNKNOWN/점수 null/실측 false이다. 사설 주소도 안전으로 판정하지 않는다. |
| 합성 자료 | fixture 원문을 보존하되 명시적 생성자 bool 옵션으로만 참조한다. HTTP·모델 인수로 활성화하지 않으며 운영 필드와 분리한다. |
| CLI 탐지 | IOC 조회 결과가 원 탐지 category나 판정을 덮어쓰지 않는다. |
| health | application liveness와 구성/캐시만 보고한다. 비활성 AI는 false, 구성됐으나 실행을 확인하지 않은 AI는 null이다. |
| 보존 AI | 캐시 개수와 CACHED_NOT_REVALIDATED는 과거 초안 존재만 뜻한다. 현재 입력·검토 유효성·모델 준비를 대신하지 않는다. |
| reader | 잠금 중인 조회를 기다리거나 원천을 호출하지 않는다. 검토 만료·연결/관측 시각을 표시하며 전체 SIEM PASS로 확대하지 않는다. |
| HTTP 쓰기 | 고정된 경로 허용 목록 외에는 본문 수신·검증·handler 호출 전에 403 LEGACY_WRITE_ENDPOINT_DISABLED로 거부한다. 환경변수/HTTP 활성화 우회는 없다. |

쓰기를 허용하는 기존 console 경로는 사건 AI 분석/브리핑·로컬 검토·개선 후보, 자산 브리핑/검토, 별도 조사 업무 생성/개정이다. 각 handler의 loopback·same-origin·검토 header·strict body·원천 결속 검사를 그대로 적용한다. 허용 목록 자체는 사용자 인증이나 운영 조치 승인이 아니다.

조회용 POST 예외는 `/api/threats/intel/batch`, `/api/ai/xai/explain`, `/api/xai/explain`, `/api/ai/hypotheses/evaluate`이다. 알림 발송·격리·PCAP 카빙·공급자 전환·조치/이중 승인·감사 append·시뮬레이터 등의 레거시 HTTP 쓰기는 차단한다. 기존 wildcard CORS도 제거한다. 이 결정은 단일 사용자 loopback 조사 도구의 노출 축소이며 다중 사용자 인증 구현을 의미하지 않는다.

CISA KEV는 별도 `EXTERNAL_PUBLISHED_REFERENCE` 조회다. 고정된 공식 사본·라이선스·바이트 수·SHA를 확인하고 메모리에서 CVE를 찾는다. 포함 여부와 버전·배포/수집 시각을 반환하지만 자산 적용 여부와 사건 판정은 NOT_EVALUATED로 둔다. 미등재도 안전의 근거가 아니다. 자동 갱신·외부 제공자 조회·AI 문맥 삽입·위험 점수 변경·운영 조치는 수행하지 않는다.

원복은 private runtime의 16개 코드/문서 사본과 4개 상태 사본을 기준으로 해당 변경만 되돌린다. 기존 dirty tree·사건/자산 보고서·판정/검토·이전 FAIL·봉인 증거를 덮어쓰지 않는다. 앱 재기동 시 기존 등록 source loader와 같은 업무/후보 저장소를 사용한다.

[자료 채택 근거](../04-deployment/EXTERNAL_RESOURCE_ADOPTION_2026-11-27.md) · [실행·확인 범위](../04-deployment/SAFE_DEFAULTS_EXECUTION_2026-11-27.md)
