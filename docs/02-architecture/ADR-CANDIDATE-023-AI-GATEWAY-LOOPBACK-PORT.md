# ADR-CANDIDATE-023 — Host AI Gateway의 loopback 수신 포트

Date: 2026-11-29 KST  
Status: **DRAFT — NOT APPROVED / NOT APPLIED**  
Issue: [DESIGN-ISSUE-018](DESIGN-ISSUE-018-AI-GATEWAY-PORT-ADMISSION.md)

## 현재 근거

승인된 Gateway host 수신 포트는8080이다. 새 실행기는127.0.0.1/TLS1.3으로만 수신한다. 현재 `OracleXETNSListener` 서비스의 STATE4/PID4612가 `::`:8080과1521을 함께 사용한다. 서비스 PID·부모 services.exe·등록 binary의 경로 부분은 읽기 전용으로 대조했다. 실제 실행 image 경로/버전·DB 업무 의존성과 소켓 옵션은 미확인이다. SCM에 명시된 dependent service가 비어 있다는 사실을 업무 의존성 없음으로 해석하지 않는다.

IPv4/IPv6 TCP excluded range의 각17범위에는8080·8880이 없다. 기존127.0.0.1:8080 exclusive bind는WinError10013으로 거부됐다. 후보127.0.0.1:8880의 단회 exclusive bind는09:36:18Z에 성공 후 닫았다. 두 probe는 listen/트래픽/설정 변경0이며, 이후의 운영 가용성이나 TLS 인수를 보장하지 않는다. 원래 서비스는 변경하지 않았다.

## 권고 A — Host 수신만8880으로 변경

- 기존 host Gateway CLI의 수신 주소를 **127.0.0.1:8880**으로 변경한다. TLS1.3·JWT·기본 모델off·기본 PII 복원off·명시 문서 ACL·private 감사는 유지한다.
- 구체 적용 대상은 `scripts/run_ai_gateway.py`의 CLI 설명·Uvicorn port·기동 metadata, 해당 실행 지침과 새 승인 ADR의 host 매핑이다. client는 새 `https://127.0.0.1:8880` origin을 명시해 사용한다. 구8080을 조용히 재시도하거나 fallback하지 않는다.
- 기존 Oracle 서비스/1521·SOC 콘솔8878·Wazuh443/1514/1515/55000/9200·VMware/zone/IP·IDS/모델 버전은 변경하지 않는다. 컨테이너 내부 논리 port나 Victim 서비스 port를 일괄 치환하지 않는다.
- 운영 적용은 실제 JWT issuer/audience/key·역할/문서 정책·TLS 경로를 신뢰 구성으로 선택한 뒤 기존 port 점유와 endpoint를 새로 확인해 별도 수행한다. 포트 ADR 승인 자체가 사용자 신원/모델 왕복/전면 PEP/Release PASS는 아니다.

## 대안 B —8080 유지

Gateway 운영 배포를 보류하고 Oracle 소유 업무·HTTP endpoint 설정·연결 영향을 더 확인한다. 기존 전체 listener를 중지하지 않으며 실제 변경은 구체 영향·원복 검토와 별도 허용이 선행돼야 한다. 이번 읽기 조회로 Oracle 설정 조정 권한을 얻었다고 간주하지 않는다.

## 적용·원복

승인 A 이후에만 새 ADR을 발행하고 위3곳의 port literal과 host 실행 문구를8880으로 바꾼다. 실제 기동 시 TLS/인증·최소권한·정확 listener/PID·모델off를 확인한다. 기존 Core 관측/원문/업무·AI 검토/운영 승인·FAIL을 보존한다.

원복은 이번 Gateway가 소유한 새 listener만 종료하고 이전 소스/지침을 복원하는 방식이다. 현재8080 bind 거부를 무시한 재기동·Oracle 종료·방화벽 완화는 원복 수단이 아니다. 저장된 감사·증거·복구 사본은 삭제하지 않는다.

이 문서는 승인 요청 준비다. [AGENTS.md §25](../../AGENTS.md:1352)의 “Only an approved ADR may redefine the baseline.”에 따라 현재 운영 코드의8080은 유지하며, A/B 선택 전 포트 변경은 적용하지 않는다.
