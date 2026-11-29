# DESIGN-ISSUE-018 — AI Gateway 8080 배포 경로

Date: 2026-11-29 KST  
Status: OPEN — 승인 포트 변경·기존 프로세스 변경 없음

**Original Design:** 구현계획 §41–43의 AI Gateway :8080, 서명 JWT 또는 mTLS, TLS 인입, 기존 VMware/Core 관제 보존. 새 표준 실행기는 `127.0.0.1:8080`과 TLS1.3을 사용한다.

**Observed Problem:** 호스트 `::`:8080 LISTEN의 PID4612·프로세스명 `TNSLSNR`을 관측했다. 별도 단회 `SO_EXCLUSIVEADDRUSE` IPv4 bind(`127.0.0.1:8080`)도09:15:50Z에 WinError10013으로 거부됐다. probe는 listen·연결·프로세스 변경을 하지 않았다. private 영수증은 `runtime/authenticated-gateway-2026-11-29/port-8080-admission.private.json`이다.

**Root Cause:** 기존 listener와 IPv4 bind 거부가 확인됐다. 해당 프로세스의 설정·소유 업무·의존성, 기존 배타 바인딩과 호스트 예약 제약의 개별 기여는 NOT VERIFIED다. 이름만으로 제품·서비스 소유자를 확정하거나 프로세스 종료로 원인을 시험하지 않는다.

**Proposed Change:** 우선 승인8080을 유지한다. 소유 업무와 의존성을 읽기 전용으로 확인한 뒤 기존 사용을 조정할지, Gateway의 다른 loopback 포트를 ADR로 승인할지 결정한다. 기존 프로세스 종료·설정 변경·예약 해제·임의 운영 포트 전환을 수행하지 않는다. 새 운영 JWT issuer/audience/key·역할/문서 ACL도 운영자가 명시한 신뢰 구성이 필요하다.

**Requirement / Security Impact:** 미해결 상태에서는 정식8080 배포·직결 우회 차단·전체 Gateway 인수를 PASS로 처리하지 않는다. 기존 SOC 콘솔8878과 Wazuh·VM 망은 유지한다.

**Test Impact:** [EV-AI-005](../../evidence/EV-AI-005/metadata.md)의 별도 임시 loopback55677/TLS 프로세스는 합성 JWT·문서·입력의 기능 확인이다. 해당 프로세스는 종료됐으며 운영8080·실제 모델·사용자 인증·SIEM/WORM 인수를 대신하지 않는다.

**Migration Impact:** 현재 운영 포트·방화벽·기존 listener·실제 지식 등록·모델 기준 변경0. 다른 운영 포트를 채택한다면 적용 전에 ADR과 정확한 배포·원복 절차가 필요하다.
