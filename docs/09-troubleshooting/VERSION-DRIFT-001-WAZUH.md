# VERSION-DRIFT-001 — Wazuh baseline 유지

확인일: 2026-11-23 (Asia/Seoul)

Baseline Version: Wazuh 4.14.7 (AGENTS.md)

Detected Version: 정규/호환 Compose의 Manager·Indexer·Dashboard 태그는 모두 4.14.7. 실제 컨테이너 이미지/실행 버전은 NOT VERIFIED이며 이번에 pull/up하지 않았다.

Current Official Stable: v4.14.10. 공식 [GitHub latest release API](https://api.github.com/repos/wazuh/wazuh/releases/latest) 응답에서 tag_name=v4.14.10, prerelease=false, draft=false, published_at=2026-11-09T10:33:53Z를 확인했다. [공식 릴리스](https://github.com/wazuh/wazuh/releases/tag/v4.14.10).

Compatibility Impact: 새 버전 예제를 승인 baseline에 섞지 않는다. 소스 정합화는 [wazuh-docker v4.14.7](https://github.com/wazuh/wazuh-docker/blob/v4.14.7/single-node/docker-compose.yml)의 환경변수·시작 동작·TLS 경로를 대조했다. 기존 볼륨의 자격증명/색인/TLS 정합성은 실제 배포 전 별도 검증해야 한다.

Security Impact: NOT VERIFIED — 이번 작업은 두 버전의 취약점/보안 수정 차이를 평가한 작업이 아니다. 설정 검사 성공으로 4.14.7의 보안 안전성을 인증하지 않는다.

Decision: KEEP_BASELINE. 자동·묵시적 업그레이드 없음.

ADR Required: NO for retaining the approved baseline. 향후 업그레이드 제안이 포트·스키마·설정 형식·동작 또는 설계 결정을 바꾸면 승인 ADR 및 관련 회귀/실환경 재검증을 따른다.
