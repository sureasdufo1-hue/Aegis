# DESIGN-ISSUE-020 — internal bridge의 호스트 게시 미실현

Date: 2026-11-29 Asia/Seoul. Status: OPEN.

Original Design: 승인 ADR024의 단일 `internal:true` bridge와 Windows loopback9201/5602 HTTPS 게시를 함께 사용한다.

Observed Problem: 새 ES8.19.20은 내부 TLS/인증·active Trial·green을 실제 확인했지만 Windows127.0.0.1:9201 연결은 WinError10061이다. Docker HostConfig에는127.0.0.1:9201→9200 선언이 있으나 NetworkSettings.Ports의9200/tcp는 빈 배열이고 `docker port`와 Windows listener에 게시가 없다. 엔진/암호/CA 실패와 구분한다. 실제 근거는 접근 제한한 `runtime/elk-soc-2026-11-29/`에 보존한다.

Root Cause: 이 Docker Desktop/Engine 환경에서 선택한 internal bridge에 host publishing이 실현되지 않았다. 모든 Docker의 버그나 Windows 방화벽 원인으로 일반화하지 않는다. [Docker 문서](https://docs.docker.com/engine/network/port-publishing/)는 internal·gateway mode·호스트 게시의 차이를 설명한다.

Proposed Change: [ADR025](ADR-CANDIDATE-025-ELK-HOST-PUBLISHING.md)의 전용 일반 bridge 후보를 사용한다. 호스트 바인딩은 여전히127.0.0.1의 두 포트만이며 Lab guest 망·Wazuh·기존 네트워크·관리 서비스는 변경하지 않는다. internal을 해제하면 기본 NAT 출구가 생기는 보안 차이가 있으므로 자동 적용하지 않는다.

Requirement Impact: 실제 브라우저/Kibana와 기존 host reader가 승인 loopback 경로로 접근할 수 있어야 한다. 내부 Docker exec TLS 성공을 호스트/API/브라우저 완료로 표시하지 않는다.

Security Impact: 일반 bridge의 기본 출구 라우팅을 완전한 egress default-deny로 부르지 않는다. 외부로 전송할 목적의 앱 기능은 사용하지 않으며 ES GeoIP 자동 다운로드를 비활성화한다. 게스트3zone·Attack→MGMT 거부·센서 무L3/passive·기존 gateway 방화벽은 그대로다. 무인증/HTTP/0.0.0.0 공개·CA 우회로 해결하지 않는다.

Test Impact: native 게시 목록·Windows 정확 loopback listener·TLS/인증·다른 host 주소 미게시를 실제 확인한다. 수집·시각화/조사 인수와 별도다. 원 실패를 보존한다.

Migration Impact: 이번 소유3컨테이너만 같은 승인 새 볼륨에 재생성한다. 기존 internal bridge·구 ELK·원 로그·복구 사본을 삭제/이전하지 않는다. 원복은 이번 소유3서비스 정지 후 원 internal profile이며 새 source/실패/offset은 보존한다.
