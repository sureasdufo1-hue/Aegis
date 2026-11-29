# ADR-025 — ELK 전용 bridge의 localhost 게시

Date: 2026-11-29 Asia/Seoul. Status: **ACCEPTED — A안**.

Decision authority: 현재 대화 사용자의 직접 선택 “A안 승인: 전용 bridge·localhost 게시 (권고)”. 정확한 클릭 시각을 추정하지 않는다. 승인과 실제 게시/TLS·화면 인수는 별개다.

## 확인한 차이

[ISSUE020](DESIGN-ISSUE-020-ELK-HOST-PUBLISHING.md)의 실제 관측에서 ES 내부 TLS·인증/Trial·green은 확인했지만 internal bridge의 Windows9201 게시는 실현되지 않았다. 호스트 경로를 계속 실패 상태로 둘 수 없어 아래 두 안을 제시한다. 계정/CA/방화벽을 완화하지 않는다.

## 선택

| 안 | 정확한 변경 | 한계 |
|---|---|---|
| A — 권고 | 전용 `soc-elk81920-published-net` 일반 bridge 한 개에 이번 소유 ELK3종만 연결. [override](../../infrastructure/elk/approved-profile/host-publishing.override.yml) 사용.127.0.0.1:9201/5602 HTTPS만 유지 | internal=false로 Docker 기본 NAT 출구가 생긴다. 완전한 backend egress default-deny를 주장하지 않음. 실제 게시/TLS/접근 범위 인수 필요 |
| B | 승인 internal bridge 그대로 유지 | 내부 수집/설정 준비는 가능하나 Windows reader·Kibana 브라우저 경로는 BLOCKED |

A는 ADR024의 Docker network 구현 부분만 바꾼다. VMware/VMnet/guest3zone·고정IP·Default Deny gateway·Wazuh망/9200·443·1514/1515·기존8878·고정 제품/모델 버전·원문/판정 계약은 유지한다. Docker/WSL 전체 설정·host 방화벽·route·daemon direct-routing 옵션을 변경하지 않는다. 새로운 guest 수집 포트나 외부 관리 서비스 공개도 없다.

기본 NAT 출구는 이 ELK backend 전용 Docker 구현의 명시된 차이다. 앱에서 외부 조회/전송/GeoIP 보강을 사용하지 않으며 GeoIP 자동 다운로드를 끈다. 이를 네트워크 수준의 완전한 egress 차단 검증으로 바꾸지 않는다. 실제 외부 연결 시험/스캔/악성 활동은 포함하지 않는다.

같은 새 ES/Kibana/Logstash 볼륨을 유지하고 이번 소유 컨테이너만 재생성한다. 구 ELK와 기존 Wazuh는 중지·삭제·업그레이드하지 않는다. 기존 internal bridge도 보존한다. 새 bridge IPAM 값은 실제 발견하고 Lab subnet/기존 route와 충돌하면 연결하지 않는다.

native host publication은 실제 NetworkSettings.Ports·정확 Windows listener·TLS/계정·Kibana 준비 상태로 판정한다. 내부 Docker TLS 성공이나 Compose 문구만으로 PASS를 선언하지 않는다. private 값/CA key 공개·브라우저 경고 자동 우회는 없다.

원 ADR024의 관측 종료 **2026-11-29T12:50:06.366864Z**(21:50:06 KST)와 증가1GiB/자원 중단 경계를 연장하지 않는다. 선택 전에는 이 override를 적용하지 않고 독립적인 내부 설정 준비만 이어간다. 원복은 소유3서비스를 정상 정지하고 internal profile을 사용하며 새 bridge·볼륨·불확실 결과·원 FAIL은 삭제하지 않는다.

결정 근거: AGENTS.md §25 **“Only an approved ADR may redefine the baseline.”**. 실제 관제/수집·화면·전체 Release는 여전히 별도 인수다.
