# 외부 스킬·오픈소스·공개 데이터 도입

2026-11-27 KST. 사용자의 외부 자료 검색·활용 지시에 따라 공식 저장소·문서와 라이선스를 확인하고, 현재 보정에 필요한 작은 범위만 적용했다. 승인 VMware 구조·모델·고정 버전·실측/합성 구분·원 판정/검토/조치 승인 계약을 유지한다.

## 이번에 가져와 사용한 자료

| 자료 | 고정 출처·라이선스 | 적용 |
|---|---|---|
| Trail of Bits `sharp-edges` | [공식 스킬](https://github.com/trailofbits/skills/tree/149d7b21f4067765b82e67029730b42d228ef4b4/plugins/sharp-edges/skills/sharp-edges), commit `149d7b21f4067765b82e67029730b42d228ef4b4`, [CC-BY-SA-4.0](https://github.com/trailofbits/skills/blob/149d7b21f4067765b82e67029730b42d228ef4b4/LICENSE) | 위험한 기본값·우회 설정·오해하기 쉬운 API를 읽기 전용으로 검토하는 지침 |
| Starlette ASGI 구성 | [공식 미들웨어 문서](https://starlette.dev/middleware/#pure-asgi-middleware) | 기존 설치의 ASGI types/response를 재사용해 본문 처리 전 쓰기 경계를 적용. 의존성 추가·업그레이드 없음 |
| CISA KEV | [공식 미러 고정 commit](https://github.com/cisagov/kev-data/tree/51e0a777743fa06957afbaeb280f8735d292c1be), CC0-1.0 | 고정 공개 목록의 CVE 참고 조회. IP 평판이나 자산 침해 판정과 분리 |

`sharp-edges`는 `C:/Users/user/.codex/skills/sharp-edges`에 설치했다. 이번에는 검토한 문서를 직접 읽어 기본값 보정에 적용했고, plugin 명령·외부 실행 스크립트는 실행하지 않았다. 자동 스킬 목록에서는 다음 턴부터 사용할 수 있다. 원 스킬과 라이선스의 출처를 유지한다.

## CISA 사본과 실제 조회

- Repository: `cisagov/kev-data`, branch의 이동 값 대신 commit `51e0a777743fa06957afbaeb280f8735d292c1be`를 고정했다.
- Publisher catalog: `2026.11.25`, 공개 시각 `2026-11-25T19:48:12.4344Z`, 1,805건.
- JSON: 1,898,186 bytes, SHA-256 `a76360009e4a65794a2b8073df5475f7a787a3bb83c3bfad2b0c3434a067631a`.
- [원 JSON](../../data/intelligence/cisa-kev/known_exploited_vulnerabilities.json), [CC0 라이선스](../../data/intelligence/cisa-kev/LICENSE), [출처 manifest](../../data/intelligence/cisa-kev/source-manifest.json)를 원 bytes로 보존했다. manifest에는 고정 URL·취득 UTC·버전·건수·길이·SHA가 있다.
- [오프라인 조회 코드](../../analyzer/kev_catalog.py)는 한정된 파일/스키마·중복 CVE·해시를 검사해 메모리에 읽는다. 조회 중 네트워크·자동 갱신·모델 입력 변경은 없다.

읽기 전용 API는 `GET /api/threats/vulnerabilities/{cve}`다. 실제 `CVE-2021-44228` 조회는 HTTP200, `catalog_membership=IN_CATALOG`와 출처 정보를 반환했다. 응답은 `EXTERNAL_PUBLISHED_REFERENCE`/`PINNED_SNAPSHOT_NOT_LIVE`이며 `runtime_verified=false`다.

목록 포함은 공개 취약점 참고 정보다. `asset_applicability`와 `incident_verdict`는 모두 `NOT_EVALUATED`이고, 목록에 없다고 자산이 안전하다고 판정하지 않는다. 임의 신뢰 점수·만료 기간·실제 패치/차단 효과를 만들지 않는다. SHA 일치는 로컬 사본의 무결성 확인이며 발행자 서명이나 실제 자산 검증을 뜻하지 않는다.

## 검색 후 보류한 자료

| 자료 | 적합한 용도 | 현재 결정 |
|---|---|---|
| [FIRST EPSS](https://www.first.org/epss/data) | CVE 우선순위의 확률 참고 | KEV와 자산 적용성 구분을 먼저 정착시킨 뒤 날짜·모델 버전 계약과 함께 연동. 이번에 점수 취득/사용 없음 |
| [OpenCanary](https://github.com/thinkst/opencanary) | 여러 서비스의 기만 접점과 접속 관측 | 후속 허니팟 후보. 새 역할·포트·망 경계를 검토한 뒤 적용 |
| [Cowrie](https://github.com/cowrie/cowrie) | SSH/Telnet 기만 세션 관측 | 후속 허니팟 후보. 승인 Lab 안의 배치·격리·로그 수집 설계가 먼저 필요 |

이번 도입으로 허니팟 서비스·VM·NIC·공개 포트는 추가하지 않았다. 수집된 IP만으로 AI 공격자나 침해 성공을 단정하는 기능도 도입하지 않았다.

## 확인 범위

부모 구현 묶음의 영향 검사232개와 실제 로컬 앱의 KEV GET을 확인했다. 시험은 구현 계약·안전한 기본값의 확인이며 Lab 탐지·현재 Wazuh 수집·모델 품질·전체 Release의 인수가 아니다. 실제 HTTP 관측은 `runtime/safe-defaults-2026-11-27/actual-http-preservation.private.json`에 보존했다. 기존 FAIL·정식 gate는 유지한다.
