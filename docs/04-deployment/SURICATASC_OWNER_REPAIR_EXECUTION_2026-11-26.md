# suricatasc 무결성 확인·복구 사본 확보 결과

Date: 2026-11-26 KST. Status: **BLOCKED — 정확한 원본 패키지 미확보로 소유권 변경 보류**.

사용자의 일시중지 해제 지시에 따라 읽기 전용 확인과 복구 사본 확보를 실행했다. 승인 VMware 구조와 고정 버전은 유지했다. [EV-HOST-032](../../evidence/EV-HOST-032/metadata.md)에 실제 관측·원문 해시·판정 범위를 연결한다.

| 항목 | 실제 결과 | 판정 범위 |
|---|---|---|
| 설치 패키지 | `suricata 1:8.0.6-0ubuntu0`, `hi ` 보류 설치 상태 | 설치 정보 수집 PASS |
| 현재 CLI | `/usr/bin/suricatasc`, 일반 파일, UID110/GID0, 0755, 1,546,880B | 소유권 정합화 BLOCKED |
| 현재 CLI SHA-256 | `a81b561d192123cb317c4e0898d3da877895bfc3553886dccbda9e7051df26f4` | 관측 전후·복구 사본 동일 |
| 패키지 DB 대조 | root 소유 MD5 DB의 해당 파일 값과 일치 | 상관 확인 PASS; 패키지 진위 증명 아님 |
| 확장 속성 | capability·access ACL 모두 Linux ENODATA61, 전체 xattr 이름 목록도 빈 배열 | 읽기 실측 PASS |
| 복구 사본 | 보호된 호스트 private 경로에 원문·메타데이터 사본 생성, fsync·전체 readback·SHA 확인 | 사본 확보 PASS; 실행·자동 복원 금지 |
| 정확한 원본 패키지 | 공식 메타데이터의 크기·SHA 확보, 실제 `.deb` 미확보 | 원본/member 대조 BLOCKED |

## 차단 사유

첫 APT 읽기는 `--no-generate` 조건에서 cache out of sync 오류로 중단됐다. 원문과 실패를 보존했고 `apt update`, 캐시 재생성, 설치·재설치·업그레이드는 실행하지 않았다. 후속 고정 경로 FD 수집으로 현재 CLI·root MD5 DB·APT source와 캐시 목록을 별도로 확인했다.

공식 [Noble amd64 빌드 33369440](https://launchpad.net/~oisf/+archive/ubuntu/suricata-8.0-test/+build/33369440)의 HTTPS `.changes`와 `.buildinfo`는 아래 같은 패키지를 가리킨다. 두 문서에 PGP 서명 블록은 없으며, 서명된 APT 검증을 통과했다고 표시하지 않는다.

```text
suricata_8.0.6-0ubuntu0_amd64.deb
4,475,282 bytes
SHA256 f3d49eda68367acb168fdbbb2f3f993aa08f5f5010db4aac73aa7310ea749e91
```

확인한 공식 다운로드·과거 snapshot 등 17개 HEAD 경로는 모두404였고, publication file-URL API 네 응답은 `[]`였다. Sensor의 APT 캐시188항목과 제한한 일반 보관 경로의 1단계 조회에서도 정확한 패키지를 찾지 못했다. 추가로 기존 승인 SSH 경로와 고정 host key로 Gateway64·Attacker4·Victim67개 캐시 항목도 읽었으나 후보는0개였다. 이는 **조회한 경로와 시각의 결과**이며 전역 부재 증명이 아니다. 한글 다운로드 경로는 첫 조회의 문자 인코딩 문제를 별도 고정 경로 보충 조회로 바로잡았고, 두 원문을 모두 보존했다.

현재 CLI와 원본 패키지 내부의 유일한 일반 파일 member가 같은지 아직 확인하지 못했다. MD5 DB 일치나 공식 문서에 있는 전체 패키지 SHA만으로 이 비교를 대신하지 않는다. 파일 소유권의 변경 원인과 `statoverride`·`postinst` 내용도 NOT VERIFIED다.

## 복구 사본과 변경 경계

`runtime/suricatasc-owner-repair-2026-11-26/original-suricatasc.native-01.private.bin` 및 인접 manifest에 현재 원문·UID/GID/mode·inode·시각·확장 속성·패키지 DB 상관을 보존했다. 상위 폴더는 상속을 차단하고 현재 사용자·SYSTEM·Administrators의 3ACE만 허용하며 사본 파일에도 해당 권한이 상속됐다. 사본은 **미검증 현재 바이트**로 표시했고 실행·자동 복원하지 않는다. ctime 기록은 관측값이며 복원 가능한 속성으로 주장하지 않는다.

새 root 소유 inode로 동일 바이트를 교체하는 전용 primitive는 33개 로컬 합성 회귀와 독립 코드 검토를 거쳤지만 실제 게스트에 실행하지 않았다. 소유권 변경·파일 교체·서비스 stop/start/reload·Ref·규칙/YAML/STATE·방화벽·VM/망 변경은0건이다. 각 실제 수집 전후의 ONLINE15 전체6가드와 같은 STATE SHA를 확인했고 SSH 요청을 종료했다. 복구 사본의 실제 원문·manifest·전후 가드·종료는 별도 저장 원문 감사에서도 확인했다.

## 다음 실행 조건

정확한 `.deb`를 확보하면 실제 전체 길이와 위 SHA를 확인하고, 유일한 일반 `usr/bin/suricatasc` member의 SHA·ELF·UID/GID/mode를 현재 CLI와 대조한다. 취득 경로와 서명 검증 여부는 각각 기록한다. 그 뒤 최신 사본·기존 협력 락·전체 가드 아래 동일 바이트의 root0:0/0755 새 inode로 한 번만 교체하고, fsync·readback·전후 서비스/소스 보존을 실측한다. 미확인·불확실한 효과는 재시도하거나 PASS로 처리하지 않는다.

이번 항목과 별개인 운영 auth 배포·시작 준비·전체 SIEM/TUNE/E2E/Release는 계속 BLOCKED이며, 원장9개 최소 PASS/5개 BLOCKED를 유지한다. **IMPLEMENTATION IN PROGRESS**.
