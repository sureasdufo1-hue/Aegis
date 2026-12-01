# TRB-016 — native 검사 후보의 공유 SGH 캐시 경로

Phase: 신규 웹/인증 규칙의 native 구성 검사와 offline 동작 검사 준비.

Status: **FAIL — 앞선 private 검사 후보의 캐시 경로 격리.** 기존 캐시의 실제 변경·삭제 여부는 **NOT VERIFIED**다. 교정 프로필의 실제 격리·동작 인수는 **BLOCKED**다.

## 증상과 관측

앞선 RUN01/02/03의 private YAML은 native 로그를 새 경로로 분리했지만 아래 설정은 운영 경로를 가리켰다.

```yaml
detect:
  sgh-mpm-caching: true
  sgh-mpm-caching-path: /var/lib/suricata/cache/sgh
```

`-l`과 새 YAML 경로만으로 모든 쓰기가 private 경로에 한정된다고 인정할 수 없다. `-T`도 일반적인 파일시스템 dry-run이 아니다.

실제 [첫 후보 FAIL](../../evidence/EV-SURI-005/metadata.md), [선택 후보 PASS](../../evidence/EV-SURI-006/metadata.md), [7웹+인증1 후보 PASS](../../evidence/EV-SURI-007/metadata.md)의 명령 exit·룰 통계·원문과 설정/규칙/바이너리·서비스 identity·운영 제어 가드의 전후 동일성은 각각 확보했다. **SGH 캐시의 검사 전 목록·내용·해시는 수집하지 않았다.** 현재 캐시를 조회해 그 과거 상태를 복원하거나 무변경을 소급 판정하지 않는다.

## 원인과 고정 버전의 소스 근거

공식 `suricata-8.0.6` tag의 소스에서 다음 호출 순서를 확인했다.

| 공식 소스 | 확인한 내용 | 보존한 전체 SHA-256 |
|---|---|---|
| [suricata.c](https://github.com/OISF/suricata/blob/suricata-8.0.6/src/suricata.c#L2672) | 룰 로드 뒤 MPM cache SAVE/PRUNE를 호출하고, main은 이 초기화 뒤에 CONF_TEST 종료 분기로 진입한다. 이 호출부에 CONF_TEST 제외 조건은 없다. | `61e646dd61502c8872cfab1ecbd2dae03854597ae2115cb0c4042a4c1a1d27b0` |
| [detect-engine.c](https://github.com/OISF/suricata/blob/suricata-8.0.6/src/detect-engine.c#L2566) | 유효한 cache 설정과 matcher callback이 있으면 SAVE/PRUNE callback을 호출한다. | `3639c4503a8efe0fa45450efe9f9ab4992b5b700f3f52d04d0fd16632de493e9` |
| [util-mpm-hs.c](https://github.com/OISF/suricata/blob/suricata-8.0.6/src/util-mpm-hs.c#L824) | Hyperscan cache callback에 디렉터리 생성·저장과 사용하지 않는 캐시 정리 경로가 있다. | `d11b6157678314ebd9341f512dd152f79df174dff787ba965268db2928fd6f54` |
| [util-conf.c](https://github.com/OISF/suricata/blob/suricata-8.0.6/src/util-conf.c#L136) | `unix-command.enabled: auto`는 offline 모드에서 false다. auto가 곧 offline 소켓 충돌을 일으킨다고 단정하지 않는다. | `91a6e1c10d0a2489bd82018fb2991ab36a8efae60fc83563b7c61ea6dc0deeba` |

이는 공식 소스의 가능한 쓰기 경로에 대한 확인이다. 설치 바이너리의 실제 MPM 선택·해당 cache callback 실행·캐시 변경을 직접 관측했다는 뜻은 아니다. 실제 영향은 미검증으로 남긴다.

원인은 로그 경로와 native 검사 모드의 격리 범위를 엔진 캐시까지 충분히 확인하지 못한 데 있다. 기존 native 구성 검사의 성공을 모든 운영 파일 무변경으로 확대하지 않는다.

## 교정할 실행 조건

다음 native `-T`와 `-r`부터 별도 private 프로필을 적용한다.

1. SGH 캐시 경로를 정확한 owned RUN 하위로 분리한다. 캐시 비활성화 여부는 고정 소스의 동작과 실제 구성 차이를 검토해 결정하고 기록한다.
2. 로그·profiling·PID·소켓·작업 디렉터리 등 발견한 쓰기 경로도 RUN 하위로 한정한다. offline 제어 소켓은 명시적으로 끈다.
3. 새 transient unit의 `ProtectSystem=strict`와 정확한 `ReadWritePaths=RUN`을 검토·검증해 운영 경로 쓰기를 제한한다. 지원 여부와 실제 unit/kernel mount 속성은 GO 전에 확인한다. 운영 파일에 쓰기·삭제를 시도하는 probe로 검사하지 않는다.
4. 기존 운영 설정·규칙·서비스·제어 가드와 관측한 PID/소켓/캐시 메타데이터를 별도로 전후 대조한다. 메타데이터 대조를 모든 시점·전체 파일시스템 무변경 증명으로 확대하지 않는다.
5. RUN의 캐시를 포함한 결과물에 기존 파일/합계 출력 한도를 적용한다. 1GiB/Swap0·내부170초/전체180초 등의 자원 한도는 유지한다. 한도 초과·mount 불확실·원본 drift는 결과와 부분 원문을 보존하고 중단한다.

기존 운영 캐시를 삭제·정리·강제 재생성하는 작업은 이 교정에 포함하지 않는다. 전체 규칙 대신 작은 부분집합을 골라 검사를 통과시키거나 기대값·한도를 실제 결과에 맞춰 바꾸지 않는다.

## Phase Result

Phase: native 검사 캐시 격리의 소스 검토와 후속 조건 교정.

Status: PASS — 고정 소스와 후보 설정의 한계 확인·기록 범위. 교정 프로필 runtime 인수는 BLOCKED.

### Completed

- 공유 캐시 경로와 `-T` 초기화 순서의 쓰기 가능성을 확인했다.
- 앞선 직접 측정 범위와 누락된 캐시 영향 측정을 구분했다.
- 새 프로필의 경로 격리·OS 쓰기 제한·자원·원복 조건을 명시했다.

### Runtime Values / Tests

이 기록은 로컬 후보 YAML·공식 고정 소스 검토다. 신규 guest/native/PCAP 재생·서비스/캐시 변경은 수행하지 않았다. 앞선 실제 native 결과와 캐시 영향 미측정을 분리한다.

### Evidence

위 봉인 증거와 private `runtime/web-auth-validation-2026-11-25/offline-prototype-01/official-source/`의 고정 소스 및 source index. 기존 봉인 파일·manifest는 변경하지 않는다.

### Issues / Changes / Git

앞선 캐시 전후 자료가 없어 실제 영향을 소급 확정할 수 없다. 교정 프로필의 실제 테스트가 필요하다. 이 문서만 추가하며 기존 `main`에서 새 stage/commit/push는 없다.

### Gate / Next Phase

기존 native exit/count와 직접 측정한 운영 원본 동일성의 한정 결과는 유지한다. 캐시 무변경을 새 PASS로 추가하지 않는다. 교정된 전체 프로필의 격리와 native 검사를 통과하기 전 종속 offline 동작 시험은 BLOCKED이며 전체 E2E/Release도 BLOCKED다.
