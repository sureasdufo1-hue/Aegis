# 조사 답변 재검증의 메모리 선택안 — 2026-11-30

결정: 사용자가 **“ES heap만 2GiB로 조정 (권고)”**를 선택했다. [승인 ADR027](../02-architecture/ADR-027-ELK-ES-HEAP-BUDGET.md)이 ADR024의 heap4GiB 값만 대체한다. 아래 후보의 사전 구문 확인과 적용 전 상태는 당시 기록으로 보존하며, 실제 적용/재검증은 별도 receipt에 결속한다.

사전 검토 시점에는 최종 네 항목 응답 계약과 관련 검사114건을 구현했다. 하지만 실제 ELK5GiB RAM 가드가 동작해 새 조사 질문의 최종 묶음은 미인수다. 과거 FAIL·중단 기록을 유지한다. 컨테이너6종/VM4개를 유지하는 동안 모델의 실제 RAM 점유를 추가할 여유가 부족하다.

검토 시점 ES는 실제 `-Xms4g -Xmx4g`, 컨테이너 limit6GiB다. [ADR024 A안](../02-architecture/ADR-CANDIDATE-024-ELK-SOC-ACTIVATION.md)의 표에도 **heap4GiB·limit6GiB**로 명시되어 있다. 모델은 약5GiB RSS가 관측됐고 ELK 가드는 free RAM5GiB를 요구한다. 현재 서비스만 실행한 host available은 약9.5~10GiB다. 임의 앱 종료나 승인된 heap 변경 없이 이 두 조건을 함께 안정적으로 만족한다고 주장할 수 없다.

모델 수명을 정리하고 ELK3개를 같은 ID/볼륨으로 복구했다. 중지 중 세 데이터 볼륨 tar·SHA를 확보했다. WSL의 일회성 clean page-cache 회수/compaction을 관측했으나, JVM 준비 이후 여유 RAM을 충분히 확보했다는 근거는 얻지 못했다. 원래5GiB 가드·container limit·.wslconfig·VM·모델/버전·16:03:12 KST 종료 시각은 바꾸지 않았다.

## 선택안

**A — ES heap2GiB 조정 권고.** 모델·8K·180초·ELK/Wazuh 이미지와 container limit6/2/3GiB·VM·포트·볼륨은 유지하고 ES `Xms/Xmx`만4→2GiB로 조정한다. 현재 보존 ES 데이터는 약5MB 수준이나 실제 GC/준비/새 질문을 다시 확인해야 한다. 이론적2GiB 절약을 실측 PASS로 부르지 않는다.

후보는 `runtime/gateway-answer-contract-2026-11-30/resource-review/es-heap2.override.candidate.yml`다. 기존 두 Compose 파일과 함께 `docker compose config` 구문·렌더링을 검사해 ES image pin·limit6GiB·loopback 게시 유지와 heap2GiB만 변경됨을 확인했다. **사전 구문 검사 당시에는 적용하지 않았다. 현재 적용 결과는 아래 실행 보고서에 기록한다.**

선택 시 소유 ELK 실행기를 정리하고 기존 컨테이너/구성/볼륨 사본과 hash를 보존한 뒤 ES만 같은 image·volume으로 재생성한다. 새 container ID와 source/contract를 실제 대조해 새 preparation/receipt를 만든다. 구 ID의 준비 PASS를 재사용하지 않는다. 기존 native Logstash 설정 검사의 파일 결속은 그대로인지 확인한다. 같은5GiB/저장소/만료 조건과 종료 시각 아래 TLS·인증·Trial·green·Kibana available·Logstash2 pipelines 후 같은 네 질문을 재측정한다. 준비 실패 시 후보를 유지하지 않고 원 heap4GiB·volume으로 복구하며 새 복구 ID도 기록한다. `down -v`·이미지 업그레이드·Trial 갱신은 없다.

**B — 설정 유지, 앱 메모리 확보.** 사용 중인 다른 앱에서 약2GiB 이상을 확보한 뒤 기존 heap4GiB를 유지하고 재검증한다. 어떤 앱의 작업을 중단해도 되는지는 사용자 선택이 필요하다. 현재 다른 앱을 임의로 종료하지 않았다.

두 선택 모두 소스 모델 판정·사건 원천 승인·운영 조치와 별개다. 코드 구현·형식 검사는 준비됐지만, 동일 ELK 실행 상태의 새 질문 완결성/지연은 실제 표본이 확보되기 전 PASS로 승격하지 않는다.

후속 결과: [실행 보고서](GATEWAY_INVESTIGATION_ANSWER_CONTRACT_2026-11-30.md)의 최종4회는 승인 heap2GiB 적용 후 측정했다. 완결성 PASS, 15초 지연 FAIL이다.
