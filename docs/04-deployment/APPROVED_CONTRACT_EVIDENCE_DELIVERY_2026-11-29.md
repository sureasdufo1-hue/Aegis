# 승인 계약과 기존 최소 gate 근거의 소스 전달

2026-11-29 KST. 승인 결정과 실측 근거의 Git 전달 누락을 정리했다. 새로운 설계 결정·서비스 변경·원장 재판정을 수행하지 않았다. VMware·3zone·passive sensor와 제품/모델 고정 버전은 유지한다.

## 전달 범위

현재 `evidence/runtime-gates.json`은66613B/SHA `a719ee5bfe9ca0c711c766d139e11201afa81137901bc38b6da28d03fb985be7`이지만 기존 HEAD에는 등록되지 않았다. 표준 운영 문서는 이 원장을 가리키므로 Git 사본만 받은 사람이 최신 최소조건의 인정 범위를 읽지 못했다. 콘솔이 과거 사건에 사용하는 별도54325B 원장 사본은 이미 등록돼 있으며 이번 전달에서도 바꾸지 않는다.

승인 ADR014~017과 직접 충돌/선택 이력, 현재 원장과 직접 pin 근거, 기존 발행·검토 기록을 선택했다. 새 승인으로 간주하거나 DRAFT 후보를 ACCEPTED로 바꾸지 않는다. 각각 기존 일반 웹 출구, 원문 hash keyword+manifest, 발생/생성/수신 시각 분리,8domain·UUIDv4·숫자 심각도 결정의 기존 내용을 원 bytes로 전달한다. 미승인 ADR018/021/022/023은 이 변경에 포함하거나 적용하지 않는다.

선택 범위는88개 기존 파일1325031B다. 원장에 직접 pin된 unique67경로는 원래 선언한 길이/SHA와67/67 일치했다. 이 중 이미 등록된 과거 원장 사본1개는 재작성하지 않는다. 본문과 전체 경로·길이/SHA는 [EV-REPO-035](../../evidence/EV-REPO-035/metadata.md)의 전달 manifest를 따른다. 전체 저장소의 모든 링크·문서·선택적 구현 소스가 전달됐다는 뜻은 아니다.

## 공개·역사 자료 경계

선택한 text78개와 JPEG4개, 명시된 소형 Lab PCAP6개만 포함한다. 일부 text의 `full_log`, frame/packet, 진단 payload 표식은 실제 선택 Lab SYN/ICMP 근거다. 원문이 없다고 표시하지 않는다. 대량 로그·인증 본문·private 설정·비밀키·토큰·VM 디스크는 전달하지 않는다. PCAP6개 합2990B는 기존에 명시적으로 허용한 자료다.

text 검토에서 실제 Secret은 발견하지 못했다. 유일한 PII 형식 검출은 `cooldown-proof.json`의 측정 초 소수 문자열로, 시간 간격 metadata임을 확인했다. 파일을 마스킹하거나 hash를 다시 만들지 않았다. JPG4개는 내부 Lab 주소·Agent/SID·사건 시각의 native 화면이다. 자격·토큰·개인 신원 표시는 발견하지 못했다. 이 제한 검토를 전체 저장소/이력의 secret 안전이나 Release PASS로 일반화하지 않는다.

SYN 화면의 옛 rev1·T1046·원 Wazuh 분류는 당시의 보존 증거다. [후행 수량 분류 수정](SYN_VOLUME_CLASSIFICATION_EXECUTION_2026-11-29.md)이 존재하며 옛 화면을 현행 정답·실제 스캔 판정으로 재사용하지 않는다. 과거9/5 원장·원 FAIL·원문/manifest는 소급 변경하지 않는다.

## Phase Result

Phase: 기존 승인 계약·최소 gate 근거의 Git 전달

Status: PASS — 선택한 원 bytes의 전달과 길이/SHA 일치만.

### Completed

- 기존 승인 ADR4개와 관련 선택 이력, 한정 공개 근거를 명시적인 경로 목록으로 전달했다.
- 현재10/4 원장과 당시9/5 사본·발행 기록을 구분해 보존했다.

### Runtime Values

- 원장66613B·SHA는 위 값 그대로다. 이 문서 작성 시 새 infrastructure/runtime 관측은 없다.
- 새 트래픽·API/브라우저·모델·VM·서비스·계정·설치·방화벽 변경0.

### Tests

- 기존 원장 직접 artifact67/67의 선언 길이/SHA 일치. 새 semantic gate 재인수가 아니다.
- 선택 원본과 Git stage blob의 길이/SHA를 대조했다. 새로운 시험 도구·전체 회귀는 추가하지 않았다.
- 전체 stage whitespace 검사는 기존 `EV-SNORT-004/version.stdout.txt`의 마지막 빈 줄1건으로 exit2였다. 원 증거의 bytes와 선언 SHA를 보존하므로 스타일 때문에 수정하지 않았다. 검사 실패를 clean으로 표시하지 않는다.

### Evidence

- [EV-REPO-035](../../evidence/EV-REPO-035/metadata.md), [선택 파일](../../evidence/EV-REPO-035/delivery-manifest.json), [결과](../../evidence/EV-REPO-035/summary.json).
- 기존 발행 근거는 [EV-REPO-031](../../evidence/EV-REPO-031/metadata.md)·[정식 현황](../05-testing/MASTER_GATE_STATUS_2026-11-29.md)을 따른다.

### Issues

- 전체 승인 시나리오·조사·튜닝·source 적용·최종 인수는 미완료다. 모든 원장 PASS에는 원래 `acceptance_scope`와 제외 항목이 적용된다.
- 실제 모델 성능·현재 자산 영향·침해·운영 승인·전체 소스/문서 전달·Release를 새로 인수하지 않았다.

### Changes

- 선택88개 기존 파일과 이번 실행/증거 기록, 표준 실행 문서의 연결 안내를 전달했다. 원본 bytes를 정규화하거나 판정·정책을 수정하지 않았다.
- 원복은 해당 전달 commit의 별도 검토 후 revert다. 기존 working 자료·private 상태·원 FAIL·복구 자료는 삭제하지 않는다.

### Git

Branch: main. 직전 소스는 `4f3196c129e33d7544dedebb0920695195e1ac67`이다. 전달 commit은 이 문서를 포함한다. Push 없음. 다른 누적 변경은 범위에서 제외했다.

### Gate

Gate: 정식14개.

Result: 기존10 PASS / 4 BLOCKED 그대로. ANALYSIS·TUNE·E2E·PORTFOLIO의 미완료 조건을 숨기지 않는다.

### Next Phase

기존 실제 관제·조사·튜닝의 남은 요구를 승인 범위대로 닫는다. 이미 확인한 원문 저장·전체 검증·추가 도구 구축을 선행하지 않는다.
