# EV-REPO-035 — 기존 승인 계약·최소 gate 근거 전달

| 항목 | 값 |
|---|---|
| Evidence ID | EV-REPO-035 |
| Requirement | 승인된 설계·증거·판정의 추적 가능한 전달 |
| Design | 기존 ADR014~017·정식 최소 gate 계약 |
| Implementation Phase | 기존 문서/공개 근거의 Git 전달 누락 정리 |
| Test | 직접 artifact67개 길이/SHA, 선택 원본↔stage blob 일치 |
| Scenario | 역사 자료의 원 bytes 전달; 새 실험 없음 |
| Timestamp | 2026-11-29 KST 작성; 원 실측 시각은 각 기존 artifact |
| Component | 승인 계약4개·현재 원장·선택 발행/공개 근거 |
| Expected | 원본·현재10/4·과거9/5·이전 FAIL 유지 |
| Actual | 선택88개1325031B 원 bytes 전달; 직접 artifact67/67 일치 |
| Result | PASS — 선택 자료 전달만 |
| PCAP | 기존 승인 Lab6개2990B, 새 수집 없음 |
| Rule / Incident / ATT&CK | 새 변경/판정/매핑 없음; 옛 오분류도 보존 |
| Git Commit | 직전4f3196c129e33d7544dedebb0920695195e1ac67; 전달은 이 파일 포함 commit |

[실행 범위](../../docs/04-deployment/APPROVED_CONTRACT_EVIDENCE_DELIVERY_2026-11-29.md)·[선택 manifest](delivery-manifest.json)·[요약](summary.json)을 함께 읽는다. 전체 저장소 secret 검토·모든 링크/소스 전달·현재 건강·모델 품질·전체 gate/Release의 증거가 아니다.
