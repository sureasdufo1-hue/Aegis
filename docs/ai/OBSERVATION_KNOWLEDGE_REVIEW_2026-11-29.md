# SSH 관측 교훈 문서의 검토·30일 등록 기록

2026-11-29 KST. 검토 참조 `KRP-AUTH-20261129-01`. 이 기록은 새 단일 참고 문서의 문안 검토·검색용 등록 범위다. 사용자는 이 문서에 대해 **등록 시점부터30일**을 명시적으로 선택했다. 기존 두 문서의 유효기간을 빌리거나 연장하지 않았다.

## 등록과 권한

- publication: `auth-observation-boundary-v1` / `APPROVED`.
- 문안 검토 주체: Codex, 사용자 위임에 따른 `LOCAL_SELF_REPORTED`. 인증된 사람의 신원 확인·원천 실측 승인·운영/조치 승인 모두 아니다. `authenticated_approval=false`; 이 기록이 발급하는 운영 승인도 없다.
- 실제 등록 UTC / `reviewed_at` / `valid_from`: `2026-11-29T02:39:33.839903+00:00`.
- `valid_until`: `2026-12-29T02:39:33.839903+00:00`. 시작 포함·종료 제외, 정확히30일이며 자동 갱신하지 않는다.
- 기간 결정 근거: `USER_EXPLICIT_FOR_THIS_PUBLICATION`.
- 단일 문서: `docs/06-detection/knowledge/AUTH_OBSERVATION_BOUNDARY_V1.md`, 4071 bytes, SHA256 `c191e069a198acc491811bebc5e653317eb441e673a33c1c79de6eb0017c6864`.
- publication: `docs/ai/observation-knowledge-publication-2026-11-29.json`, 1992 bytes, SHA256 `f85090cd812ef8946ffb51b0c7a82d35cfdccbd0b3e8d43fe8f0a1b8896e2311`. `observation_publication.py`의 `PUBLICATION_SHA256`와 같다. 이는 bytes pin이며 사람의 전자서명·모델/원천 인수 증명이 아니다.

신뢰된 호출자가 명시 선택한 업무만 허용한다. 기본 선택은 없음이며 `MANAGER_SSH_AUTH_METADATA_ONLY` / Wazuh `5760` / `source_review=NOT_VERIFIED` / `counts_as_accepted_alert=false`에만 적용한다. 단일 문서의 ‘한계·읽기 전용 다음 조사’ 구간만 D1 과거 참고로 제공한다. 조회는 원 근거를 따라 읽거나 기간을 갱신하지 않는다. 이 등록 작업에서는 실제 모델 입력·추론·현재 업무 연결을 실행하지 않았다.

## 독립 문안 검토

1. 기존 세 구간은5715/3 성공→5760/5 단일 실패→5715/3 성공이다. 선택 실패의 `2026-11-28T16:03:54.684+0000`는 Manager 기록 시각이며 원 발생 시각으로 대체하지 않는다. 원 호스트 선택3행과 Manager full_log의 비교 SHA 일치는 전체 파일·LF framing·PCAP 검증으로 확대하지 않았다.
2. 승인 Lab 시험 활동의 BENIGN, Wazuh 실패 분류의 정확성, 호스트 침해 UNRESOLVED를 주체·대상별로 구분했다. 단일5760으로 브루트포스·계정 탈취·공식 ATT&CK·자동 대응을 확정하지 않는다. 계정 SHA 참조는 호스트 간 동일 사용자나 실제 신원 증명이 아니다.
3. auth V2의 한정된 로컬 ACCEPT와 원3회 FAIL·기각·저장 전 차단을 함께 보존한다. 요약·첫 질문의 서버 선택과 추가 질문의 모델 작성 역할을 구분했다. 이 문서의 APPROVED는 그 원천·AI 검토를 소급 승인하지 않는다.
4. H1은 UTC2026-11-28T21:32:17.507020+00:00의 수집 시점 자료다. VM/SSH/boot/선택 서비스 결속·설치 패키지·매핑 파일·소유 패키지를 구분한다. 사건 시점/현재 신원·OpenSSL 메모리 전체/실행 버전 호출 결과·다른 Debian 자산·CVE 영향·패치·침해로 전이하지 않는다.
5. 게시된 보충 절차와 원 후보 PROPOSAL_ONLY/applied=false는 그대로다. 지식 등록은 새 사건 사실·현재 침해 판정·탐지 튜닝 효과·조치 승인·정식 gate PASS가 아니다. PCAP이 없는 호스트 조사에 새 PCAP을 일괄 요구하지 않는다.

## 원 공개 근거의 bytes 확인

등록 직전 다음4개 원 파일의 실제 bytes/SHA가 publication의 고정 값과 모두 같음을 읽기로 확인했다. 원문을 고치거나 역사 시점의 미확인 문구를 최신 결과로 덮어쓰지 않았다.

| 공개 원문 | bytes | SHA256 |
|---|---:|---|
| `docs/07-investigation/INV-AUTH-20261129-01.md` | 8104 | `5b109d27af1626ac5eed1d9a1d6aae7a9e9876301ac3dc3a530db9e858d99da1` |
| `docs/04-deployment/AUTH_V2_NATIVE_EXECUTION_2026-11-29.md` | 5665 | `d61e38c5434009a4056d705e4840d1209e67af0f99eccee2398c9dab5272696c` |
| `docs/04-deployment/ASSET_RUNTIME_OBSERVATION_EXECUTION_2026-11-29.md` | 8432 | `0a2ac05a443f76ba3559c8bd52e2b215419b80c1ded336bfc986b66282e7dfb8` |
| `playbooks/supplements/04_observation_evidence_scope_2026-11-29.md` | 6955 | `95dc534e00c49daa1f91d1cfe080e2e18a20d4716422e99c837e833856d11ede` |

## 기존 자료 보존

기존8파일은 앞선 `knowledge-backups/before.json`의 bytes/SHA와 등록 전후 모두 같다. 기존2문서 catalog·유효기간·원 보충/후보·과거 AI 원문/검토/FAIL에는 쓰지 않았다.

| 기존 파일 | bytes | SHA256 |
|---|---:|---|
| `analyzer/ai/rag/reviewed_registry.py` | 4405 | `0814b3551b9b258ee898ec3dad0e2f36569dd2816b21c12d4ffd8b841b19b555` |
| `analyzer/ai/rag/knowledge_store.py` | 11252 | `5d039de58a6b46a59624e2f262e8e6887813cf70d2ae21e32bb7543acb625111` |
| `analyzer/ai/rag/retriever.py` | 3085 | `cf21a1ca30abffc2eb81ed9f71401cbb56a7348496cf291902d3766163b1d115` |
| `docs/ai/reviewed-knowledge-2026-11-26.json` | 3142 | `68473f79c40a558e258bd8309394a7e2c1e2c642db0c40320970a38c4cfce8e0` |
| `docs/06-detection/knowledge/WEB_MARKER_PACKET_CONTEXT_V1.md` | 1010 | `8baa6f75c2ff75f384f5d1d993cab6c39a42ca6d9dd6fcb85e387fa2feb4e617` |
| `docs/06-detection/knowledge/DIAGNOSTIC_CLASSIFICATION_BOUNDARY_V1.md` | 1128 | `53f60db4dd5cc84b9036e34e50fe8f477bd55758e3d26b8f82e2c07f559f9709` |
| `playbooks/supplements/04_observation_reviewed_followup_2026-11-28.md` | 8335 | `6a892e30af61ac9a54caffd229cc888b4bb17df09132e927a321752ec30a9ba6` |
| `playbooks/supplements/04_observation_evidence_scope_2026-11-29.md` | 6955 | `95dc534e00c49daa1f91d1cfe080e2e18a20d4716422e99c837e833856d11ede` |

변경 전 새 단일 publication의 DRAFT/기간 미설정 원본과 지정 코드·교훈·테스트의 사본은 create-only `runtime/ai-dispatch-security-2026-11-29/knowledge-registration/`에 보존했다. 테스트의 DRAFT 거부 사례는 임시 publication fixture로 유지하고 실제 등록 pin·30일 기간·문서/원 근거 일치를 확인하는 회귀를 추가했다. 시작 전·만료·미승인 기간 거부 회귀는 유지했다.

## 이번 작업의 검증 한계

새 시험 실행0, 모델0, VM/서비스/API 호출0이다. 확인한 것은 공개 원문 읽기·문안 대조·파일 bytes/SHA·실제 UTC를 사용한 등록 메타데이터 갱신뿐이다. 테스트 코드는 작성했으나 실행하지 않았고 실제 선택→모델 사용은 별도 구현 묶음 확인 대상이다. 이 문서에서 기능 PASS·보안 Gateway 전체 완성·정식 gate 승격·Release를 발급하지 않는다. 승인 VMware 구조·모델·고정 버전과 기존 실패 원본은 유지한다.
