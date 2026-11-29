# SYN 수량 관측의 스캔 오분류 수정

2026-11-29 KST. [EV-TUNE-004](../../evidence/EV-TUNE-004/metadata.md)는 분류 수정·한정 운영 반영·새 실측 요청의 결과를 기록한다. VMware·고정 버전·패시브 Sensor·모델·기존 승인 분리를 유지한다. 전체 튜닝·E2E 인수를 대신하지 않는다.

## 원인과 수정 경계

SID9000005는 허용 포트 집합을 향한 TCP SYN **3개/10초** 조건이다. 단일80포트의 정상 HEAD2개와 무해 표식 HEAD1개로도 조건에 맞는다. 이 수량 신호만으로 여러 포트 탐색이나 T1046 행위를 확정할 수 없는데, Wazuh100101의 포괄 선택과 상관 엔진의 metadata/문구 분류가 이를 정찰 단계로 확대했다. 기존 두 단계 HIGH 후보는 수정 필요성을 드러낸 과거 결과이며 새 정확성 PASS 근거로 재명명하지 않는다.

- Suricata 소스9000005는 rev2로 올리고 `SOC-VOLUME: Bounded TCP SYN burst observed`, `classtype:misc-activity`, 명시 priority2, `severity Medium, stage Observation`으로 의미를 한정했다. 주소·포트·flags·threshold 조건은 유지하고 포괄 T1046 metadata를 제거했다. **경보를 없애는 임계값 조정이 아니다.**
- Wazuh100101은9000001–4만 선택한다. 새100122는 정확한9000005만 level6으로 받아 수량·스캔 의도/침해 미확정으로 설명하고 MITRE를 부여하지 않는다. 나머지 기존 규칙·별도100130·decoder·512 옵션·Compose는 보존한다.
- 상관 엔진은 정확한 source/engine/gid/SID 경계에서9000005와100122를 일반 활동으로 처리한다. 원래 다른 스캔 규칙·웹 양성 조건을 통째로 제외하거나 underlying SID가 없는100101을 추측해 재분류하지 않는다.
- 한국어 해석은 원 rev1과 새 rev2 문구를 모두 중립 수량 관측으로 표시한다. 알려진 Manager wrapper 안의 RECON/SCAN/SSH/SQL 문자열과 옛 T1046 metadata가 공격 단정으로 되돌아가지 않게 한다. 원 source signature·우선순위는 보존한다.

## 확인된 결과

| 확인 범위 | 실제 결과와 한계 |
|---|---|
| 로컬 회귀 | 좁은64개·영향223개, 총287개에서 failure/error/skip0. 합성 회귀이며 실제 새 트래픽 증거가 아님 |
| 같은 EV036 EVE metadata2개 재생 | 원문 객체·SHA 보존.9000005의 정찰→일반 활동 변경으로 잘못된 다단계 후보1→0,9010001 웹 단계는 유지. 새 네트워크/모델 요청0 |
| 기존 Host 콘솔 조회 | 같은 수신5행 bytes를 유지하고 후보1→0. reader CONNECTED·journal bytes 동일·모델 NOT_REQUESTED. 수신행을 삭제하거나 승인 경보로 승격하지 않음 |
| 같은 실제 PCAP2개 오프라인 대조 | 각각 정상HEAD2+무해표식HEAD1. 전후 전체5경보의 packet/tuple/time/PCAP index/건수 동일;9000005 rev1→rev2만 변경. 선택 SYN1·웹1·별도INFO3 유지 |
| 기존 Manager | 전체 native 구성 검사·소유 daemon 재시작1회·같은12개 합성 입력 전후 분류 대조. 실제 새 Agent→Indexer 전송 인수와 구분 |

로컬 lint 대조는 기존 C408 한 건이 전후 동일하고 새 finding0이다. 전체 lint clean으로 표시하지 않는다. 위 재생·Host·오프라인·Manager 결과는 서로 다른 확인 범위이며 같은 실행 횟수나 고유 사례 수로 합산하지 않는다.

오프라인 첫 before helper는 `tx-control`이라는 이름을 정상 전용 입력으로 오해해 기대값이 틀렸다. 실제 두 PCAP 모두 정상2+표식1이며 원 native 엔진 exit0이었다. 기존 입력·명령·실패를 수정하지 않고 송출 영수증/PCAP 결속을 읽기 전용으로 확인한 뒤 기대 해석을 정정했다. 이를 탐지 실패나 새 정상 음성 인수로 바꾸지 않는다. 이전 capture run01·02의 FAIL도 보존하며 다른 실행의 성공으로 덮어쓰지 않는다.

## Manager의 정확한 적용·보존

실제 Manager ID는 `d459a831ac7217b84001d6548f3716050d494675e1b48ac681a737670a54ac0a`, image ID는 `sha256:8665c9807a5765253c79e4b072a1b7462c997bd69be949118a8d82ce44dd33e9`다.4.14.7을 확인하고 기존 Manager 안에서만 `wazuh-control restart`를1회 수행했다. analysisd PID14704→25736, 필수 daemon10개·Agent001/002 Active를 확인했다. 완료 시각은2026-11-29T08:25:13.871158Z다.

source/native XML은3,756B/SHA `1c3d7db8cc513798c22e2e9d9744371b1a9ec66b486155a3a02a276978b27ea9`로 같다. 사전 on-disk도 이미 새 source였으므로 사전 logtest를 옛 loaded 분류의 재현이라고 부르지 않는다. 실제 이전 cohort는3,329B/b00f…이며 원복 검토 시 이번 private 사본을 사용한다. 예전 C2 이전3,312B/b911 snapshot은 별도 역사 기록이다.

12개 합성 입력은 scan-specific9000001/4→100101/6/T1046,9000005 옛/새 문구→100122/6/no MITRE, unknown9000006→100100/3, 진단9000020→100121/3, 검증9039001→100120/3, 웹9010001→100102/10, 인증 빈도9020001/9020010→100103/8, C2지표9030002→100104/13, 기존 Python HTTP decoder→100130/3이다. 전후 같은 fixture bytes를 사용했다. 기존 Manager 내부 logtest sandbox 결과이며 별도 network-none clone이나 실제 공격 결과가 아니다.

세 컨테이너의 ID/image/StartedAt/mount/port/network·Windows bind inode/device/ACL을 보존했다. 보호된 다른 native5파일의 내용·권한은 같다. `client.keys` inode565432→475693은 소유 재시작 후의 변경으로 별도 기록했으며 bytes·권한은 동일하다. 키·권한·포트·컨테이너 재생성·이번 분류 수정 외 규칙 게시·모델 호출은0이다.

private 기록은 `runtime/syn-volume-stage-2026-11-29/`의 source 사본·`real-metadata-comparison`·`console/restart-verification`·`native-sensor`·`native-manager` 아래 있다. Manager 결과 JSON1,023B SHA `e93bc3d827e13d6f5be16637106fbf1f661891510e863faee81f193289daa92a`, 전후12개 요약은 각각3,318B·같은 SHA `dcb508abcb3ec1a03fd355b397ec3c10f7fba6cdbb05f1d135ab0531bfaf3070`다. 비밀·원문 전체는 공개하지 않는다.

## Sensor 실제 운영 반영

선택 운영 규칙을741B/5e249…에서730B/SHA `fe028d8069a46bb9a591fd29bfbe3a357a91fd22bf588805258ba7096c7f99c7`로 반영했다. root:110/0644를 유지했고 `SIGUSR2`를2026-11-29T08:39:15.487889Z에 정확1회 보냈다.08:40:12.937134Z의 socket reload 확인까지 같은 Suricata PID1605/start20751, 규칙52,609/실패0/건너뜀0을 보존했다. STATE/YAML·다른9개 입력·6guard PASS와 모든 SSH 종료를 확인했다. 이는 운영 규칙 반영 범위이며 새 실제 경보의 전송 결과와 구분한다.

`native-sensor/syn-live-apply-01.json`은486,045B/SHA `10e31e2e48cf366f5bb1ff79013e742a9160602c33527bbccb6484b5db33f40e`로 보존한다. 선택 파일 외 설정·NIC·서비스 기동·모델 변경을 확대하지 않는다.

## 수정 후 새 실측·화면 확인

별도 run04에서10.77.20.20:45170–45172→10.77.30.20:80으로 정상 HEAD2개·무해 SQL 문자열 HEAD1개만 전송했다. 요청3개는8.14ms 안에 끝났고 모두HTTP200/body0, 애플리케이션 재시도0이다. 실제 SQL 실행·침해 시험은 아니다.

| 확인 항목 | 새 run04의 실제 결과 |
|---|---|
| 양쪽 PCAP | 각각3,531B/30records. 전체 EOF·IPv4/TCP 체크섬·원 IPv4 패킷 집합·흐름별 TCP 순서·요청 SHA 일치. 캡처를 수정하거나 체크섬을 재작성하지 않음 |
| Sensor PCAP SHA | `3530c7be593b38e38307eee7738aee04345c7dc2879bcac640ee37f947e927d2` |
| Victim PCAP SHA | `8118e7fb93174ef780926cc5df414c5505e8a3ebf3dfc7cdf758972e2ff7b9cb` |
| EVE |9000005/r2·severity2·Observation1건과9010001/r3 표식1건. 정상 두 흐름 웹 경보0. 첨부 패킷은 양쪽21/28번이며 표식 전체 요청24번과 구분 |
| Manager·Indexer 조회 | 첫 조회0행 상태에서는 성공 판정하지 않음. 후속 완결 조회5행에서100122/6·100102/10을 각1건 확인, 두 원천 시각·tuple·rev·Agent001·EVE hash 결속 |
| 상관·대시보드 | 수신5행을 유지하고 후보0건. 표준8878의 실제 브라우저 재열기에서100122·미검토 표시·후보 없음 확인. 승인된 경보·침해 집계로 승격하지 않음 |
| 복구·보호 | Victim의 임시 TX off/on 이후65개 feature 전체와 NIC/boot가 원래 값. 모든 캡처 unit·SSH 종료, 새 run의 신호·서비스 재시작·규칙/망 변경0. 기존 사건·원 FAIL 보존 |

새 Manager 경보 ID `1795941837.380696`과 `1795941837.382835`만 기존 컨테이너의 `alerts.json` 제한 읽기1회로 대조했다. 실제100122의 `rule.mitre`는 없고 설명은 중립 수량 관측이다. 두 `full_log`에 원래의 줄바꿈1개를 붙인 SHA가 각각 EVE 행의 `caefed0e…`·`e87559d8…`와 정확히 같다. reader가 MITRE 필드를 반환하지 않는다는 사실을 이 확인으로 대신하지 않았다. 기존100102의 T1190 원문은 보존하되 문자열 일치를 SQL 실행·침해 판정으로 해석하지 않는다. 새 reader 권한·원문 저장 인수·모델 호출은 없다.

`post-tune-capture/handoff-final.private.json`의 당시 Manager 확인 대기 상태는 수정하지 않는다. 후행 `manager-live-read/verification.private.json`이 실제 확인을 보충한다. 원천 NOT_VERIFIED·분석가 결론·AI 로컬 검토·운영 조치 승인은 별도이며 이번 묶음의 모델·승인 상태 변경0이다. 이전 capture FAIL·AI FAIL·기존 업무·정식 gate는 유지한다.

## Phase Result

Phase: SYN 수량 관측의 원천·Wazuh·상관·한국어 분류 수정  
Status: PASS — 해당 분류 수정·운영 반영·단일 새 시험 범위.

### Completed
- 중립 source rev2·Wazuh100122·상관/한국어 경계, 기존 EVE/PCAP 대조, Host 수신 보존·후보 수정, Manager·Sensor 한정 적용, run04·브라우저 확인.

### Runtime Values
- Manager4.14.7·XML3,756B/1c3d…·analysisd14704→25736·daemon10·Agent001/002 Active. Sensor PID1605/start20751·52,609/0/0 불변, reload1회. 새100122/6·100102/10, 수신5행·후보0건.

### Tests
- 로컬287개, 같은 PCAP2개, 같은 EVE2개, 기존 Host 수신5행, 합성 native12개 전후, 새 정상2+표식1 요청의 양쪽 캡처·경보·화면. 범위 간 중복 합산 금지.

### Evidence
- EV-TUNE-004의 선택 metadata·source/영수증 해시와 위 private 기록. 민감 원문·PCAP은 공개하지 않음.

### Issues
- 이전run01·02 FAIL·최초 before 기대값 오류 보존. 전체 탐지/튜닝/침해/E2E PASS 아님. 한 번의 제한 시험으로 모든 정상·공격 입력의 정확도나 지속 가시성을 보장하지 않음.

### Changes
- 분류 의미·소비 경계와 필요한 한정 적용. 고정 구조/버전·망·키·승인·모델 기준 유지.

### Git
Branch: main  
Commit: 이 문서의 전달 Git 이력 참조  
SHA: 이 문서를 포함한 실제 Git 이력 참조.

### Gate
Gate: GATE-TUNE-01 및 기존 정식10 PASS/4 BLOCKED 변경 없음.  
Result: BLOCKED — 전체 튜닝·종단 인수 조건은 남아 있으며 해당 구성요소 PASS와 구분.

### Next Phase
남은 정식 인수 조건을 승인된 범위에서 마무리한다. 새 모델/가속 및 인수 기준 변경은 기존 미승인 ADR을 임의 적용하지 않는다.
