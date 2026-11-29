# VERSION-DRIFT-007 — ELK 전체 버전 정합 제안

Date: 2026-11-29 Asia/Seoul.

Baseline Version: 최신 승인 구현계획의 Elasticsearch/Kibana8.19.20. 기존 ELK Logstash source pin8.17.3.

Detected Version: 실제 정지된 ES/Kibana/Logstash 컨테이너 image tag8.17.3. 새8.19.20 엔진은 실행하지 않았다. exit137을 OOM 원인으로 추정하지 않으며 관측 OOMKilled=false와 구 종료시각을 구분한다.

Current Official Stable: 전체 최신 stable은 NOT VERIFIED. [공식 Logstash8.19.20 릴리스](https://www.elastic.co/guide/en/logstash/8.19/logstash-8-19-20.html)와 [Kibana 동일 버전 권고](https://www.elastic.co/guide/en/kibana/8.19/setup.html)를 확인했다. 더 최신 제품의 존재가 승인 pin 변경 근거가 되지는 않는다.

Compatibility Impact: ES·Kibana 승인 버전을 유지하고 Logstash8.19.20으로 정합하는 제안이다. 구8.17.3 volume/queue를 새 image에 연결하지 않는다. plugin/config·keystore·TLS·실제 수집과 검색/시각화는 별도 확인 전 미검증이다.

Security Impact: HTTP/default 자격/공개 ingest/root/임의 좌표·원문 변경을 새 경로에 승계하지 않는다. 기존 계약을 약화하는 Basic/FLS 우회나 admin reader 사용은 없다.

Decision: KEEP_BASELINE for ES/Kibana; UPGRADE_PROPOSAL for Logstash only. [ADR024 후보](../02-architecture/ADR-CANDIDATE-024-ELK-SOC-ACTIVATION.md)의 선택 전 다운로드·기동·실제 pin 적용은 없다.

ADR Required: YES — Logstash pin·전체3서비스 기동·명시적인 유한 Trial 범위.
