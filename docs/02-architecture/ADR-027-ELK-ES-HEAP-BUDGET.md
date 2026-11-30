# ADR-027 — ELK ES heap budget for fixed-model coexistence

Date: 2026-11-30 KST. Status: **APPROVED**.

Decision authority: the user selected “ES heap만 2GiB로 조정 (권고)” after reviewing `docs/04-deployment/INVESTIGATION_ANSWER_RESOURCE_OPTIONS_2026-11-30.md`.

This decision supersedes only ADR024 A's **ES heap4GiB** value with **heap2GiB** (`-Xms2g -Xmx2g`). The ES container limit remains6GiB, Kibana2GiB, Logstash3GiB/heap1GiB. Images/digests8.19.20, existing volumes, loopback TLS ports, dedicated bridge, single-node/Trial mode, Wazuh, VMware, IDS/model versions and 8K context remain unchanged. Trial is not renewed. The current session's16:03:12 KST end and5GiB RAM/storage guards remain unchanged.

Observed reason: a pinned7B model occupied about5GiB while ES used a4GiB heap. The actual ELK5GiB host RAM guard stopped the ELK stack during a test. Other attempts/temporary caches did not establish stable coexistence. Those FAIL records remain. A smaller ES heap is a resource tradeoff, not a claim of faster inference or sufficient production capacity.

Implementation: preserve stopped-volume backups/hashes and old configuration/inspect/logs; recreate only ES with its same pinned image/data volume; observe the new container ID/environment and contract; create a new source/identity-bound preparation. Never reuse the old ID's preparation as new native evidence. Verify Compose syntax and unchanged Logstash configuration binding, authenticated TLS/license/green, Kibana readiness, and both Logstash pipelines before the same investigation-question workload. No `down -v`, data deletion, version upgrades or Wazuh/VM stops.

Acceptance is measured separately for response completeness, latency and resources. Heap2GiB can increase GC pressure; container health alone is insufficient. Rollback: stop the owned ELK session, restore heap4GiB and recreate ES using the preserved image/volume/configuration, bind the resulting identity anew, then recheck readiness. Original failed records and prior version pins remain historical evidence.
