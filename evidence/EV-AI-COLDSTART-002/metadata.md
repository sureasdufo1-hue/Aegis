# EV-AI-COLDSTART-002

Date: 2026-11-30 KST.

Scope: runtime-cold synthetic chat under unchanged ELK/Wazuh6 and VMware4; owned model process cleanup.

Latest measured chat HTTP200: 52.319s, native load40.226s. **15-second target FAIL**; stable variance reduction NOT VERIFIED. Rejected mmap/no-repack:79.378s/78.276s; not adopted. Observed shared SATA HDD and large physical reads support an I/O/cache contention hypothesis, not an isolated causal benchmark.

Confirmed old orphan: approximately5GiB; exact observed identity recovered. Corrected cleanup plus local stop file: actual CLI exit0, owned parent+3children gone, listeners absent, cache preserved: **PASS for that cleanup scope**. Earlier parent-only receipt, wrapper Ctrl+C failure, startup BLOCKED and temporary measurement failure are preserved, not converted to successful cleanup.

Final local tests177PASS; RuffPASS. Fixed versions/model/topology, resource guards, past FAIL and formal gate registry unchanged. New operational epoch is running with unused budget2, no preload; its eventual cleanup is unobserved.

Details: docs/04-deployment/GATEWAY_LOADING_VARIANCE_2026-11-30.md. Local private raw receipts/configs remain outside Git.
