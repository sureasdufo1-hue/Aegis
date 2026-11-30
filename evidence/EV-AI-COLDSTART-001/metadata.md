# EV-AI-COLDSTART-001

Date: 2026-11-30 KST.

Scope: Gateway-only optional CPU weight-repacking profile, two actual runtime-cold synthetic chat inputs under full service configuration, and native Kibana verification of the previously joined five documents.

Results: cold HTTP200 at 64.090s and 90.634s; **15s target FAIL**. Block403/model calls0: functional PASS, 82.204ms target FAIL. Current full-workload samples do not establish general SLA or long-prompt improvement. Native CPU_REPACK buffer absent in both selected loads; original model bytes/8K/runtime version and all resource guards retained.

Kibana: **PASS** for Documents5 and all five same-row ID/hash pairs after actual reload at 2026-11-30T04:04:58.376Z. This is the GUI continuation of EV-ELK-RESOURCE-001, not a new set of five incidents. Old GUI BLOCKED and other FAIL records remain intact.

Rejected mmap candidate: HTTP503, native done=false, resource guard stop. Rolled back; failed source/receipts and guard reconciliation preserved. Same ELK containers/volumes recovered. No preload/prompt generation is hidden in startup.

Latest local regression bundle: 165 PASS, 1 existing warning; not native acceptance. Details in `docs/04-deployment/GATEWAY_COLDSTART_AND_KIBANA_FIVE_2026-11-30.md`. Implementation remains in progress; no formal gate promotion or 24h stability claim.
