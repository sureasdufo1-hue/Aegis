# EV-AI-RESIDENCY-001

Date: 2026-11-30 KST.

Selected Gateway residency60¡æ180seconds; operator-only integer range60..300, omitted default60. Same pinned model/runtime/8K, HDD cache, VMware4, ELK/Wazuh6 and resource guards.

Runtime cold:78.542s/123.434s HTTP200, **15s target FAIL**. Model reuse after75.186s and immediately:2.216s/1.831s HTTP200 with same runner identity. PASS for selected reuse/residency behavior, not general latency/quality. Same input may benefit from prompt cache. Automatic expiry180.206s, resident/runner0: PASS. Four actual generations, two tensor loads, no preload/unload generation.

Actual test CLI exit0; owned children/listeners gone, cache preserved: PASS for that closed lifetime. Resource samples452, free RAM minimum6,387,544,064bytes, no ELK guard stop in captured session. Final local regression201PASS, RuffPASS. Previous FAIL and formal gates unchanged. New operational180seconds/budget2 unused; not preloaded, eventual cleanup unobserved.

See docs/04-deployment/GATEWAY_MODEL_RESIDENCY_2026-11-30.md. Private payloads, trust config and keys remain outside Git.
