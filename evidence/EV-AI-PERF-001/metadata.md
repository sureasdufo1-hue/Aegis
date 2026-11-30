# EV-AI-PERF-001

Date: 2026-11-30, Asia/Seoul.

Scope: Fixed-model authenticated chat latency improvements; three exact previous blocked inputs and two identical current benign connectivity requests. Synthetic inputs through actual local native runtime; not observed hostile activity.

Functional cases: PASS. Overall blocked HTTP 50ms target: FAIL (first request 58.784ms). Normal 15s target: met by two selected samples only; general SLA and full workload acceptance NOT VERIFIED. Previous FAIL records remain unchanged.

Manager joins: 5 measured exact record/payload hashes. Subsequent ELK/GUI verification: BLOCKED because existing ELK resource guard stopped its containers before the performance model run. No full E2E PASS.

Read `docs/04-deployment/GATEWAY_CHAT_PERFORMANCE_2026-11-30.md` for measured boundaries, batching durability tradeoff, environment comparability, test results and running-state limitations. Private request fixtures, keys, configs and native logs are not committed. Deception / AI Canary remains v3.0.
