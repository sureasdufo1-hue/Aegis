# EV-ELK-RESOURCE-001

Date: 2026-11-30, Asia/Seoul.

Scope: Existing ELK recovery with unchanged containers/volumes/versions and resource guards; exact prior performance request bodies with six services and four VMs running. Synthetic input, actual local runtime observations.

Results:

- Recovery and bounded observed operation: PASS for the recorded interval only.
- Three selected blocked HTTP requests: PASS for 50ms in these samples; prior FAIL unchanged.
- Cold normal request: FAIL for 15s (98.672s). Warm normal sample: PASS (1.546s); no general SLA.
- Gateway FINAL → Manager → Wazuh Indexer → ELK, five selected events: PASS.
- Actual GUI revalidation: BLOCKED by browser/Windows computer-use service timeouts.

First Kibana 120s startup failure is preserved separately. Kibana preparation is bounded at 240s; all other guards/deadlines stay in force. Unit checks: 54 PASS, not native acceptance. A later pre-model CIM timeout is also retained; direct Windows byte observation preserves the same 8GiB resource bounds, with another disjoint 87-check bundle passing. This startup-only change is separate from the earlier native chat measurements.

Details: `docs/04-deployment/ELK_RESOURCE_RECOVERY_CHAT_E2E_2026-11-30.md`. Private runtime receipts/backups remain local. Manifest hashes immutable snapshots; it does not pin future contents of active files. No global release or 24h stability PASS; earlier failures and formal gate registry remain unchanged.
