# EV-WAZUH-004 —1515 server CA hardening and bounded acceptance

Evidence ID: EV-WAZUH-004
Requirement: AGENTS.md sections14/16/17/18; real trust evidence, registered-key preservation, no false PASS.
Design: approved ADR-013 VMware roles/zones/passive sensor and pinned Wazuh4.14.7; existing LabCA reused. No enterprisePKI, newproductionport or firewallchange.
Implementation Phase: operations validation step2; Manager1515 server identity and later Agenttrust configuration.
Test: [live server TLS](server-tls-tests.json), [owned Manager change](manager-server-ca.json), [key protection](registered-key-protection.json), [health](post-change-health.json).
Scenario: authorized management10.77.10.10:1515, zero enrollment application bytes; separate isolated native fixture with no productionmounts/ports.
Timestamp: Manager report completed byfilesystemmtime 2026-11-24T13:02:10.072558+00:00; health has exactcollectorfinished_at. Per-handshake timestamps were not recorded. Publication 2026-11-24T13:22:55.773369+00:00.
Component: canonical soc-wazuh-manager/indexer/dashboard; registered Sensor001/Victim002 preserved.
Expected: CA+IPacceptance; wrongCA/name rejected; existingkeys unchanged; actualAgenttrust/nativepath separately validated.
Actual: live serverCA/IP and2negative tests PASS; nativeacceptance0completed cases; Agentconfiguration not applied.
Result: BLOCKED forwholeoperations step2. ServerCA andrecordedhealth are scoped PASS.
PCAP: not applicable; no attackscenario or packetvisibility acceptance claimed.
Rule: unchanged; no detectionrule deployed bythiswork.
Incident: benign configuration validation; no compromise claim.
ATT&CK: not applicable; no forcedmapping.
Git Commit: main at3db8b8af434e824f664f72f4a31957a8afa9f00d; no taskcommit asserted.
Final seal: BLOCKED pending actualAgentextension/review; currentmanifest hashes this interim publication only.

## Phase Result

Phase: Manager1515 serverCA hardening; native/Agent acceptance remain separately blocked
Status: BLOCKED

### Completed

- [Original1515](ca-baseline.json) was selfsigned/noSAN; approvedCA rejectedcode18. Afteroneownedrestart, [same newleaf](server-tls-tests.json) passedCA+IP; wrongCA rejectedcode20 andwrongname rejectedcode62. All3livehandshakes sent0enrollment applicationbytes.
- [Nativecrypto/parser/restart](manager-server-ca.json) passed inits statedscope. authd-t is parser-only; separate cryptographic checks andactualservedTLS supply certificate evidence.
- Existing cert/key inodes/UID/GID/modes0644/0600 were retained. [Clientkey bytes](registered-key-protection.json) SHA03b98.../UID0/GID999/mode0640 stayedexact; only client.keys inode101730→841038 changedaftercompletedownedrestart.
- [Readonlyhealth](post-change-health.json) verified canonical3containers, requiredManagerdaemons, pinnedManager4.14.7,7HTTPS200requests, Indexergreen, DashboardAPIgreen andexact5Windowslistenerpairs.

### Runtime Values

- Live1515: TLS1.2/ECDHE-RSA-AES256-GCM-SHA384; leafDER SHA b6d9ae15587bf7ff319664ed050d8b7e4a7879693337739c3ebbb61fb22f5c75.
- Leaf: existingLabCA signed, CAfalse/serverAuth, IP SAN10.77.10.10, DNS SANsoc-wazuh-manager. ExistingFilebeat/API/Dashboard certificate roles unchanged.
- Agent001/002 DBstatus was disconnected duringparent-declared intentionalVMmaintenance. Thisdoesnotestablish allAgentsActive or postboot endpoint connectivity.

### Tests

- Server positive/negativeTLS: PASS for3actualtests. Freshregistration: NOT VERIFIED.
- [Isolatednativeattempts](native-fixture-attempts.json): BLOCKED,0completedCA/identitycases. Attempt01 exposedprivate/tmp noexec; boundeddiagnostic confirmedit. Attempt02 executedactualnative4.14.7 butexitedbeforepositiveTLSrequest. Exactstartupcause isUNRESOLVED because early-exit nativeoutput wasnotretained; no certrejection/nativeverificationPASS isclaimed.
- [AgentCApath](agent-ca-status.json): BLOCKED,0actualAgentconfigapplies. Original/candidate nativeparserpreparation isnotdeployedtrust evidence.

### Evidence

- PublicJSON contains only selectedobservations/hashes/controlledLabidentities. No key/certPEM, credential, token, rawarchive or fullruntimeconfig ispublished.
- [Private sourceindex](source-index.json) recordsfullactualSHA references. [Failures](preserved-failures.json) remainBLOCKED; syntheticpreflight tests arenotpromoted to runtimePASS.
- Recovery prerequisites: [fullcoldbackup](../EV-HOST-016/metadata.md) and [boundedephemeralManagerrestore](../EV-HOST-018/metadata.md). Persistent/fullSIEMdisasterrecovery isnotinherited fromthose scopes.

### Issues

- NativeCA/identityacceptance andactualAgentCApath/effectiveconfig remainNOTVERIFIED. No furthernativecaps/prodpath relaxation or blindtrials wereperformed.
- Sensor/Victim awaitparent-managedboot/sourceguard/webrefresh beforeAgentapply. Reuse03only ifexactcurrentmetadata+hashes match; do notrelaxguards afterboot.
- Browserrendering, newEVEtransport, nativefreshregistration andwholeE2E/release arenotaccepted bythisrecord. Historicalscoped SIEMproofs remainseparate.

### Changes

OnlyManager1515 existingservercert/key bytes werechanged; existingconfig/ports/registeredkeybytes preserved. Publication makesno runtimechange.

### Git

Branch: main
Commit: no taskcommitasserted
SHA: 3db8b8af434e824f664f72f4a31957a8afa9f00d

### Gate

Gate: wholeoperations1515truststep
Result: BLOCKED
ServerCA/IP/negativeTrust subtests: PASS in3recordedhandshakes; Agent/native/fullrelease areseparate.

### Next Phase

AfterauthorizedVMreturn, exactpostboot sourceguard andwebrefresh, applypublicCA/server_ca_path toexisting001/002; validateeffectivenativeconfig, unchangedkeys andrequiredlivechecks. Extendthisevidence beforefinalseal. Neverre-enroll/deleteexistingkeys toforcePASS.
