# 새 실측 PCAP의 Snort 대조·사건 연결 실행 검토

> **후속 실행:** [실제 결과](FRESH_SNORT_CASE_EXECUTION_2026-11-25.md)에서 두 PCAP의 native Snort·소유 작업 정리·실제14단계/보고서·자체 UI를 인수했다. 아래 BLOCKED는 준비 시점이며 전체 미인수 gate·초기 오류 이력은 후속 기록에 구분해 보존한다.

Date: 2026-11-25, Asia/Seoul. [새 웹 실측](FRESH_WEB_CHAIN_EXECUTION_2026-11-25.md)의 후속이며 VMware4VM/3zone·고정 주소·Suricata primary/passive·Snort secondary/offline·Wazuh4.14.7과 고정 버전을 유지한다. 새 트래픽·VM/정책/운영 설정 변경 없이 보존된 실제 두 PCAP을 사용한다.

## Native 실행 경계

- [기존 canonical 배포](SNORT_DEFAULT_DEPLOYMENT_EXECUTION_2026-11-25.md)는 재실행하지 않는다. root:root0644 세 파일의 기존 byte/hash/metadata를 보호하고 실제 `/usr/local/etc/snort/snort.lua`를 override 없이 읽는다. SQL rule은 **9100010 rev5**다.
- 원 Sensor PCAP은 정상1,188B/10record SHA `241a7d538b1b27d6f572219adc26be59d358faa97e607c8f26b85c500044059c`, SQL1,203B/10record SHA `39e495cf914d63c463826fa447673469bc56d870daa80075b949315a22c15c10`이다. private Sensor receipt의 base64를 정확히 decode·create-only로 stage하고 원본은 보존한다.
- 기존 parent/discovery는 같은 bytes로 재사용한다. 최신 Sensor discovery는 Suricata48708/ONLINE15 fullguard, prefix manifest·전체 파일, monitor 무L3·자원을 관측했다. Stage/GO/collect/cleanup 시 fresh guard와 pinned canonical identity를 다시 대조한다.
- 새 job/verifier는 기존4PCAP/27flow/278records를 이번 **실측2PCAP/2flow/20records/합성0**에 새로 동결했다. loader/version/DAQ/`-T`/normal/SQL의6명령이며 기대값은 정상 전체 경보0, SQL 전체 경보 `1:9100010:5` 한 건이다. 다른 custom/builtin 경보를 제외하고 통과시키지 않는다.
- 전용 RUN `/var/lib/soc-lab-web-auth/20261125-snort-default-02`와 소유 unit만 create-only로 사용한다. MemoryMax1GiB/Swap0/Tasks64/Runtime180초/CPU120초/출력한도8MiB·capless·PrivateNetwork·RO보호와 READY→단일GO를 유지한다. 보호대상은 production PID/exe/argv/source/cache/socket/pidfile·canonical3파일·Snort prefix다.
- stage source/YAML 복구 사본을 먼저 보존한다. 불확실 launch는 재전송하지 않고 exact plan/inode/InvocationID와 terminal 상태를 관측한 뒤 수집·정리한다. 이미 보낸 collect의 불확실 결과는 자동 재시도하지 않는다. 소유 unit 밖의 서비스·VM·파일은 중지/삭제하지 않는다.

## 실제 사건 연결

새 retained registry는 trusted local launcher의 source/metadata/조사 사실 핀을 명시적으로 받는다. 조회마다 원 EVE·양쪽 전체 PCAP·같은 Wazuh metadata를 다시 검증한 후 **보존된 실측 사례**로만 반환한다. 기존3사례/raw-backed bundle·live15분/60초 조건·PCAP 다운로드 allowlist를 유지한다.

새 사례 `web-sql-20261125`는14단계 조사와 공개 가능한 fact/한계·보고서를 연결한다. 명시 검토 판정의 작성자·근거를 고정하며 악성 의도·침해 성공·ATT&CK·실행되지 않은 대응·튜닝을 추정하지 않는다. 원문/private path/PCAP download는 새 API 응답에 넣지 않는다. 원 ONLINE 수신 문맥과 과거 표시를 구분하며 현재 사건으로 재승격하지 않는다. 과거 E2E005 UTF8 FAIL과 전체 저장/native Dashboard/SIEM/E2E/Release BLOCKED는 그대로다.

로컬 Snort/실행기 **41 passed, 5 subtests passed**와 retained/API의 **84 passed**는 모의·fixture 범위다. 실제 native·사건 화면·보고서 인수를 대신하지 않는다. 준비 단계 Status: BLOCKED — 실제 실행과 후검증 전.
