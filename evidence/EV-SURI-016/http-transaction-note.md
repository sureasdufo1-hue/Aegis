# HTTP 경보 패킷 참조와 요청 문맥의 구분

Result: PASS — 한 합성 fixture의 실제 native EVE와 직접 library 카빙 대조에 한정. Data provenance: **SYNTHETIC**. 실제 인증·SIEM·E2E gate는 BLOCKED다. 기존 EV-SURI-016의3개 발행 파일은 변경하지 않았다.

9020010r3 경보의 `pcap_cnt=97`은 payload가0B인 ACK다. 이 패킷 안에 POST 본문이 있다고 해석하지 않는다. 원 EVE의 HTTP metadata는 POST `/login`, tx_id0이며 같은5-tuple의 요청은94번 프레임(payload199B)에 있다. 그 요청의 끝 SEQ가 경보 참조 ACK의 SEQ와 같음을 확인했다. fixture의 독립된 단일 패킷 요청은4·14·24·34·44·54·64·74·84·94번이다. HTTP200도 실제 인증 성공의 증거가 아니다.

고정 입력의 사전 manifest SHA를 사용해 현재 PCAP library를 직접 호출했다. 양방향5-tuple 필터는91–100번 원본10레코드를 추출했다. 원본 record header·packet bytes·시각을 그대로 보존한1,119B 파생물의 SHA는 `342bd8626cb6ed4cad005dfe96bbc4762011ee7843ee41a4146773345cdeb144`다. 요청94번은 파생4번, ACK97번은 파생7번에 대응한다. 원본/파생 모두 SYNTHETIC을 유지했다.

이 검사는 통제된 단일 flow fixture의 직접 library 실행이다. 일반 TCP 재조립·재사용된5-tuple의 세션 분리·실제 트래픽·API/브라우저 다운로드·인증이나 비인가 사용을 인수하지 않는다. raw PCAP/packet/payload 본문은 공개하지 않는다.

[선택 수치](http-transaction-selected-01.json)와 [보충 manifest](http-transaction-supplement-manifest-01.json)에 원본 증거 seal·private 원문·파생물·library SHA를 연결했다.
