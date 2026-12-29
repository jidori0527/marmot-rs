# 313.70 wire port — plan and progress

Reference: tsubasa v1.313.70 (Go) — PROTOCOL.md + crypto/ + link/ + internal/{frame,stream,fec,report}.
This crate currently speaks the 310.34 forms (CAP_PQ|CAP_STREAM|CAP_DATAGRAM); it interops with a
313.70 server but announces none of the newer capabilities.

## Capability bits (crypto.rs constants, not announced unless listed as DONE)

| bit | const | what it means for this client | state |
|---|---|---|---|
| 0 | CAP_PQ | PQ exchange after handshake; with **pieces** (3.7) the exchange rides in the handshake, 1 RTT | TODO (pieces needs fec::Block) |
| 3 | CAP_STREAM | streams; in 312 they move to stripes / new frames | DONE (310.34 form) |
| 4 | CAP_DATAGRAM | datagrams on streams | DONE (310.34 form) |
| 7,8 | CAP_310 | report >32 stripes; datagram stripes | part of 312 work |
| 12 | CAP_BACK | QUIC look flows that come back | TODO |
| 15 | CAP_312 | **short data header 8 B (4.2), short frame forms (5.11), stream layer Reads312** | IN PROGRESS |
| 16 | CAP_TWO_KEYS | look hello with two separate key shares | TODO |
| 17 | CAP_ALONG | repairs among packets (5.12), reports with `came` bits | TODO (needs fec::Block) |
| 18 | CAP_WAITS | session kept for a day while idle | trivial (policy) |
| 19 | CAP_DATAGRAM_PACKET | datagrams of streams as packets (5.13) | TODO |
| 20 | CAP_ANY_CUT | TCP-header answer cut anyhow | N/A (no faketcp) |
| 21 | CAP_PROBED | report says which probes came | TODO |
| 22 | CAP_ELSEWHERE | spare ports from server | optional |
| 23 | CAP_NAMED | `dns:resolver/name:port` streams | server-side mostly |
| 24 | CAP_THIRDS | handshake in thirds + `long piece` field | TODO (after pieces) |
| 25 | CAP_BRIEF | short reports (FieldBrief 0x05) | TODO |
| 26 | CAP_RUNS | carried sessions in bursts | N/A (no CapCarry) |
| 27 | CAP_OUTSIDERS | mesh node stuff | N/A |

## Cap312 / "forms of 312" — the obligations (4.2, 5.11, stream Reads312)

1. **Short data header** — `sid | b0 | ctr low 24 bits | GCM`, AD = first 8 bytes, counter = b0<<56 | nearest(next, low24).
   Done in crypto.rs (`seal_phase`, `open`, `nearest`), tested.
2. **Short frame forms** ✅ (parse + expand in tunnel.rs) (read only is required; writing is optional):
   `0x13` STREAM (token last byte → one of *our* tokens), `0x14` DATA (seq u24 → nearest to highest seq),
   `0x15` FECDATA (gen u16, idx u8), `0x16` FECREPAIR (gen u16, k-1, idx, coded; seed = fec.RepairSeed(gen, idx)).
   Number folding: `near(at, last, bits) = at + sign_extend_shift((last-at)<<(32-bits))>>(32-bits)`.
   The FEC gen "newest" comes from the FEC decoder (`dec.Newest()`).
3. **Stream layer Reads312** (Go internal/stream): frames 0x10 BMEMBER, 0x11 BREPAIR, 0x12 AGAIN, 0x13 WAYS,
   0x14 WREPAIR, 0x15 COPY, short forms 0x18 LAST (STREAM + member), 0x1C LREPAIR; stripes of datagrams and of
   "beside a download" separated (two open stripes per path), whole-coded stripe repairs, per-path progress,
   report >32 stripes. This is the big one: stripe.rs/tally.rs/conn.rs/wire.rs.
   - 3a wire.rs: all 312 frame types parse ✅ (F_BMEMBER…, brief/uncut, LAST→STREAM+MEMBER, LREPAIR seed) — tests frames_312_parse
   - 3b tally: read_tally accepts up to STRIPES_ALL=400 ✅ (was 32)
   - 3b list:
     - member_of → (first, index, brief); RecvSet.brief set from the member/repair frame (brief & normal sets may overlap: setOf(of, brief)) ✅ partial (stored, not yet used in set merging/setsBelow)
     - conn: c.ways[path] from WAYS + passed(lane) in flying()/settle; else server's WAYS is ignored (loss: got ignored anyway)
     - AGAIN (thousandths) → lostAgain (used only in coveredSpells odds, send side)
     - uncut: repair of a stripe coded whole: fec.Block with whole packets (Go stripe.uncut / block E); Rust fec.rs Block is the halves layout
     - brief rounds/`datagramLife`, briefTimer (send side, brief stripes of datagrams)
     - >32 stripes in a report: only after CAP_310 bits 7|8 announced (reads310)
4. **PROBE round 0** when a length stops arriving (5.4) — tunnel/keepalive logic.
5. **faketcp TCP-header re-assembly (section 9)** — not needed: this client is UDP only.

## Order of work

1. crypto.rs short header ✅ (test: crypto::tests::short_headers_wrap_the_counter)
2. frame.rs short forms + tunnel expand ✅ (test: frame::stream_frame_tests::short_forms_parse)
3. stream layer 312: wire forms ✅, tally 400 ✅, brief field ✅, uncut setTry ✅ (see 3b list)
4. CAP_312 + CAP_310 announced in CAPABILITIES ✅ (2026-12-29)
   - DataShaper::new_short (inner=8) selected when Session::has(CAP_312) — tunnel.rs & cli
   - Session::seal_path_ctr()/header_size(); tunnel uses pk.number instead of parsing wire[4..12]
   - cli: --caps 312 (adds CAP_310|CAP_312), short STREAM token match in stream_probe
   - tested vs local 313.70 server: handshake caps 0x8199; plain stream HTTP 200; look QUIC stream HTTP 200 (50 KB in 96 ms)
   - echo 200000B incomplete on both 312 and pre-312 baselines (CLI harness: flow control) — not a 312 regression
5. ✅ WAYS (read_ways → conn.ways/ passed()), AGAIN → lost_again
6. ✅ CAP_BRIEF (25): FIELD_BRIEF 0x05 parse + whole() reconstruction (near by sends/reached/missing),
   CAPABILITIES += CAP_BRIEF; local tunnel test: brief report parsed (ctr 0x8000000000000001, packets 2, bytes 148, hold 109)
7. ✅ CAP_TWO_KEYS (16): browser-like hello — X25519 key share a key of its own (random X25519 pubkey),
   CLI --two-keys; default stays one-key hello (server takes both). CAPABILITIES += CAP_TWO_KEYS
8. ✅ CAP_WAITS (18) announced (no idle timeout set = keeps its end), ✅ CAP_PROBED (21): per-path
   came [u64;2] bitmap (come/shift on gaps), coded set by Frame::Probe, report field +16 bytes
   (FIELD_CAME_LEN); CAPABILITIES = 0x2258199
9. ✅ CAP_ELSEWHERE (22): field 6 `spare` parsed from the hybrid answer into Session.spare
   (crypto::field_spare), CAPABILITIES |= CAP_ELSEWHERE (0x2658199)
10. TODO: PROBE round 0 (5.4), brief send side, CAP_DATAGRAM_PACKET(19)/CAP_ANY_CUT(20)/
   CAP_NAMED(23)/CAP_THIRDS(24)/CAP_RUNS(26)/CAP_OUTSIDERS(27)/CAP_BACK(12), CAP_ALONG (17),
   1-RTT pieces (0+24), lossy-link self test of 312
6. then: pieces (0/24), cap 17/19/21/25, cap 12/16 ...

## Test harness

Go 313.70 server in docker (host net, localhost:25300, psk `testlock`):
`docker run -d --name ts313srv --network host --privileged --entrypoint /usr/local/bin/tsubasa-tun yamabiko-node:313.70 -mode server -listen 127.0.0.1:25300 -tun tsrv313 -tun-addr 10.9.0.1/24 -streams -psk testlock`
Rust probe: `TSUBASA_PASSWORD=testlock ./target/debug/tsubasa-cli --server 127.0.0.1:25300 --target 10.0.0.1 --look quic`
(the local server does not answer inner ICMP itself — handshake/stream is what we check.)
