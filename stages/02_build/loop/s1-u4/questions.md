# S1-U4 oracle: points the draft leaves open

Draft `docs/spec-drafts/v0.4/internet-slice.md` section 5 and rows L-01 to L-05,
Q-11; plan unit S1-U4. Written by the S1-U4 oracle session (AI, no human
review). Each point names the reading the units take (the fail-closed one where
safety is at stake) and the units that depend on it. A ruling that differs
changes those units, through the owner's standing grant (a named replacement
test or a recorded ruling), never silently.

| # | Point | Reading taken in the units | Units |
|---|---|---|---|
| Q1 | A HELLO_R of the wrong msg byte, the wrong length, or empty matches both L-02 ("HELLO_R malformed") and L-03 ("a stream message of the wrong kind or length"). | Either row is accepted; both close and act on nothing. A HELLO_R with a bad `ct_e` or `confirm_r` is L-02 exactly. | `s1u4-l02-hello-r-msg-flipped-or-wrong-length`, `s1u4-hello-r-any-field-flipped-in-transit-acts-on-nothing` |
| Q2 | No row says what the relay does when `XWing.Encapsulate` refuses `epk_c` (a HELLO whose ML-KEM part fails the key check). | Fail closed: the relay closes, sends no HELLO_R and acts on nothing; any `LinkClose` value is accepted. If the relay cannot tell (a flip that still passes the check), the client must refuse HELLO_R with L-02. | `s1u4-hello-any-field-flipped-in-transit-acts-on-nothing` |
| Q3 | The narrow draw is "a 32-byte draw" (draft 1.3), but `ct_s`'s encapsulation randomness is 64 bytes. | Three draws in this order: draw 1 is the seed of `epk_c` (`esk_c`), draws 2 and 3 concatenated are `ct_s`'s randomness. The vectors encode this order; a refused draw at any of the three sends nothing. Not a safety point; it fixes reproducibility. | `s1u4-client-draws-three-times-and-a-refused-draw-sends-nothing`, every known-answer unit, the heap scans |
| Q4 | A KEY of the wrong msg byte or length: L-01 names only the hash and Encapsulate. | L-03 (draft 5.3 defines stream messages to include KEY; L-03 covers "a stream message of the wrong kind or length"). KEY with another suite: L-05. | `s1u4-key-malformed-or-other-suite` |
| Q5 | A HELLO whose msg byte is not HELLO's (including one that turns it into KEY_REQUEST, 0x12 to 0x10, of HELLO's length). | L-03 (wrong kind or length), never L-05 and never a KEY answer; no decapsulation. | `s1u4-l03-hello-msg-flipped`, `s1u4-hello-any-field-flipped-in-transit-acts-on-nothing` |
| Q6 | `AAD = u8(0x14) \|\| u32(length)`: which length. | The `length` field of the link stream message carrying the record: the body length, 1 + ciphertext + tag (the only field named `length` in 5.3). The vectors encode it; a record whose length field is changed fails AEAD. | every record known answer; `s1u4-relay-l03-flipped-record-and-wrong-kind`, `s1u4-client-l03-flipped-record-and-wrong-kind` |
| Q7 | `LP(HELLO)` in `th_link`: with or without the stream message's 4-byte length. | Without: the HELLO frame of 2371 bytes (the frame table's Total). The vectors encode it. | known answers |
| Q8 | "A party closes the link before its counter reaches 2^32". | No record is sent or accepted at counter 2^32 or above; a party may close earlier, but at least one record at 2^32 - 2 must work. The plan's "the 2^20 limit" is the stream message size limit (1048576 = 2^20 bytes, L-04), not a counter; it is tested as a size (L-04 without reading, and inclusive at exactly 1048576). | `s1u4-client-closes-before-the-counter-limit`, `s1u4-relay-closes-before-the-counter-limit`, `s1u4-stream-limit-is-inclusive`, the two `l04` units |
| Q9 | A request whose record would exceed 1048576 bytes: no row. A relay answer that would: draft 5.3 says the relay returns no more cells than fit, but the link must not rely on it. | The client sends nothing and returns `TooLong`; the relay never sends a stream message over the limit (it may close). | `s1u4-client-sends-no-record-over-the-limit`, `s1u4-relay-sends-no-record-over-the-limit` |
| Q10 | "A relay closes the stream after KEY". | A HELLO on that stream is not answered and nothing is decapsulated. | `s1u4-relay-closes-the-key-stream-after-key` |
| Q11 | Q-11 is a queue-protocol row, but the existing mailbox layer's `QueueConfig.relay_key_hash` is not optional, and changing it would edit existing tests. | Q-11 is pinned at the link opener: `SecureLink::open` takes `pin: Option<&[u8; 32]>`; `None` returns `Q11` with nothing written or read, so no CREATE can be sent. Wiring the layer's CREATE through a link opened with the configured pin is the implementer's; no layer-level unit. | `s1u4-q11-no-pin-sends-nothing` |
| Q12 | After any L-row: may the link be used again? | No: every later request (client) or input (relay) is refused and acts on nothing; nothing more is written. `TooLong` (Q9) is local and its effect on the link is not tested. | the `l03` and `l04` record units, `s1u4-hello-*` |

## Not tested (left to the build or a later unit)

- "Show once per relay" (L-01) and every user-visible text.
- Draft 5.4: one link per queue operation batch, an idle close by the relay, the client's cached `relay_ek` (the units pass it in).
- "Records are strictly request then response": a client that pipelines two records is not tested at the relay.
- A relay that crashes mid-link (`LinkClose::Relay` exists in the API, no unit uses it).
- The bare-metal build of the client part (`cargo build -p cairn-mailbox --target riscv32imac-unknown-none-elf`) and `make verify` belong to the build.
