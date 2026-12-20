# Direct transfer from Drop — proposed direction

Design and refusal fixtures only. The deployed `wildbloom-direct/1`
readers still support only `to-drop`. This proposal keeps Drop as the
inviter and WebRTC offerer in both directions. It changes the data sender,
the person accepting and the side which makes the fresh file key. Never
infer direction from an address, file name, query parameter or old link.

Use a distinct receiving entry point and pairing purpose, provisionally
`receive` in `wildbloom.drop`, after agreement with Foregather. Keep
`/send` and stored `/get` separate. Unknown purpose, wrong direction,
unapproved ICE server, unsupported limit or relay-only request without
TURN ends the operation. No fallback to storage or open-address delivery.

## Proposed transcript

Use the existing canonical JSON, exchange, session, size, SDP and
disguising-character rules. Each message includes `v` equal to 1 and its
`event`. The table gives all additional members. Each row is contingent
on the successful preceding message and confirmed check words. The
direction is fixed by the first validated invitation.

| Sender | Index | Event | Members and effect |
| --- | --- | --- | --- |
| Drop | 0 | invite | Existing fields with `dir` equal to `from-drop`. Drop has selected one immutable source. No key or address in the link. |
| Receiver | 0 | ready | `max` in 1 to the invitation limit, bounded by local capabilities. This only agrees to see the offer. |
| Drop | 1 | manifest | Existing `name`, `size`, `type`. Refuse oversize before transmission. |
| Receiver | 1 | accept or decline | No additional members. Show name and size safely, check capacity and require an explicit decision. Decline is final. |
| Drop | 2 | offer | `sdp`, `key`. Create the peer only after receiving acceptance. Fresh key for this attempt, confined to the authenticated exchange and local memory. |
| Receiver | 2 | answer | `sdp` only. Create the peer only after accepting and validating the offer. |
| Drop | 3–7 | restart | `sdp`, sequentially after the preceding answer, within the session deadline. |
| Receiver | 3–7 | restart-answer | `sdp`, once at the matching index. |

Either side can substitute a terminal `stop` in its next available slot
after the invitation. Never send index 8. When no slot remains use the
existing terminal frame if the channel is open, otherwise close. Both
sides independently choose relay-only before creating a peer. In that
mode strip STUN and require a relayed local candidate. Keep the existing
authenticated endpoint allowlist and relay pacing at either end.

## Data and completion

Reverse the existing frame roles. Drop streams one FSWNENC2 envelope.
Only receiver writes count towards progress. Only the authenticated
receiver can return KEPT after complete verification and durable
acceptance. For a browser save require the person's confirmation after
they have checked their downloads. A click alone cannot do that. If the
channel ends after END without KEPT, show an unknown outcome and ask
the sender to check with the other person. A retry starts a new attempt,
requires fresh acceptance and never replaces an existing file silently.

For a desktop receiver use the same receiving role and a collision-safe
destination. A batch would use a separate invitation, acceptance, key
and result per file until a separate batching contract is agreed.

## Review gates

The [shared draft fixtures](../vectors/from-drop-draft.json) exercise the
proposed opening and order and guard current-reader refusal. They contain
no usable credentials or file keys. Before enabling either end, agree the
purpose, receiving page policy, size and storage budgets, add independent
positive byte vectors for both new roles and exercise a real two-client
transcript including reordering, refusal, a changed source, disconnection,
restart, lost KEPT and a colliding retry. Repeat over direct and relay-only
routes on physical devices. The original v1 fixture stays unchanged.
