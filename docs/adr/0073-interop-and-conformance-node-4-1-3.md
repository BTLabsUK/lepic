# ADR 0073: Interop and conformance on epic v4.1.3

Status: accepted
Date: 2026-12-04

## Context

The nodes that LEPIC users connect to move from `v4.1.2` to `v4.1.3`. The tag points at
`9eebde56ec2a8dfa3a5ab0ccfb474a543ae85344` since 2026-12-03 (before that, at `f3c7e021`).
The review in `docs/compat/upstream-4.1.3-review.md` found no change to a rule that LEPIC ports:
`api/src/types.rs` gains two optional status fields on the owner API, and two constant paths in
`core` are spelled differently. The pool, the foreign API, the config defaults and the P2P
messages are unchanged.

## Decision

- The interop stacks (`interop/pins.env`, `interop/miner`, `interop/live/miner`) run and link
  `epic` `v4.1.3` at `9eebde56ec2a8dfa3a5ab0ccfb474a543ae85344`. `NODE_RUST` stays `1.99.1`,
  which the tag's `rust-toolchain.toml` names.
- The conformance workspace links the same tag, with the `[patch]` of ADR 0059 for
  `epic-wallet` `v4.1.0`'s node dependencies. `Status::from_tip_and_peers` takes two more
  arguments; the harness passes `0, 0` for the inbound and outbound counts.
- `upstream.toml` records `9eebde56` for the node modules. The golden vectors are regenerated;
  they differ only in the recorded node commit and in the node user agent of the engine vectors.
- The pairing vectors are not regenerated: they come from `epic-pairing-kit`, whose own drift is
  unrelated to the node.
- The acceptance run expects `node_version` `4.1.3`.
- The pin records a commit, not only the tag, because the tag has moved once.

This supersedes the node lines of ADR 0038 (interop) and ADR 0059 (conformance). `epic-wallet`
stays at `v4.1.0`.

## Consequences

- Interop, conformance, vectors and `upstream.toml` name the node release the network runs.
- No product code changes. A later release that changes a ported rule needs a new record.
- The conformance lockfile pulls `zip` 9.4.1 and the dalek 3 crates through the node crates.

## Alternatives considered

- Stay on `v4.1.2`: the reference node would differ from the nodes users run.
- Pin `f3c7e021`: it is not the tag any more, and it lacks #181 and #182.

## Related

- ADR 0038: interop node at `epic` `v4.1.2`.
- ADR 0059: conformance and vectors on `epic` `v4.1.2`.
- ADR 0020: reference wallet and node.
