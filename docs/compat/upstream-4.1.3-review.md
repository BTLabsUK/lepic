# What LEPIC takes from upstream 4.1.3

The `epic` node pin in `upstream.toml` is `v4.1.3` (`9eebde56`, ADR 0073). `epic-wallet` stays at
`v4.1.0` (`845b3fcf`). Every node module of `upstream.toml` records `9eebde56`. The rules LEPIC
ports are the ones in [upstream-4.1.0-review.md](upstream-4.1.0-review.md), because no rule in a
ported file differs between `v4.1.2` (`bd3a8c8c`) and `v4.1.3`.

The tag `v4.1.3` was first cut at `f3c7e021` (2026-12-02) and moved to `9eebde56` (2026-12-03). The two
differ by the pull requests #181 and #182 (15 lines in `servers/src/common/adapters.rs`). LEPIC pins
the commit, so the pin does not depend on the tag.

## Ported paths

`git diff bd3a8c8c 9eebde56` over the paths of the node modules' `upstream.paths`:

| File | Change | Effect on a ported rule |
|---|---|---|
| `api/src/types.rs` | `Status` gains `connections_inbound` and `connections_outbound` (`serde(default)`); `Status::from_tip_and_peers` takes two more arguments. | None. LEPIC reads the foreign API only, and `get_status` is an owner call. The conformance harness passes `0, 0`. |
| `core/src/consensus.rs` | `std::u32::MAX` becomes `u32::MAX`. | None. Same value. |
| `core/src/ser.rs` | `ProtocolVersion::MAX` is written `u32::MAX`. | None. Same value. |
| `core/src/libtx/proof.rs`, `keychain/src/types.rs` | Test-only constant paths. | None. |

`api/src/{foreign,foreign_rpc,rest}.rs`, `core/src/{global,core/*}`, `libtx/{aggsig,mod,secp_ser}.rs`
and `keychain/src/{extkey_bip32,keychain,mnemonic}.rs` are identical. `cargo xtask upstream-drift`
lists no upstream commit that touched a ported path since the recorded commit.

## Other upstream changes

These files differ between the two releases and no LEPIC module ports them:

| Upstream files | Change | Effect on LEPIC |
|---|---|---|
| `chain/src/types.rs` | Checkpoints rewritten to 100k, 200k, 500k, 1M, 1.5M, 2M, 2.5M, 3M, 3.5M, 3.71M and 3.82M. The last one moves from 3,710,000 to 3,820,000. | None. LEPIC does no header validation. |
| `servers/src/common/adapters.rs` (#181, #182) | A mainnet node past its last checkpoint refuses a header or block in the checkpointed range that skips proof of work, and bans the peer. | None. Node-to-node. |
| `servers/src/epic/sync/*`, `servers/src/epic/seed.rs`, `p2p/src/peers.rs` | Simpler bounded header sync, no switch to body sync at the tip, retry of seeds, excess inbound peers left out of outbound discovery. | None. They change when a node reports `sync_status`; LEPIC judges node progress from `get_tip`. |
| `servers/src/mining/stratumserver.rs` | Disconnected workers and their stats are dropped; a template built on a stale parent is rebuilt at once. | None. The interop miners use the stratum port of the test node; the acceptance run mines through it. |
| `util/src/zip.rs`, `util/tests/zip.rs` | Whole-archive header checks, an enclosed-path check on extract, permissions masked to 0o777. | None. Txhashset archives are node-to-node. |
| `api/src/handlers/server_api.rs`, `api/src/owner_rpc.rs`, `doc/api/node_api.md`, `src/bin/cmd/client.rs` | The status handler and its documentation carry the two connection counts. | None. |
| `Cargo.toml`, `*/Cargo.toml`, `src/bin/epic.yml`, `debian/changelog` | Version 4.1.3. Dependency updates with advisories: `zip` 0.5 to 9.4, `ed25519-dalek` and `x25519-dalek` 2 to 3. | The node reports user agent `MW/Epic 4.1.3` and `node_version` `4.1.3`. The engine vectors record the user agent. |

The transaction pool, the foreign API handlers (`push_transaction` answers included), the
config defaults, the database layout and the P2P messages are unchanged. The node's Rust
toolchain stays `1.99.1`.

## Conformance and vectors

The conformance workspace links `epic` `v4.1.3` with `epic-wallet` `v4.1.0`'s node dependencies
patched to the same copy (ADR 0059, ADR 0073). Regenerating the golden vectors against `v4.1.3`
changes only the recorded node commit and, in the engine vectors, the node user agent
(`MW/Epic 4.1.3`), as the identical ported rules predict. The same payload also carries the two new status fields
(`connections_inbound` and `connections_outbound`, both 0 for the in-process chain), written by
the node's own serializer. The engine vectors are recorded node output, so LEPIC's tests read them
unchanged.

The pairing vectors come from `epic-pairing-kit`, not from the node. The kit has moved on since they
were last generated; that drift is unrelated to `v4.1.3` and the pairing vectors stay as they are.

## Verdict

No LEPIC product code changes. The harness takes two call-site arguments for `Status`, new pins and
regenerated vector headers.
