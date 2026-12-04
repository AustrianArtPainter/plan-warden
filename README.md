# Plan Warden

Plan Warden is a local verification engine for changes made by AI coding agents.
A versioned plan defines what an agent may change, which commands must verify
the result, and when a person must review it. The release workflow acts on
local Git history. Publishing to a remote uses your normal Git workflow.

## How it works

1. The daemon grants a target lease and prepares a dedicated Git worktree.
   The plan defines each target's write scope and prerequisite targets.
2. Verification freezes the submitted files, checks the write scope, and
   runs a dependency graph of gates on the snapshot. Gates can declare
   artifacts that downstream gates consume. Eligible deterministic,
   offline gates can reuse cached results.
3. The daemon checks protected files and symbols against the project's
   contract ledger. Targets that require human review or affect existing
   contracts go through the approval flow. Successful verification records
   an attestation and fast-forwards the managed checkout.

The `warden` CLI serves a project dashboard on loopback and exposes the
workflow to agents through an MCP server over standard input and output.
SQLite stores local events, leases, and verification state. On macOS and
Linux, available OS sandbox features determine the isolation level recorded
in each receipt.

## Prerequisites

- Rust 1.89 or newer with Cargo, Git, and a C toolchain for bundled SQLite and
  parser dependencies.
- Node.js for JavaScript gates and tests. Use a version with `node --test` and
  the built-in `WebSocket` API for the browser fixtures.
- Chrome or Chromium for gates that use the browser pool. Set
  `WARDEN_CHROMIUM` to a browser executable if discovery cannot find it.
- A supported OS sandbox for tests that assert kernel or OS-profile behavior.
  The macOS integration suite exercises Seatbelt through `sandbox-exec`.

## Build and test

```sh
cargo build --release --locked -p warden-cli
./target/release/warden --help
cargo check --workspace --locked
cargo test --workspace --locked
```

To place `warden` on your Cargo binary path:

```sh
cargo install --path crates/warden-cli --locked
```

## Use in a Git project

Run these commands from the project root:

```sh
warden init
warden status
warden web --port 3456
```

Open `http://localhost:3456` for project state and review. Configure your MCP
client to run `warden mcp` with the same project as its working directory.
Use `warden_propose_plan` to submit a version 2 blueprint for approval. For
example, this target allows editing one file and checks that it is nonempty.

```yaml
version: 2
targets:
  - id: update-message
    scope:
      write: [message.txt]
    gates:
      - id: message-is-present
        cmd: test -s message.txt
        network: false
        deterministic: true
```

Once the plan is approved, acquire the lease, edit `message.txt` in the
returned worktree, and submit the lease ID for verification.

```sh
warden lease update-message
release_lease_id=YOUR_LEASE_ID
warden verify "$release_lease_id"
```

The MCP equivalents are `warden_acquire_lease` and `warden_submit_verify`. The
dashboard shows pending approvals and verification receipts.
`warden hub` serves a loopback console for registered local projects.

## Repository layout

| Path | Contents |
| --- | --- |
| `crates/warden-cli` | `warden` entry point, daemon client, and Hub |
| `crates/warden-daemon` | MCP, web review, leases, verification, and local Git publication |
| `crates/warden-core` and `crates/warden-store` | Blueprint and transport types, plus SQLite persistence |
| `crates/warden-sandbox` and `crates/warden-runner` | Snapshots, sandbox drivers, gate scheduling, cache, and Chromium pool |
| `crates/warden-analyzer` | Source symbol analysis and contract tracking |
| `tests/` and `warden-demo/` | Integration tests and a browser-gate demo |
| `.warden/contracts.lock` | Versioned contract ledger for this project |
| `SPEC.md` | Original engineering specification |

## License

Plan Warden is available under the [MIT License](LICENSE).
