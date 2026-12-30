<picture><source media="(prefers-color-scheme: light)" srcset="./assets/hero-dia.svg"><img src="./assets/hero-noche.svg" width="100%" alt="Vör Commander · A gate with a glowing seal"></picture>

[Español](./README.es.md) · [Install the Windows beta ↓](#quick-start)

**Give your AI assistant access to selected Windows folders.**

Set the folders in Vör Commander’s local MCP gateway. ChatGPT can read files there. The local test below shows how a signed write works once.

**Private pilot.** [Download the Windows beta](#quick-start) or [check connector availability](#honest-status-private-pilot). ChatGPT access is read-only.

<picture><source media="(prefers-color-scheme: light)" srcset="./assets/badges-dia.svg"><img src="./assets/badges-noche.svg" width="100%" alt="Rust · Windows · MPL-2.0"></picture>

<picture><source media="(max-width: 600px)" srcset="./assets/terminal-mobile.png"><img src="./assets/terminal.png" width="100%" alt="Local Rust tests for preparing a write and using a signed approval once"></picture>

[Dispatch tests](crates/vor-dispatch/src/lib.rs) · Preparation leaves the target unchanged. The signed write succeeds once. Replaying it is rejected. This is a local test, not a hosted session.

<picture><source media="(prefers-color-scheme: light)" srcset="./assets/demo-dia.svg"><img src="./assets/demo-noche.svg" width="100%" alt="Prepare a write → sign the exact request → commit once"></picture>

## Why use it?

Inspect the target before a write. A signature for one request cannot authorise a different write. The local audit log records the decision.

## Quick start

On Windows 10/11 with PowerShell 5.1 or later, download
`VorCommanderPilot-0.1.0-beta.4-win-x64.zip` from
[GitHub Releases](https://github.com/BrierAinz/vor-commander/releases/tag/v0.1.0-beta.4).
Rust and MSVC are only needed to build from source. Run this command in the download folder.

```powershell
Get-FileHash -Algorithm SHA256 .\VorCommanderPilot-0.1.0-beta.4-win-x64.zip | Select-Object -ExpandProperty Hash
```

Compare the result with the SHA-256 in the release notes. This release has no
separate checksum download. Only if the values match, continue at step 2 of
**Verify and install** in the [installer guide](docs/PILOT_INSTALLER_README.md).

<picture><source media="(prefers-color-scheme: light)" srcset="./assets/divider-dia.svg"><img src="./assets/divider-noche.svg" width="100%" alt=""></picture>

<p><picture><source media="(prefers-color-scheme: light)" srcset="./assets/flow-dia.svg"><img src="./assets/flow-noche.svg" width="100%" alt="Prepare a write → sign once → commit"></picture></p>

## What it is

Vör Commander is a local MCP server plus a device agent that runs on a Windows PC. Depending on connector and policy, an assistant can read files, inspect Git, list processes, run a bounded terminal and, with a signed approval, write files or execute commands.

A signed approval is an Ed25519 signature over the exact request digest (action, target, policy, required capability, expiry, nonce). Each approval is one-shot: replaying it returns `approval_replayed`.

## Why it is different

- **Signed approvals.** Writes and terminal commands outside the exact read-only verification safe list require an Ed25519 signature bound to the request digest. There is no shortcut `approved=true`.
- **Tamper-evident audit.** Authorisations, approvals and executions are recorded in SQLite with a JSONL mirror, chained by hash. Signed checkpoints are stored outside the mutable event stream.
- **Private transport, no inbound ports.** The agent dials out to the gateway over a private mTLS tunnel (with WSS as fallback). It never opens a public port to recover connectivity.
- **Rooted folders, no escape.** Operations are confined to the folders you authorise. `..` and Windows reparse points (junctions, symbolic links) are rejected before policy is evaluated.
- **Replay protection.** Every approval is consumed once and that consumption is persisted.

Application policy is a guardrail, not a sandbox. Security claims about containment require OS-enforced process/token/ACL boundaries and adversarial testing; the project makes no claim that such containment already exists.

## Architecture

<p><picture><source media="(prefers-color-scheme: light)" srcset="./assets/architecture-dia.svg"><img src="./assets/architecture-noche.svg" width="100%" alt="Client → MCP gateway → tunnel → Windows agent → files, terminal, browser, processes and Git"></picture></p>

1. Claude connects through OAuth with PKCE. ChatGPT has a validated read-only connector. Cursor and VS Code are in pilot.
2. The MCP gateway authenticates the client, scopes the session and exposes only controlled tools.
3. The private tunnel uses outbound gRPC with mTLS, with WSS as a fallback.
4. The Windows device agent checks policy again and confines operations to authorised folders. Policy governs file, terminal, browser, process and Git requests.

Cross-cutting rails run alongside every step: **approvals** (signed, one-shot) and **audit** (hash-chained, append-only, signed checkpoints).

## Honest status (private pilot)

The project is in a **private pilot** on Windows. The website distinguishes what is available today from what is "in the pilot" or "coming soon"; the repository mirrors those labels and nothing more. Anything marked "in the pilot" or "coming soon" is not a public capability yet, regardless of what is implemented in source or tested locally. A local PASS is not the same as live certification.

**Available today** (per the website):

- MCP server and device agent on Windows.
- Read files (`filesystem.read` / `read_file`) inside authorised folders.
- `git.status` and `git.diff`.
- `process.list` and `process.inspect`.
- File writes via the two-step `prepare_write` / `commit_write` flow with a signed approval (up to 1 MiB per write, SHA-256 before/after check, atomic replace with backup).
- Bounded terminal via `prepare_terminal` / `commit_terminal`: structured argv only (no opaque shell strings), confined working directory, 120 s max, 512 KiB MCP output cap, plus `terminal.poll` and `terminal.cancel` for your own sessions.
- Ed25519 signed approvals with replay protection.
- Hash-chained audit log (SQLite + JSONL).
- Outbound private mTLS tunnel; no inbound public ports.

**In the pilot** (not yet a public capability):

- `list_directory`, `search_files`, `search_content` and `file_info` for project exploration.
- `read_file` by byte ranges.
- Connector wiring for Cursor and VS Code from the local installer.

### Roadmap

Planned work, with no release date implied

- Policy-based auto-approval for low-risk operations inside allowed folders (destructive operations still require a signed approval).
- Local stdio adapter for Claude Desktop.
- Multi-tenant isolation between organisations (implemented locally; not deployed).

**Not available and not planned as a goal:**

- Generic RDP/VNC, keylogging, indiscriminate capture, password/cookie/token extraction, UAC bypass, auto-publish, unattended purchases, or remote execution without identity and traceability.

<picture><source media="(prefers-color-scheme: light)" srcset="./assets/divider-dia.svg"><img src="./assets/divider-noche.svg" width="100%" alt=""></picture>

## MCP tools

Tool surface follows what is documented as available today. Tools in the pilot or coming soon are listed for transparency but are not part of the public, live surface.

Read-only, live:

- `commander_status`
- `filesystem.read` / `read_file`
- `git.status`
- `git.diff`
- `process.list`
- `process.inspect`

Mutation, requires signed approval:

- `filesystem.write` via `prepare_write` / `commit_write`
- `terminal.exec` via `prepare_terminal` / `commit_terminal`

`prepare_terminal` also executes exact policy safe-list entries without a signature. The executable must match a configured canonical absolute `safe_executable_paths` entry; `PATH` is not trusted. Matching uses the complete structured argument vector and never parses or prefix-matches shell text. `mode: strict` disables this exception. Adding Cargo build/test commands, npm scripts or pytest is equivalent to authorizing arbitrary project-controlled code. The same cwd confinement, timeout, output budget and audit trail apply, with `approval: "safe-list"`; Git entries additionally use the shared hardened Git configuration.
- `terminal.poll`, `terminal.cancel` (your own sessions only)

Read-only exploration in the pilot:

- `filesystem.list` / `list_directory`
- `filesystem.search_files` / `search_files`
- `filesystem.search_content` / `search_content`
- `filesystem.info` / `file_info`

The source exposes four read-only MCP tools. Hosted availability is limited to the pilot. They share `vor-fs`/`vor-path` containment: configured roots, canonical paths, sensitive-path filtering, reparse-point rejection and Windows 8.3 handling. Device ceilings bound listing depth/results, search duration, content matches and bytes read per file; callers may request smaller limits but cannot enlarge them.

In the pilot (source-only, not a public live capability yet):

- `prepare_edit`: diff-based edits (up to 20 exact replacements, computed on the device, preserving encoding and line endings), committed through the same signed `commit_write` flow

Browser remote actions, desktop remote actions, process termination and self-maintenance apply are not exposed as MCP tools. Multi-tenant isolation, the relay, the control plane and the Stripe billing integration (sandbox only) are in this repository but are not a deployed public capability yet.

## Build

Requirements:

- Rust **1.96** (edition 2024 compatible).
- Windows 10/11 with the **MSVC** toolchain.
- PowerShell 5.1+ (for installer scripts).

Build the whole workspace:

```powershell
cargo build --workspace
```

Run all tests:

```powershell
cargo test --workspace
```

The repository is structured as a Cargo workspace:

```
apps/        # user-facing entry points (gateway, agent, CLI)
crates/      # reusable libraries (protocol, policy, audit, ...)
docs/        # capability matrix, blueprint, threat model, editions
prompts/     # prompt assets for assistants
site/        # website source (https://vorcommander.app)
scripts/     # installer, CI helpers, packaging
```

## Security

- Report vulnerabilities in private: see `SECURITY.md`.
- Threat model and required mitigations: see `docs/THREAT_MODEL.md`.

## Contributing

Contributions are welcome. See `CONTRIBUTING.md` for the process, coding style and the Developer Certificate of Origin (DCO) requirement.

---

All the code in this repository (device agent, core crates, MCP gateway, relay, control plane and billing integration) is open source under MPL-2.0. The hosted service operated by Brier Studios is a separate offering; the code it runs is the code you see here.

- Project: https://vorcommander.app
- Repository: https://github.com/BrierAinz/vor-commander
- Contact: contact@brierstudios.com
- License: MPL-2.0 (see `LICENSE`)
- Trademark notice: see `TRADEMARKS.md`
- OpenSSF Scorecard: [View assessment](https://scorecard.dev/viewer/?uri=github.com/BrierAinz/vor-commander)

## License and trademark

- Code is licensed under **MPL-2.0** unless otherwise noted. See `LICENSE`.
- "Vör Commander" and the Vör Commander logo are trademarks of Brier Studios. The MPL-2.0 license covers the code, not the mark. See `TRADEMARKS.md` for permitted and non-permitted uses.
