# Saved contracts

Examples of the formats others build on, saved as they were when each version shipped. `internal/contracts` checks that every one is still accepted, so a change that breaks a receiver or a user's config fails the tests. See "Contracts" in [CONTRIBUTING.md](../../CONTRIBUTING.md).

| File | What it is |
|---|---|
| `receipts/v0.json`, `receipts/v1.json` | Signed receipts of each version, issued at 2026-12-14T10:00:00Z for five minutes, for `records.delete` with `arguments.json`. The v1 receipt names the receiver `records-api` |
| `receipts/keys.json` | The public keys that verify them, as `/.well-known/consequence-keys` publishes keys. The private keys were thrown away once the receipts were signed |
| `receipts/arguments.json` | The tool arguments both receipts cover |
| `config/v1.yaml` | A version 1 server config using every setting the server reads |
| `config/v1-local.yaml` | A version 1 config for the local modes (the Claude Code hook and `-stdio`) using every setting they read |
| `config/v1-subjects-local.yaml` | A version 1 config for the local modes with `subjects`, added later |

## Rules

- **Never edit or regenerate these files** to make a test pass. If one stops being accepted, the change broke a contract: change the code back, or give the format a new version.
- **A new version adds new files** next to these (`receipts/v2.json`, `config/v2.yaml`), and the old ones stay. The test picks up any file named `v*.json` under `receipts/` or `v*.yaml` under `config/`.
- **A new optional field** within a version can be shown in a new file, such as `config/v1-webhooks.yaml`. The existing files stay as they are, which proves files without the field still load.
