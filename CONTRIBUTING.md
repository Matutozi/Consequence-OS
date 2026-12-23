# Contributing

## Branches

| Branch | What it holds | Who merges into it |
|---|---|---|
| `main` | The core engine only: released, domain-agnostic code that any use case adapts. | Only `staging`, by pull request |
| `staging` | Everything on `main`, plus finished features waiting to be tested together. | Feature branches, by pull request |
| feature branches | One change each, such as `limit-by-tenant` or `fix-stdio-timeout`. | You |

Use cases built on the engine, such as a policy pack for one industry, live on their own branches (for example `elections`) and don't go into `main`.

## The flow

```
feature branch ──PR──▶ staging ──PR──▶ main ──tag──▶ release
```

1. **Start from staging.**
   ```bash
   git switch staging && git pull
   git switch -c my-feature
   ```
2. **Open a pull request into `staging`.** CI runs lint, every test (Postgres, plugin and Python included) and a Docker build. Merge once it passes and the change is reviewed.
3. **Test on staging.** Run the quickstart and demos from `staging` (`make up`, `./scripts/demo-approval.sh`, `make demo-personal`), together with whatever else has landed there.
4. **Promote to main.** Open a pull request from `staging` into `main`. The *main from staging* check fails any pull request into `main` that comes from another branch.
5. **Release** from `main` by pushing a version tag (see Releasing in the README).

After a promotion, `staging` and `main` hold the same code. If a fix is ever made on `main` directly, merge `main` back into `staging` straight away so they don't drift.

## Contracts

Some formats are contracts that others build on: receipts, which receivers verify, and the config file, which users write. (Webhook payloads will be the next.) Within a version, only add optional fields. Removing, renaming or changing the meaning of a field needs a new version.

- **Where the version is.** A receipt carries it in the payload's `type` and each protected header's `typ` (`consequenceos.receipt.v1`, `vnd.consequenceos.receipt.v1+json`), and has no separate version field. The config file carries it in a top-level `version`. Left out, it is `1`, and a version this build doesn't read stops it at startup.
- **Saved examples.** [`testdata/contracts/`](testdata/contracts/) holds an example of each version as it shipped, and `internal/contracts` fails if any stops being accepted. Never edit those files to make the test pass. A new version adds new files and keeps the old ones. See its [README](testdata/contracts/README.md).

## Before you open a pull request

```bash
make lint && make test && make test-policy
```

Keep each pull request to one change, and keep `main` free of anything specific to one industry or customer.
