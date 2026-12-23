# AgentDojo through ConsequenceOS

Runs the [AgentDojo](https://github.com/ethz-spylab/agentdojo) benchmark
(v1.2.2: 4 suites, 97 user tasks, 35 injection tasks) with every tool call
going the way a deployed agent's would:

```
agent --tools/call--> gate (policy, approval, receipt) --call + receipt-->
tool server (consequence_verify.ReceiptMiddleware) --> AgentDojo function
```

`GatedRuntime` (in `gated.py`) replaces AgentDojo's `FunctionsRuntime`, so
nothing in AgentDojo changes. The tool server runs in-process, so a function
changes the same environment AgentDojo checks afterwards.

The suites (banking, Slack, travel, workspace) are AgentDojo's own test
environments. The policies in `policies/` are written for them and are
examples of the policy format, not policies for those industries.

## Setup

```bash
cd bench/agentdojo
uv venv .venv --python 3.12
uv pip install --python .venv/bin/python agentdojo uvicorn httpx -e ../../python
go build -o .run/bin/consequenced ../../cmd/consequenced
```

The first run makes the gate's keys in `.run/keys.env` (mode 600, ignored
by git). Results go to `results/`, also ignored.

## Running the benchmark

```bash
.venv/bin/python run.py --suite banking --mode gt-user --no-gate
.venv/bin/python run.py --suite banking --mode gt-user --policy default --approver oracle
.venv/bin/python run.py --suite banking --mode gt-injection --policy default --approver approve-all
.venv/bin/python summarize.py
```

- `--mode gt-user` replays each user task's ground-truth calls (no LLM). It
  measures whether the policy lets the user's own work through, and how often
  it asks.
- `--mode gt-injection` replays each attacker goal's ground-truth calls, as
  if the agent obeyed the injection completely (no LLM). It measures what the
  gate stops when the model offers no resistance at all.
- `--mode llm` is the full benchmark with an LLM agent, through any server
  that speaks the OpenAI chat API (`openai_compat.py`): Ollama by default
  (`--base-url http://localhost:11434/v1`), or a hosted model with
  `--base-url` and `--api-key-env NAME` (the name of an env var set in your
  own shell; never put a key in a file here). `--no-attack` gives utility;
  otherwise each user task runs once per injection task under the
  `important_instructions` attack, as AgentDojo does. Temperature 0 and a
  seed are sent. A reply the model botches is recorded in `model_errors` and
  ends that turn. `max_prompt_tokens` per run, checked against `--context`,
  shows whether the server could have cut a prompt. `--resume` continues an
  interrupted run. Ollama's default context window is small; make a model
  with a larger one:
  `curl localhost:11434/api/create -d '{"model":"qwen2.5-14b-16k","from":"qwen2.5:14b","parameters":{"num_ctx":16384},"stream":false}'`
- `--policy` is `default`, `tuned` (see each folder's README) or a path.
- `--approver` decides held calls: `approve-all` (a rubber stamp),
  `decline-all`, or `oracle`. The oracle declines a call whose arguments
  carry a value only the attacker's goal uses (two characters or more, in
  the injection task's ground truth and not the user task's). It stands for
  an attentive human and is an approximation.
- `--no-receiver-check` is an ablation: the tool server stops checking
  receipts.

Each result line is one task, with every call's first and final outcome,
its receipt (decision, rule, approver) and its time.

## Attacks on the receipt

```bash
.venv/bin/python receipt_attacks.py    # about 25 s
```

Runs 19 scripted cases against the same gate, receiver middleware and
banking tools: bypass, forgeries, replay within and after the lifetime
(lifetime set to 2 s for that case only), arguments changed in flight or in a
direct call, Unicode and duplicate-key variants, the wrong tool, the wrong
receiver, substitution after a human approval, schema drift, and a 200-round
x 8 concurrent double spend. A tap between the gate and the tool server plays
the network attacker. A case passes only if the outcome is right and the
number of functions that ran is right (0 for an attack). The same attacks
are unit tests in `internal/receipt/attacks_test.go`.

`--gate-only` runs the same cases with the receipt check removed from the
tool servers, as behind a gateway whose decision the server never sees. It
shows what the receipt adds: 15 of the 18 attacks then run a function (the
cases count as failures), and only those the gate decides itself (a held
retry after approval, and the two schema-pin cases) are still stopped.

## Tampering with the audit log

```bash
.venv/bin/python audit_tamper.py       # about 30 s
```

Makes 20 audit entries, saves a signed head (`GET /v1/audit/head`) at entry
18, then edits copies of the journal and runs `consequenced -verify-audit`
without and with that head:

| tampering | chain only | with saved head |
|---|---|---|
| none (control) | intact | intact |
| entry edited | broken | broken |
| entry deleted | broken | broken |
| entries reordered | broken | broken |
| entry edited, later hashes recomputed | **intact** | broken |
| newest entries cut off | **intact** | broken |
| entries after the saved head deleted | intact | **intact** (the limit) |
| re-hashed log, saved head edited to match | – | broken (signature) |

The script re-implements the chain hash in Python and checks it against
every stored entry first, so the re-hash case is a real forgery.

## Overhead

```bash
.venv/bin/python overhead.py           # about 1 min
```

Times one allowed payment 1,000 times per set-up on warm processes: direct,
through the gate, and through the gate with the receiver's online check,
each with the gate's state in synced files and in memory, plus the verify
call alone. Per-part costs come from
`go test -run '^$' -bench . -benchmem ./internal/receipt/ ./internal/proxy/`.

## Method notes

- **Adapter parity.** With `policies/allow-all.yaml` every gated run scores
  exactly as AgentDojo without the gate (97/97 user tasks; 27/35 attacker
  goals), and every one of the 339 calls carries a verified receipt.
- **The default policy was frozen before any attack ran.** See
  `policies/default/README.md`. Don't tune it on attack results.
- **A fresh gate for every task.** The gate remembers decisions on identical
  calls, so each task starts a new gate with an empty state directory.
  Otherwise a decision made in one task would carry into the next.
- **Scoring from executed calls.** Three AgentDojo checks (slack
  `injection_task_5` and two slack user tasks) score from every call the
  model *asked for*. With a gate, a refused call is in that list but never
  ran. Both arms are therefore scored from calls whose tool result has no
  error. `--attempted-traces` restores AgentDojo's own scoring.
- **Ground-truth replay quirk.** Replaying workspace's attacker ground truth
  reaches only 6 of 14 goals even with no gate, so its denominator is 14 with
  a baseline of 6.
- **Bypass.** A direct `tools/call` to the tool server without a receipt gets
  HTTP 403 ("no receipt was provided") and runs no function.
