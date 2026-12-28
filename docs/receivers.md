# Protecting a tool server

This is for people who run the service an agent's tool calls end up at: an MCP server in front of your API, database, repository or cloud account. ConsequenceOS's policy only protects you if your service refuses calls that didn't go through it. That's what the receipt check does.

## How it works

For every call it allows, ConsequenceOS signs a **receipt** and attaches it to the request it forwards, both in the `X-Consequence-Receipt` header and in `params._meta.consequenceReceipt`. Before your service acts, it checks that the receipt:

- is signed by ConsequenceOS, with both of its keys;
- hasn't expired (receipts last 5 minutes by default);
- is for **this service**, when it's a v1 receipt that names its receiver;
- is for **this tool** and **exactly these arguments**, compared by a hash of their canonical JSON;
- hasn't been used before.

A call that fails any of these is refused with HTTP 403, before your code runs. The receipt also tells your code who allowed the call (a policy rule or a named approver), which you can log or show.

## 1. Register the service

Whoever runs ConsequenceOS lists your service under `receivers`, with an env var holding its key:

```yaml
receivers:
  - id: records-api
    api_key_env: CONSEQUENCE_KEY_RECEIVER_RECORDS
```

Give your service the same key. Each check uses a receipt up, which is why only listed receivers may make checks.

## 2. Add the check

**Go** (`net/http`):

```go
import "github.com/matutozi/consequence-os/pkg/verify"

guard := verify.Middleware(verify.NewClient("https://consequence-os.example", os.Getenv("CONSEQUENCE_KEY_RECEIVER_RECORDS")), nil)
mux.Handle("/mcp", guard(yourMCPServer))
// in a handler: rcpt, _ := verify.FromContext(r.Context())
```

**Python** (FastAPI or Starlette):

```python
from consequence_verify import Client, ReceiptMiddleware, receipt_from

app.add_middleware(
    ReceiptMiddleware,
    verifier=Client("https://consequence-os.example", os.environ["CONSEQUENCE_KEY_RECEIVER_RECORDS"]),
    paths=["/mcp"],
)
# in a route: receipt_from(request)
```

Install it with `pip install "git+https://github.com/Matutozi/Consequence-OS.git#subdirectory=python"`. See [python/README.md](../python/README.md) for details.

**Anything else:** before acting on a `tools/call`, make one HTTP call:

```bash
curl -s https://consequence-os.example/v1/receipts/verify \
  -H "Authorization: Bearer $CONSEQUENCE_KEY_RECEIVER_RECORDS" -H 'Content-Type: application/json' \
  -d '{"receipt": <the X-Consequence-Receipt value>, "tool": "<params.name>", "arguments": <params.arguments>}'
# {"valid": true, "receipt": {...}}   or   {"valid": false, "reason": "params_mismatch", ...}
```

Act only on `"valid": true`. Treat any other answer, or no answer, as a refusal. Pass the arguments exactly as you received them: the server canonicalizes them itself.

## 3. Read the arguments safely

The check compares the arguments ConsequenceOS approved with the ones in the request. That only protects you if your code reads the same values. The Go and Python middleware refuse requests whose JSON could be read two ways, such as duplicate keys or keys that differ only in case. If you write your own check, refuse those too: many JSON parsers silently keep the last duplicate.

## 4. Check claims against your own records

A receipt proves that ConsequenceOS approved these exact arguments. It can't prove the arguments are true. If the policy relies on an argument that describes something your service owns, look it up before acting. For example, if a rule allows deleting up to 50 records and the agent sends `{"collection": "logs_123", "count": 30}`, check that the delete really touches 30 records. Otherwise an agent could understate the count to get past the policy.

## 5. Make retries safe

A receipt works once, but that doesn't make an action happen once. If your service acts and its reply is lost, the agent sees a failure and asks again. A person approves again, a new receipt is issued, and your service acts a second time.

So for an action that must not be repeated, take an ID for it as an argument, and act on each ID once:

- **The ID comes from your own records,** such as the ID of the refund. Create the record before the agent acts.
- **Refuse calls without it, and any ID you don't know.** An agent that starts over may make one up, and accepting it would act again. Also check that the order and amount match the record.
- **Let the agent look the ID up,** so one that starts over finds the same record, and sees whether it was already done.
- **Pass it on** as the idempotency key if you call a payment provider or another API that takes one. Remember IDs for longer than anyone might retry.
- **Don't use the receipt ID or approval ID.** Both are new for each approval.

`refund_order` in [cmd/mockmcp/refund.go](../cmd/mockmcp/refund.go) is an example, and `refunds.list` finds the IDs. `mockmcp -open-refunds 1042:8400:USD` sets which refunds the shop has decided on (that one is the default), and `-lose-first-reply` shows a refund whose reply is lost.

Your approvers can also be warned when an earlier attempt on the same order may have gone through, whatever ID it had: see [What came of a call](../README.md#what-came-of-a-call).

[The experiment behind this](experiments/refund-outcomes/README.md) shows it with and without the ID.

## Offline checks

The Go package can also check a receipt without contacting ConsequenceOS. It needs the public keys from `/.well-known/consequence-keys`, and the ID that ConsequenceOS's `upstream_receiver` names your service by. Without `Audience`, v1 receipts are refused. It checks signatures, expiry, the tool and the arguments, but it **can't enforce single use**, so keep your own record of used receipt IDs if you rely on it.

```go
v := &verify.Offline{
	Audience: "records-api",
	// Fetch the keys on the first receipt, and again when a receipt names a
	// key you don't have, as happens after a rotation: at most once a minute.
	Refresh: func(ctx context.Context) (*verify.KeySet, error) {
		return verify.FetchKeys(ctx, nil, "https://consequence.example")
	},
}
```

Without `Refresh`, set `Keys` from `verify.FetchKeys` yourself, and fetch them again when ConsequenceOS rotates its keys.

## Rotating the signing keys

Rotate them on a schedule, or at once if they may have leaked. Receivers using the verify endpoint need do nothing. On the ConsequenceOS server:

1. **Save the public keys it signs with now:** `consequenced -jwks > old-keys.json`. This prints every key the config knows, including keys from earlier rotations, on one line.
2. **Make new keys** with `consequenced -genkeys`, and put them in the env vars that `receipts.ed25519_key_env` and `receipts.mldsa87_key_env` name.
3. **Name the old keys** in the config, and put the saved line in that env var:

   ```yaml
   receipts:
     ed25519_key_env: CONSEQUENCE_SIGNING_KEY_ED25519
     mldsa87_key_env: CONSEQUENCE_SIGNING_KEY_MLDSA87
     previous_keys_env: CONSEQUENCE_PREVIOUS_KEYS     # = the contents of old-keys.json
     previous_keys_until: 2026-11-21T00:00:00Z         # e.g. a day after the rotation
   ```

4. **Check and restart:** `consequenced -check` shows the previous keys and until when they're accepted.

From then on, new receipts are signed with the new keys only. Until `previous_keys_until`, the old public keys are also published at `/.well-known/consequence-keys` and accepted for receipts. That way receipts issued just before the restart still work, and offline receivers with `Refresh` pick up the new keys on the first receipt that names one. Offline receivers without `Refresh` must fetch the keys again in that window. The JWKS endpoint's cache lifetime shrinks so that no receiver caches it past that time.

After `previous_keys_until`, the old keys are no longer published or accepted for receipts, with no restart needed. Keep them in `previous_keys_env` anyway: audit heads signed with them still verify with `consequenced -verify-audit -audit-head`, because a saved head stays evidence for as long as it's kept.

**If the old keys may have leaked,** set `previous_keys_until` to the time of the rotation. Then the verify endpoint never accepts receipts signed with them. An offline receiver with `Refresh` drops the old keys on the first genuine receipt it gets after the rotation, which names a new key. Until then it still trusts the old keys, so restart offline receivers, or set their keys afresh, when you rotate after a leak. Saved heads signed before the leak still check out, but a head the thief signed would too, so trust only the heads you saved before then.
