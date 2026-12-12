#!/usr/bin/env bash
# Stage 4 demo: no receipt, no action. Run `make mock` (which now requires
# receipts) and `make run` in two other terminals first.
set -euo pipefail

# Use the secrets from .env (made by `make env`) when there is one.
if [[ -f .env ]]; then set -a; . ./.env; set +a; fi

PROXY="${PROXY:-http://127.0.0.1:8080}"
MOCK="${MOCK:-http://127.0.0.1:9090}"
AGENT_KEY="${CONSEQUENCE_KEY_SUPPORT_BOT:-dev-support-bot-key}"
ADMIN_TOKEN="${CONSEQUENCE_ADMIN_TOKEN:-dev-admin-token}"
RECEIVER_KEY="${CONSEQUENCE_KEY_RECEIVER_RECORDS:-dev-records-receiver-key}"
VERSION="2026-07-28"

pretty() { if command -v jq >/dev/null; then jq .; else cat; echo; fi; }
step() { printf '\n\033[1m== %s\033[0m\n' "$1"; }

# body <tool> <arguments-json>: a 2026-07-28 tools/call message.
body() {
  echo "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"$1\",\"arguments\":$2,\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":\"$VERSION\",\"io.modelcontextprotocol/clientCapabilities\":{}}}}"
}

# send <url> <tool> <arguments-json> [extra curl args...]
send() {
  local url="$1" tool="$2" args="$3"; shift 3
  curl -sS "$url/mcp" -w '\nHTTP %{http_code}\n' \
    -H "Content-Type: application/json" \
    -H "Accept: application/json, text/event-stream" \
    -H "MCP-Protocol-Version: $VERSION" \
    -H "Mcp-Method: tools/call" \
    -H "Mcp-Name: $tool" \
    "$@" -d "$(body "$tool" "$args")"
}

step "1. The public keys receivers use (Ed25519 + post-quantum ML-DSA-87)"
curl -sS "$PROXY/.well-known/consequence-keys" | if command -v jq >/dev/null; then jq '.keys[] | {kty, alg, kid}'; else cat; echo; fi

step "2. Through ConsequenceOS: deleting 20 records is allowed, signed, and the mock verifies the receipt"
send "$PROXY" records.delete '{"collection":"logs_123","count":20}' -H "Authorization: Bearer $AGENT_KEY"

step "3. Skipping ConsequenceOS: the same call straight to the mock is refused (no receipt)"
send "$MOCK" records.delete '{"collection":"logs_123","count":20}'

step "4. A forged receipt is refused too"
send "$MOCK" records.delete '{"collection":"logs_123","count":5000}' \
  -H 'X-Consequence-Receipt: {"payload":"eyJjb3VudCI6NTAwMH0","signatures":[]}'

VERIFY_BODY='{"receipt":{"payload":"e30","signatures":[]},"tool":"records.delete","arguments":{"count":20}}'

step "5. Only listed receivers may use the verify endpoint, because each check uses a receipt up"
curl -sS "$PROXY/v1/receipts/verify" -H "Content-Type: application/json" -d "$VERIFY_BODY" -w '\nHTTP %{http_code}\n'

step "6. With the receiver's key, a made-up receipt gets a clear answer"
curl -sS "$PROXY/v1/receipts/verify" -H "Content-Type: application/json" \
  -H "Authorization: Bearer $RECEIVER_KEY" -d "$VERIFY_BODY" | pretty

step "7. The audit log: the allowed call names its receipt"
curl -sS "$PROXY/v1/audit?tool=records.delete&limit=3" -H "Authorization: Bearer $ADMIN_TOKEN" | pretty
