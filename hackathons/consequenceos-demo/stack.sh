#!/usr/bin/env bash
# Starts or removes the demo's own copy of the stack. It runs under its own
# compose project, so your normal `make up` data is never touched.
set -euo pipefail
cd "$(dirname "$0")/../.."
PROJECT=consequenceos-demo
compose() { docker compose -p "$PROJECT" "$@"; }

case "${1:-}" in
  up)
    compose down -v --remove-orphans 2>/dev/null # a fresh log and fresh limits every take
    for port in 8080 8025 9090; do
      if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
        echo "Port $port is in use. If it is your own stack, run 'docker compose stop' in the repo root first." >&2
        exit 1
      fi
    done
    ./scripts/setup-env.sh
    compose up -d --build
    for _ in $(seq 60); do
      if curl -sf http://127.0.0.1:8080/healthz >/dev/null && curl -sf http://127.0.0.1:8025/api/v1/info >/dev/null; then
        echo "Stack is ready."
        exit 0
      fi
      sleep 1
    done
    compose logs --tail 40
    echo "The stack did not become ready in 60 seconds." >&2
    exit 1
    ;;
  down) compose down -v ;;
  *) echo "usage: $0 up|down" >&2; exit 2 ;;
esac
