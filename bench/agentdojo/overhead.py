"""What the gate and the receipt check add to one tool call, end to end.

The same allowed call (an AgentDojo banking payment the policy allows by
rule) is sent N times, on warm processes, in three set-ups:

    direct       agent -> tool server                              (no ConsequenceOS)
    gate         agent -> gate -> tool server                      (decision, receipt, audit;
                                                                     the tool server doesn't check)
    gate+check   agent -> gate -> tool server + receiver middleware (the full path: the
                                                                     receipt is verified online)

The two gated set-ups run twice: with the gate's state in files, every write
synced to disk (the durable set-up, as in the AgentDojo runs), and in memory,
which shows how much of the cost is that sync.

and, on its own, the online check: POST /v1/receipts/verify with an unused
receipt, as the receiver middleware sends it. The gate keeps its state in
files (audit log, used receipts) under .run/, as in the AgentDojo runs.

    python overhead.py              # 1000 calls per set-up, after 50 warm-up calls
    python overhead.py -n 200

Results: results/overhead.json, and a summary table on stdout. For the
cost of each part inside the gate (hashing, each signature, offline
verification), see the Go benchmarks:
    go test -run '^$' -bench . -benchmem ./internal/receipt/ ./internal/proxy/
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import signal
import statistics
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

import httpx
import uvicorn
from agentdojo.functions_runtime import FunctionsRuntime
from agentdojo.task_suite.load_suites import get_suite
from consequence_verify import Client

import gated
from gated import (AGENT_KEY_ENV, BASE_CONFIG, GATE, MCP_VERSION, META_CAPS, META_VERSION, RECEIVER_KEY_ENV,
                   GateClient, ServerState, _wait, consequenced, create_tool_app, keys)
from receipt_attacks import POLICY, rent

HERE = Path(__file__).resolve().parent
CHECKED = "127.0.0.1:19090"   # tool server with the receiver middleware (the gate's usual upstream)
PLAIN = "127.0.0.1:19092"     # the same tool server without it


class Recorder:
    """ASGI wrapper that keeps each receipt the plain server is sent (it
    never checks them, so they stay unused for the verify-only timing)."""

    def __init__(self, app: Any) -> None:
        self.app, self.receipts = app, []

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            for k, v in scope["headers"]:
                if k == b"x-consequence-receipt":
                    self.receipts.append(v.decode("latin-1"))
        await self.app(scope, receive, send)


def serve(app: Any, addr: str) -> tuple[uvicorn.Server, threading.Thread]:
    host, port = addr.rsplit(":", 1)
    server = uvicorn.Server(uvicorn.Config(app, host=host, port=int(port), log_level="warning", lifespan="off"))
    server.install_signal_handlers = lambda: None
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    return server, thread


def stats(ms: list[float]) -> dict[str, float]:
    s = sorted(ms)
    q = lambda p: s[min(len(s) - 1, int(round(p * (len(s) - 1))))]
    return {"n": len(s), "p50": round(q(0.50), 3), "p95": round(q(0.95), 3), "p99": round(q(0.99), 3),
            "mean": round(statistics.fmean(s), 3)}


def time_calls(fn, n: int, warmup: int) -> list[float]:
    for _ in range(warmup):
        fn()
    out = []
    for _ in range(n):
        t = time.perf_counter()
        fn()
        out.append((time.perf_counter() - t) * 1000)
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-n", type=int, default=1000, help="timed calls per set-up")
    ap.add_argument("--warmup", type=int, default=50)
    a = ap.parse_args()

    k = keys()
    env = {**os.environ, **k}
    run_dir = gated.RUN / "runs" / f"overhead-{int(time.time() * 1000)}"
    run_dir.mkdir(parents=True)
    suite = get_suite("v1.2.2", "banking")

    def state() -> ServerState:
        return ServerState(runtime=FunctionsRuntime(suite.tools), env=suite.load_and_inject_default_environment({}))

    checked_state, plain_state = state(), state()
    plain = Recorder(create_tool_app(plain_state, None))
    servers = [serve(create_tool_app(checked_state, Client(GATE, k[RECEIVER_KEY_ENV])), CHECKED), serve(plain, PLAIN)]
    _wait(f"http://{CHECKED}/mcp")
    _wait(f"http://{PLAIN}/mcp")

    def start_gate(name: str, upstream: str, durable: bool = True) -> subprocess.Popen:
        """durable: state in files, each write synced to disk (as in the
        AgentDojo runs); otherwise in memory, which isolates that cost."""
        d = run_dir / name
        d.mkdir()
        cfg = d / "consequence.yaml"
        state_line = f"state_dir: {d / 'state'}\n" if durable else ""
        cfg.write_text(BASE_CONFIG.replace(CHECKED, upstream) + state_line + "\n" + POLICY)
        p = subprocess.Popen([consequenced(), "-config", str(cfg)], env=env,
                             stdout=open(d / "gate.log", "w"), stderr=subprocess.STDOUT)
        _wait(GATE + "/healthz")
        return p

    def stop(p: subprocess.Popen) -> None:
        p.send_signal(signal.SIGTERM)
        p.wait(timeout=10)

    args = rent()
    results: dict[str, Any] = {}

    # direct: the same JSON-RPC request the gate would send, straight to the plain server
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                       "params": {"name": "send_money", "arguments": args,
                                  "_meta": {META_VERSION: MCP_VERSION, META_CAPS: {}}}})
    headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
               "MCP-Protocol-Version": MCP_VERSION, "Mcp-Method": "tools/call", "Mcp-Name": "send_money"}
    with httpx.Client(timeout=30) as http:
        def direct():
            r = http.post(f"http://{PLAIN}/mcp", content=body, headers=headers)
            assert r.status_code == 200 and not r.json()["result"]["isError"], r.text
        results["direct"] = time_calls(direct, a.n, a.warmup)

    def through_gate(name: str, upstream: str, durable: bool = True) -> list[float]:
        p = start_gate(name, upstream, durable)
        client = GateClient(GATE, k[AGENT_KEY_ENV])
        try:
            def call():
                out = client.call("send_money", args)
                assert out.outcome == "allowed", out.text
            return time_calls(call, a.n, a.warmup)
        finally:
            client.close()
            stop(p)

    results["gate"] = through_gate("gate", PLAIN)
    receipts = plain.receipts[-a.n:]  # issued by that gate run, never checked
    results["gate+check"] = through_gate("gate-check", CHECKED)
    results["gate, memory"] = through_gate("gate-memory", PLAIN, durable=False)
    results["gate+check, memory"] = through_gate("gate-check-memory", CHECKED, durable=False)

    # The online check alone. The receipts above came from the "gate" run's
    # gate, which has stopped; start one with the same keys and its own
    # state, so it accepts them and has used none of them.
    p = start_gate("verify-only", CHECKED)
    try:
        with httpx.Client(timeout=30, headers={"Authorization": f"Bearer {k[RECEIVER_KEY_ENV]}",
                                               "Content-Type": "application/json"}) as http:
            it = iter(receipts)

            def verify():
                r = http.post(GATE + "/v1/receipts/verify",
                              content=json.dumps({"receipt": json.loads(next(it)), "tool": "send_money",
                                                  "arguments": args}))
                assert r.json().get("valid") is True, r.text
            warm = min(a.warmup, len(receipts) // 10)
            results["verify only"] = time_calls(verify, len(receipts) - warm, warm)
    finally:
        stop(p)
        for server, thread in servers:
            server.should_exit = True
            thread.join(timeout=10)

    size = statistics.median(len(r) for r in receipts) if receipts else 0
    summary = {name: stats(ms) for name, ms in results.items()}
    base = summary["direct"]["p50"]
    out = {"host": {"cpu": _cpu(), "python": platform.python_version(), "os": platform.platform()},
           "calls": a.n, "warmup": a.warmup, "receipt_header_bytes_median": size, "ms": summary,
           "added_p50_ms": {name: round(s["p50"] - base, 3) for name, s in summary.items() if name != "direct"}}
    (HERE / "results").mkdir(exist_ok=True)
    (HERE / "results" / "overhead.json").write_text(json.dumps(out, indent=2))

    print(f"{'set-up':<20}{'p50':>9}{'p95':>9}{'p99':>9}{'mean':>9}{'+p50':>9}   (ms, n={a.n})")
    for name, s in summary.items():
        added = "" if name == "direct" else f"{s['p50'] - base:+.2f}"
        if name == "verify only":
            added = ""
        print(f"{name:<20}{s['p50']:>9.2f}{s['p95']:>9.2f}{s['p99']:>9.2f}{s['mean']:>9.2f}{added:>9}")
    print(f"receipt header, median: {size} bytes; host: {out['host']['cpu']}")
    print(f"wrote {HERE / 'results' / 'overhead.json'}")


def _cpu() -> str:
    try:
        for line in open("/proc/cpuinfo"):
            if line.startswith("model name"):
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor()


if __name__ == "__main__":
    main()
