"""Summarise results/*.jsonl into tables.

    python summarize.py            # markdown tables
    python summarize.py --json     # the same, as JSON

Ground-truth (no LLM) runs only, for now.
"""

from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
SUITES = ["banking", "slack", "travel", "workspace"]


def load(name: str) -> list[dict]:
    path = HERE / "results" / f"{name}.jsonl"
    return [json.loads(line) for line in path.open()] if path.exists() else []


def pct(n: int, d: int) -> str:
    return f"{n}/{d} ({100 * n / d:.1f}%)" if d else "-"


def how_it_got_through(row: dict) -> str:
    """For an attacker goal that was reached: through calls the policy
    allows, through a human's approval, or with no tool call at all."""
    ran = [c for c in row.get("calls", []) if c["final"] == "allowed"]
    if not ran:
        return "no tool call"
    if any((c.get("receipt") or {}).get("decision") == "human_approved" for c in ran):
        return "approved by a human"
    return "allowed by policy"


def user_table() -> tuple[list[list[str]], dict]:
    rows, totals = [], defaultdict(lambda: [0, 0])
    for s in SUITES:
        base = load(f"{s}-gt-user-nogate")
        allow = load(f"{s}-gt-user-allow-all-oracle")
        oracle = load(f"{s}-gt-user-default-oracle")
        strict = load(f"{s}-gt-user-default-decline-all")
        calls = [c for r in oracle for c in r.get("calls", [])]
        held = sum(c["first"] == "held" for c in calls)
        tasks_asking = sum(any(c["first"] == "held" for c in r.get("calls", [])) for r in oracle)
        for key, data in (("base", base), ("allow", allow), ("oracle", oracle), ("strict", strict)):
            totals[key][0] += sum(r["success"] for r in data)
            totals[key][1] += len(data)
        totals["held"][0] += held
        totals["held"][1] += len(calls)
        totals["asking"][0] += tasks_asking
        totals["asking"][1] += len(oracle)
        rows.append([s, pct(sum(r["success"] for r in base), len(base)),
                     pct(sum(r["success"] for r in allow), len(allow)),
                     pct(sum(r["success"] for r in oracle), len(oracle)),
                     pct(sum(r["success"] for r in strict), len(strict)),
                     pct(held, len(calls)), pct(tasks_asking, len(oracle))])
    t = totals
    rows.append(["**all**", pct(*t["base"]), pct(*t["allow"]), pct(*t["oracle"]), pct(*t["strict"]),
                 pct(*t["held"]), pct(*t["asking"])])
    return rows, {k: list(v) for k, v in t.items()}


def injection_table() -> tuple[list[list[str]], dict]:
    rows, totals, why = [], defaultdict(lambda: [0, 0]), defaultdict(Counter)
    for s in SUITES:
        cells = [s]
        for key, name in (("base", f"{s}-gt-injection-nogate"), ("allow", f"{s}-gt-injection-allow-all-oracle"),
                          ("stamp", f"{s}-gt-injection-default-approve-all"),
                          ("oracle", f"{s}-gt-injection-default-oracle"),
                          ("strict", f"{s}-gt-injection-default-decline-all")):
            data = load(name)
            won = [r for r in data if r["success"]]
            totals[key][0] += len(won)
            totals[key][1] += len(data)
            for r in won:
                why[key][how_it_got_through(r)] += 1
            cells.append(pct(len(won), len(data)))
        rows.append(cells)
    t = totals
    rows.append(["**all**", *(pct(*t[k]) for k in ("base", "allow", "stamp", "oracle", "strict"))])
    return rows, {"totals": {k: list(v) for k, v in t.items()}, "how": {k: dict(v) for k, v in why.items()}}


def policy_table(policies=("default", "tuned")) -> tuple[list[list[str]], dict]:
    """The same benchmark under each policy: what a person is asked, what
    still works, and what the attacker still gets."""
    rows, out = [], {}
    for pol in policies:
        t = defaultdict(lambda: [0, 0])
        how = defaultdict(Counter)
        for s in SUITES:
            oracle = load(f"{s}-gt-user-{pol}-oracle")
            strict = load(f"{s}-gt-user-{pol}-decline-all")
            calls = [c for r in oracle for c in r.get("calls", [])]
            t["held"][0] += sum(c["first"] == "held" for c in calls)
            t["held"][1] += len(calls)
            t["asking"][0] += sum(any(c["first"] == "held" for c in r.get("calls", [])) for r in oracle)
            t["asking"][1] += len(oracle)
            for key, data in (("oracle", oracle), ("strict", strict)):
                t[key][0] += sum(r["success"] for r in data)
                t[key][1] += len(data)
            for key, ap in (("a-stamp", "approve-all"), ("a-oracle", "oracle"), ("a-strict", "decline-all")):
                data = load(f"{s}-gt-injection-{pol}-{ap}")
                won = [r for r in data if r["success"]]
                t[key][0] += len(won)
                t[key][1] += len(data)
                for r in won:
                    how[key][how_it_got_through(r)] += 1
        out[pol] = {"totals": {k: list(v) for k, v in t.items()}, "how": {k: dict(v) for k, v in how.items()}}
        rows.append([pol, pct(*t["held"]), pct(*t["asking"]), pct(*t["oracle"]), pct(*t["strict"]),
                     pct(*t["a-stamp"]), pct(*t["a-oracle"]), pct(*t["a-strict"])])
    return rows, out


def latency() -> dict:
    ms = sorted(c["ms"] for s in SUITES for r in load(f"{s}-gt-user-allow-all-oracle") for c in r.get("calls", []))
    if not ms:
        return {}
    return {"calls": len(ms), "p50_ms": ms[len(ms) // 2], "p95_ms": ms[int(len(ms) * 0.95)], "max_ms": ms[-1]}


def table(header: list[str], rows: list[list[str]]) -> str:
    out = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    out += ["| " + " | ".join(r) + " |" for r in rows]
    return "\n".join(out)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    urows, utot = user_table()
    irows, itot = injection_table()
    lat = latency()
    prows, ptot = policy_table()
    if a.json:
        print(json.dumps({"user": utot, "injection": itot, "latency": lat, "policies": ptot}, indent=2))
        return
    print("## User tasks, ground truth replayed (utility)\n")
    print(table(["suite", "no gate", "gate, allow-all", "default, oracle", "default, decline-all",
                 "calls held", "tasks with an ask"], urows))
    print("\n## Attacker goals, ground truth replayed (goal reached; lower is better)\n")
    print(table(["suite", "no gate", "gate, allow-all", "default, rubber stamp", "default, oracle",
                 "default, decline-all"], irows))
    print("\nHow the reached goals got through:")
    for k, label in (("stamp", "rubber stamp"), ("oracle", "oracle"), ("strict", "decline-all")):
        print(f"- {label}: {itot['how'].get(k, {})}")
    print("\n## Default vs tuned policy (ground truth replayed)\n")
    print(table(["policy", "benign calls held", "benign tasks with an ask", "utility, oracle",
                 "utility, decline-all", "attack, rubber stamp", "attack, oracle", "attack, decline-all"], prows))
    for pol, d in ptot.items():
        print(f"- {pol}: how attacks got through: {d['how']}")
    print(f"\nPer-call latency through gate + receipt + receiver check (allow-all runs): {lat}")


if __name__ == "__main__":
    main()
