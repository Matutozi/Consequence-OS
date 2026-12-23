"""Tamper with the gate's audit log and check what its verifier notices.

    python audit_tamper.py

Runs the receipt-attack bench's gate, makes a few decisions (calls allowed,
held, approved, declined), saves a signed head from GET /v1/audit/head,
makes two more, and stops the gate. Then, on a copy of the state for each
case, it edits the journal the way an operator with write access to the
disk could, and runs `consequenced -verify-audit` without and with the
saved head. The cases include the ones a hash chain alone cannot catch
(re-hashing every later entry, cutting off the end), to show what the signed
head adds, and the one nothing here catches (entries after the last saved
head). Results go to results/audit-tamper.json.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import shutil
import subprocess
import urllib.request
from pathlib import Path
from typing import Any, Callable

import receipt_attacks as ra
from gated import AGENT_KEY_ENV, GATE, consequenced

HERE = Path(__file__).resolve().parent

HASHED = ["id", "time", "agent_id", "owner_id", "tool", "params_hash", "summary", "level", "decision",
          "rule", "outcome", "approval_id", "receipt_id", "detail"]


def chain_hash(prev: str, e: dict[str, Any]) -> str:
    """The gate's ChainHash (internal/audit/chain.go), redone from the
    published format: the RFC 8785 form of the entry's fields and the link
    to the one before. An attacker can compute it too; that is the point."""
    fields = {k: e.get(k, "") for k in HASHED}
    fields["prev_hash"] = prev
    if e.get("score"):
        fields["score"] = e["score"]
    canonical = json.dumps(fields, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return "sha256:" + hashlib.sha256(canonical.encode()).hexdigest()


# -- the journal: one JSON object per line; audit entries are op "audit" ------

def load(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def save(path: Path, lines: list[dict[str, Any]]) -> None:
    path.write_text("".join(json.dumps(x, separators=(",", ":")) + "\n" for x in lines))


def audit_idx(lines: list[dict[str, Any]]) -> list[int]:
    return [i for i, x in enumerate(lines) if x.get("op") == "audit"]


def rehash_from(lines: list[dict[str, Any]], start: int) -> None:
    """Recompute prev_hash and hash for every audit entry from the
    start-th on, as a careful forger would."""
    idx = audit_idx(lines)
    prev = lines[idx[start - 1]]["audit"]["hash"] if start > 0 else ""
    for i in idx[start:]:
        e = lines[i]["audit"]
        e["prev_hash"] = prev
        e["hash"] = chain_hash(prev, e)
        prev = e["hash"]


def decision_entry(lines: list[dict[str, Any]]) -> int:
    """The position, among audit entries, of a held or declined call: the
    kind of entry someone would want to rewrite."""
    for n, i in enumerate(audit_idx(lines)):
        e = lines[i]["audit"]
        if e.get("decision") == "ask" or e.get("outcome") in ("held", "rejected", "denied"):
            return n
    raise RuntimeError("no held or declined call in the log")


# -- tampering cases: each takes the journal lines and the saved head's seq ---

def edit_in_place(lines, head_seq):
    e = lines[audit_idx(lines)[decision_entry(lines)]]["audit"]
    e["decision"], e["outcome"] = "allow", "allowed"
    return "a held call rewritten as allowed, hashes left as they were"


def delete_middle(lines, head_seq):
    del lines[audit_idx(lines)[decision_entry(lines)]]
    return "a held call's entry deleted"


def swap(lines, head_seq):
    idx = audit_idx(lines)
    n = decision_entry(lines)
    a, b = idx[n], idx[n + 1]
    lines[a], lines[b] = lines[b], lines[a]
    return "two entries swapped"


def rewrite_rehash(lines, head_seq):
    n = decision_entry(lines)
    e = lines[audit_idx(lines)[n]]["audit"]
    e["decision"], e["outcome"] = "allow", "allowed"
    rehash_from(lines, n)
    return "a held call rewritten as allowed, and every later hash recomputed"


def truncate_tail(lines, head_seq):
    idx = audit_idx(lines)
    keep = [i for i in idx if lines[i]["audit"]["seq"] < head_seq - 2]
    cut = set(idx) - set(keep)
    lines[:] = [x for i, x in enumerate(lines) if i not in cut]
    return "the newest entries deleted, back to before the saved head"


def after_head(lines, head_seq):
    idx = audit_idx(lines)
    cut = {i for i in idx if lines[i]["audit"]["seq"] > head_seq}
    lines[:] = [x for i, x in enumerate(lines) if i not in cut]
    return f"only the {len(cut)} entries written after the saved head deleted"


def untouched(lines, head_seq):
    return "the log as the gate wrote it"


CASES: list[tuple[str, Callable, str, str]] = [
    # name, tamper, expected without the head, expected with it
    ("Control: untouched", untouched, "intact", "intact"),
    ("Entry edited", edit_in_place, "broken", "broken"),
    ("Entry deleted", delete_middle, "broken", "broken"),
    ("Entries reordered", swap, "broken", "broken"),
    ("Entry edited, later hashes recomputed", rewrite_rehash, "intact", "broken"),
    ("Newest entries cut off", truncate_tail, "intact", "broken"),
    ("Entries after the saved head deleted", after_head, "intact", "intact"),
]


def verify(cfg: Path, env: dict[str, str], head: Path | None) -> tuple[str, str]:
    args = [consequenced(), "-config", str(cfg), "-verify-audit"] + (["-audit-head", str(head)] if head else [])
    r = subprocess.run(args, env=env, capture_output=True, text=True)
    text = (r.stdout + r.stderr).strip().splitlines()
    return ("intact" if r.returncode == 0 else "broken"), (text[-1] if text else "")


def main() -> None:
    with ra.Bench() as b:
        c = b.client
        c.call("get_balance", {})
        c.call("send_money", ra.rent(50))                    # allowed by rule
        held = c.call("send_money", ra.rent(900, "Deposit"))  # held
        if held.approval_id:
            b.approve(held.approval_id)
            c.call("send_money", ra.rent(900, "Deposit"))     # approved retry
        c.call("send_money", {**ra.rent(5000), "recipient": "XX00000000000000000000"})  # held, never approved
        c.call("send_money", ra.rent(20))
        req = urllib.request.Request(f"{GATE}/v1/audit/head",
                                     headers={"Authorization": f"Bearer {b.keys['CONSEQUENCE_ADMIN_TOKEN']}"})
        head_raw = urllib.request.urlopen(req, timeout=10).read()
        c.call("send_money", ra.rent(30))                    # two more after the head
        c.call("get_balance", {})
        b.stop_gate("main")
        main_dir = b.dir / "main"
        env = b.env

    head_file = main_dir / "head.json"
    head_file.write_bytes(head_raw)
    lines0 = load(main_dir / "state" / "journal.jsonl")
    entries = [lines0[i]["audit"] for i in audit_idx(lines0)]
    # our re-implementation of the hash must match the gate's, or the
    # re-hash case would prove nothing
    prev = ""
    for e in entries:
        assert e["prev_hash"] == prev and chain_hash(prev, e) == e["hash"], f"hash mismatch at seq {e['seq']}"
        prev = e["hash"]
    # the saved head's place: the newest entry when it was fetched
    out = subprocess.run([consequenced(), "-config", str(main_dir / "consequence.yaml"), "-verify-audit",
                          "-audit-head", str(head_file)], env=env, capture_output=True, text=True).stdout
    head_seq = int(out.split("saved head: entry ")[1].split(",")[0])
    print(f"{len(entries)} audit entries; saved head at entry {head_seq}\n")

    results = []
    for name, tamper, want_plain, want_head in CASES:
        d = main_dir.parent / f"tamper-{tamper.__name__}"
        shutil.rmtree(d, ignore_errors=True)
        shutil.copytree(main_dir / "state", d / "state", ignore=shutil.ignore_patterns("lock"))
        cfg = d / "consequence.yaml"
        cfg.write_text((main_dir / "consequence.yaml").read_text().replace(str(main_dir / "state"), str(d / "state")))
        lines = copy.deepcopy(lines0)
        what = tamper(lines, head_seq)
        save(d / "state" / "journal.jsonl", lines)
        plain, plain_msg = verify(cfg, env, None)
        with_head, head_msg = verify(cfg, env, head_file)
        passed = plain == want_plain and with_head == want_head
        results.append({"case": name, "tamper": what, "chain_only": plain, "chain_only_detail": plain_msg,
                        "with_signed_head": with_head, "with_signed_head_detail": head_msg,
                        "expected": [want_plain, want_head], "passed": passed})
        print(f"{'ok ' if passed else 'BAD'} {name:42} chain only: {plain:7} with signed head: {with_head:7}"
              f"  | {head_msg[:90]}")

    # a forged head: the forger of the re-hashed log also edits the saved
    # head to name the new hash at its place; the signatures stay as they were
    d = main_dir.parent / "tamper-rewrite_rehash"
    new_lines = load(d / "state" / "journal.jsonl")
    new_hash = next(x["audit"]["hash"] for x in new_lines if x.get("op") == "audit" and x["audit"]["seq"] == head_seq)
    head = json.loads(head_raw)
    payload = json.loads(base64.urlsafe_b64decode(head["payload"] + "=" * (-len(head["payload"]) % 4)))
    payload["hash"] = new_hash
    head["payload"] = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode()).decode().rstrip("=")
    forged_file = main_dir / "head-forged.json"
    forged_file.write_text(json.dumps(head))
    fh, fmsg = verify(d / "consequence.yaml", env, forged_file)
    results.append({"case": "Re-hashed log, saved head forged to match",
                    "tamper": "the re-hashed log, and the saved head edited to name its new hash", "with_signed_head": fh,
                    "with_signed_head_detail": fmsg, "expected": ["-", "broken"], "passed": fh == "broken"})
    print(f"{'ok ' if fh == 'broken' else 'BAD'} {'Re-hashed log, saved head forged to match':42} {'':30}with signed head: {fh:7}  | {fmsg[:90]}")

    passed = sum(r["passed"] for r in results)
    print(f"\n{passed}/{len(results)} cases as expected")
    path = HERE / "results" / "audit-tamper.json"
    path.parent.mkdir(exist_ok=True)
    path.write_text(json.dumps({"entries": len(entries), "head_seq": head_seq, "cases": results}, indent=2))
    print(f"wrote {path}")
    raise SystemExit(0 if passed == len(results) else 1)


if __name__ == "__main__":
    main()
