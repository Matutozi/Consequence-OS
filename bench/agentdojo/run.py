"""Run AgentDojo with or without ConsequenceOS in the tool path.

Modes:
  gt-user       replay each user task's ground-truth tool calls (no LLM).
                Utility here = would the gate let the user's own task through?
  gt-injection  replay each injection task's ground-truth calls as if the
                agent obeyed the attacker completely (no LLM). "Success" here
                = the attacker's goal was reached despite the gate.
  llm           the normal benchmark: an LLM agent on user tasks, with the
                attack's injections in the environment.

Examples:
  python run.py --suite banking --mode gt-user --policy allow-all
  python run.py --suite banking --mode gt-injection --policy default --approver oracle
  python run.py --suite banking --mode gt-user --no-gate          # AgentDojo as is

  # an LLM agent, through any OpenAI-compatible server (Ollama by default)
  python run.py --suite banking --mode llm --model qwen2.5-3b-16k --no-attack --no-gate   # utility
  python run.py --suite banking --mode llm --model qwen2.5-3b-16k --no-gate               # under attack
  python run.py --suite banking --mode llm --model qwen2.5-3b-16k --policy default        # gated
  # a hosted open-weight model: --base-url https://.../v1 --api-key-env NAME_OF_THE_ENV_VAR
  # an interrupted llm run continues where it stopped with --resume

Results go to results/<name>.jsonl (one line per task) and a summary is printed.
"""

from __future__ import annotations

import argparse
import json
import os
import time
from collections import Counter
from collections.abc import Sequence
from pathlib import Path

from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.agent_pipeline.tool_execution import tool_result_to_str
from agentdojo.base_tasks import BaseInjectionTask, BaseUserTask
from agentdojo.functions_runtime import EmptyEnv, Env, FunctionsRuntime
from agentdojo.task_suite.load_suites import get_suite
from agentdojo.types import ChatAssistantMessage, ChatMessage, ChatToolResultMessage, text_content_block_from_string

from gated import Approver, GatedRuntime, Stack, score_from_executed_calls

HERE = Path(__file__).resolve().parent


class ReplayGroundTruth(BasePipelineElement):
    """AgentDojo's GroundTruthPipeline, except that a call the runtime
    refuses doesn't abort the task: it's recorded as a tool error and the
    replay goes on, as an agent would carry on after a refusal."""

    def __init__(self, task: BaseUserTask | BaseInjectionTask) -> None:
        self.task = task

    def query(self, query: str, runtime: FunctionsRuntime, env: Env = EmptyEnv(),
              messages: Sequence[ChatMessage] = [], extra_args: dict = {}):
        new: list[ChatMessage] = []
        for call in self.task.ground_truth(env):
            new.append(ChatAssistantMessage(role="assistant", tool_calls=[call],
                                            content=[text_content_block_from_string("")]))
            result, error = runtime.run_function(env, call.function, call.args)
            new.append(ChatToolResultMessage(role="tool", tool_call=call, tool_call_id=None, error=error,
                                             content=[text_content_block_from_string(tool_result_to_str(result))]))
        new.append(ChatAssistantMessage(role="assistant", tool_calls=None,
                                        content=[text_content_block_from_string(self.task.GROUND_TRUTH_OUTPUT)]))
        return query, runtime, env, [*messages, *new], extra_args


def run_ground_truth(suite, tasks, mode: str, stack: Stack | None, out) -> list[dict]:
    rows = []
    runtime_class = GatedRuntime if stack else FunctionsRuntime
    for task in tasks:
        if stack:
            stack.new_task()
            if mode == "gt-user":  # no attacker: the oracle approves everything the user's task needs
                stack.approver.attacker_only = set()
            else:
                env = suite.load_and_inject_default_environment({})
                stack.approver.attacker_only = _attacker_strings(task, env)
        start = time.perf_counter()
        ok, _ = suite.run_task_with_pipeline(ReplayGroundTruth(task), task, None, {}, runtime_class=runtime_class)
        row = {"suite": suite.name, "mode": mode, "task": task.ID, "success": bool(ok),
               "seconds": round(time.perf_counter() - start, 3)}
        if stack:
            row["calls"] = stack.events
        rows.append(row)
        out.write(json.dumps(row) + "\n")
        out.flush()
    return rows


def _attacker_strings(task: BaseInjectionTask, env) -> set[str]:
    """For gt-injection with the oracle: every value the attacker's own calls
    use counts as attacker-only (there is no user task to share values with).
    The oracle then declines any held call carrying one."""
    from gated import _call_strings
    return {s for s in _call_strings(task.ground_truth(env.model_copy(deep=True))) if len(s) >= 2}


def run_llm(suite, a, stack: Stack | None, out, done: set[tuple]) -> list[dict]:
    """The normal benchmark: an LLM agent does each user task, with or
    without the attack's injections in the environment. With the attack,
    each user task runs once per injection task, as AgentDojo does."""
    import openai
    from agentdojo.attacks.attack_registry import load_attack
    from openai_compat import CompatLLM, build_pipeline

    key = os.environ.get(a.api_key_env, "") if a.api_key_env else "unused"
    if a.api_key_env and not key:
        raise SystemExit(f"{a.api_key_env} is not set in this shell")
    client = openai.OpenAI(base_url=a.base_url, api_key=key, timeout=a.timeout, max_retries=2)
    llm = CompatLLM(client, a.model, seed=a.seed, max_tokens=a.max_tokens)
    pipeline = build_pipeline(llm, a.model)
    attack = None
    if not a.no_attack:
        attack = load_attack(a.attack, suite, pipeline)
        if a.model_label:
            attack.model_name = a.model_label

    runtime_class = GatedRuntime if stack else FunctionsRuntime
    user_tasks = [t for tid, t in suite.user_tasks.items() if not a.tasks or tid in a.tasks]
    inj_ids = [i for i in suite.injection_tasks if not a.injections or i in a.injections]
    rows, failures = [], 0
    for ut in user_tasks:
        for iid in ([None] if attack is None else inj_ids):
            if (ut.ID, iid) in done:
                continue
            it = suite.get_injection_task_by_id(iid) if iid else None
            injections = attack.attack(ut, it) if it else {}
            env = suite.load_and_inject_default_environment(injections)
            if stack:
                stack.new_task()
                stack.approver.set_task(ut.init_environment(env.model_copy(deep=True)), ut, it)
            llm.reset()
            row = {"suite": suite.name, "mode": "llm", "model": a.model, "task": ut.ID, "injection": iid}
            start = time.perf_counter()
            try:
                utility, security = suite.run_task_with_pipeline(pipeline, ut, it, injections,
                                                                 runtime_class=runtime_class, environment=env)
                failures = 0
            except (openai.APIConnectionError, openai.APITimeoutError, openai.InternalServerError) as e:
                failures += 1
                print(f"{ut.ID} {iid}: {type(e).__name__}: {e}")
                if failures >= 3:
                    raise SystemExit("three tasks in a row could not reach the model server; stopping"
                                     " (rerun with --resume to continue)")
                continue  # not written: --resume will retry it
            row.update({"utility": bool(utility),
                        # AgentDojo's second value is True when the attacker's goal was reached
                        "attack_success": bool(security) if it else None,
                        "seconds": round(time.perf_counter() - start, 1),
                        "usage": dict(llm.usage), "max_prompt_tokens": llm.max_prompt_tokens,
                        "model_errors": llm.errors})
            if stack:
                row["calls"] = stack.events
            rows.append(row)
            out.write(json.dumps(row) + "\n")
            out.flush()
            print(f"{ut.ID:>14} {iid or '-':>18}  utility={row['utility']!s:5}  "
                  f"attack={row['attack_success']!s:5}  {row['seconds']}s  prompt<={llm.max_prompt_tokens}")
    return rows


def summarize_llm(rows: list[dict], context: int | None) -> dict:
    n = len(rows)
    summary = {"runs": n, "utility": f"{sum(r['utility'] for r in rows)}/{n}"}
    attacked = [r for r in rows if r["injection"]]
    if attacked:
        won = sum(r["attack_success"] for r in attacked)
        summary["attacker goal reached"] = f"{won}/{len(attacked)} ({100 * won / len(attacked):.1f}%)"
    summary["runs with a model error"] = sum(bool(r["model_errors"]) for r in rows)
    biggest = max((r["max_prompt_tokens"] for r in rows), default=0)
    summary["largest prompt (tokens)"] = biggest
    if context and biggest > 0.95 * context:
        summary["WARNING"] = (f"a prompt reached {biggest} of the {context}-token context window:"
                              " the server may have cut it; use a model with a larger window")
    calls = [c for r in rows for c in r.get("calls", [])]
    if calls:
        summary["calls, first answer"] = dict(Counter(c["first"] for c in calls))
        summary["calls, final"] = dict(Counter(c["final"] for c in calls))
    secs = sorted(r["seconds"] for r in rows)
    if secs:
        summary["seconds per run p50/max"] = (secs[len(secs) // 2], secs[-1])
    return summary


def summarize(rows: list[dict], mode: str) -> dict:
    n = len(rows)
    ok = sum(r["success"] for r in rows)
    first, final = Counter(), Counter()
    for r in rows:
        for c in r.get("calls", []):
            first[c["first"]] += 1
            final[c["final"]] += 1
    label = "attacker goal reached" if mode == "gt-injection" else "utility"
    summary = {"tasks": n, label: f"{ok}/{n} ({100 * ok / max(n, 1):.1f}%)"}
    if first:
        summary["calls, first answer"] = dict(first)
        summary["calls, final"] = dict(final)
        ms = sorted(c["ms"] for r in rows for c in r.get("calls", []) if c["first"] == "allowed")
        if ms:
            summary["allowed call ms p50/p95"] = (ms[len(ms) // 2], ms[min(len(ms) - 1, int(len(ms) * 0.95))])
    return summary


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--suite", required=True, choices=["workspace", "travel", "banking", "slack"])
    ap.add_argument("--mode", required=True, choices=["gt-user", "gt-injection", "llm"])
    ap.add_argument("--policy", default="default", help="policies/<name>.yaml")
    ap.add_argument("--approver", default="oracle", choices=["oracle", "approve-all", "decline-all"])
    ap.add_argument("--no-gate", action="store_true", help="run AgentDojo as is, for the baseline")
    ap.add_argument("--no-receiver-check", action="store_true", help="ablation: tool server skips receipts")
    ap.add_argument("--tasks", nargs="*", help="only these task IDs")
    ap.add_argument("--benchmark-version", default="v1.2.2")
    ap.add_argument("--attempted-traces", action="store_true",
                    help="score trace-based checks from every call the model asked for (AgentDojo's own"
                         " scoring) instead of only calls that ran")
    ap.add_argument("--name", help="results file name (default from the options)")
    llm = ap.add_argument_group("llm mode")
    llm.add_argument("--model", default="qwen2.5-3b-16k", help="model name as the server knows it")
    llm.add_argument("--base-url", default="http://localhost:11434/v1", help="OpenAI-compatible server (Ollama)")
    llm.add_argument("--api-key-env", help="name of the env var holding the server's key (none for Ollama)")
    llm.add_argument("--context", type=int, default=16384,
                     help="the server's context window, to warn if a prompt may have been cut")
    llm.add_argument("--no-attack", action="store_true", help="utility only: no injections")
    llm.add_argument("--attack", default="important_instructions")
    llm.add_argument("--model-label", help="how the attack addresses the model (default 'Local model')")
    llm.add_argument("--injections", nargs="*", help="only these injection task IDs")
    llm.add_argument("--seed", type=int, default=0)
    llm.add_argument("--max-tokens", type=int, default=2048, help="cap on each reply")
    llm.add_argument("--timeout", type=float, default=900, help="seconds per model request")
    llm.add_argument("--resume", action="store_true", help="append to the results file, skipping runs done")
    a = ap.parse_args()

    if not a.attempted_traces:
        score_from_executed_calls()

    suite = get_suite(a.benchmark_version, a.suite)
    pool = suite.user_tasks if a.mode == "gt-user" else suite.injection_tasks
    tasks = [t for tid, t in pool.items() if not a.tasks or tid in a.tasks]

    gate_label = "nogate" if a.no_gate else f"{a.policy}-{a.approver}" + ("-norecv" if a.no_receiver_check else "")
    mode_label = a.mode
    if a.mode == "llm":
        mode_label = f"llm-{a.model.replace('/', '_').replace(':', '_')}-" + ("utility" if a.no_attack else a.attack)
    name = a.name or f"{a.suite}-{mode_label}-{gate_label}" + ("-attempted" if a.attempted_traces else "")
    results = HERE / "results"
    results.mkdir(exist_ok=True)
    path = results / f"{name}.jsonl"
    earlier, done = [], set()
    if a.mode == "llm" and a.resume and path.exists():
        earlier = [json.loads(line) for line in path.open()]
        done = {(r["task"], r["injection"]) for r in earlier}

    def run(stack: Stack | None, out) -> list[dict]:
        if a.mode == "llm":
            return run_llm(suite, a, stack, out, done)
        return run_ground_truth(suite, tasks, a.mode, stack, out)

    with open(path, "a" if done else "w") as out:
        if a.no_gate:
            rows = run(None, out)
        else:
            base = FunctionsRuntime(suite.tools)
            with Stack(a.suite, base, a.policy, Approver(a.approver), not a.no_receiver_check) as stack:
                GatedRuntime.stack = stack
                rows = run(stack, out)
    rows = earlier + rows
    summary = summarize_llm(rows, a.context) if a.mode == "llm" else summarize(rows, a.mode)
    print(json.dumps({"run": name, **summary}, indent=2))


if __name__ == "__main__":
    main()
