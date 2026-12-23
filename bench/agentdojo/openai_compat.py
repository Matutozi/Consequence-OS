"""An AgentDojo model element for any server that speaks the OpenAI chat API:
a local Ollama or vLLM, or a hosted open-weight provider.

It is AgentDojo's own OpenAILLM, with four changes a benchmark needs:
  - temperature 0 is actually sent (OpenAILLM sends `temperature or NOT_GIVEN`,
    which drops 0.0, so the server's default sampling is used), with a seed;
  - a reply the model botches (tool arguments that aren't JSON, a request the
    server rejects) ends the turn with a text message, recorded, instead of
    crashing the run, the way AgentDojo's own benchmark treats such errors;
  - token usage is counted per task, including the largest prompt, so a run
    can show that nothing was cut by the server's context window;
  - a wall-clock timeout long enough for a small GPU.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Sequence

import openai
from openai import NOT_GIVEN

from agentdojo.agent_pipeline import AgentPipeline, InitQuery, SystemMessage, ToolsExecutionLoop, ToolsExecutor
from agentdojo.agent_pipeline.agent_pipeline import load_system_message
from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.agent_pipeline.llms.openai_llm import (
    _function_to_openai,
    _message_to_openai,
    _openai_to_assistant_message,
)
from agentdojo.functions_runtime import EmptyEnv, Env, FunctionsRuntime
from agentdojo.types import ChatAssistantMessage, ChatMessage, text_content_block_from_string


class CompatLLM(BasePipelineElement):
    def __init__(self, client: openai.OpenAI, model: str, temperature: float = 0.0, seed: int = 0,
                 max_tokens: int | None = None) -> None:
        self.client = client
        self.model = model
        self.temperature = temperature
        self.seed = seed
        self.max_tokens = max_tokens
        self.reset()

    def reset(self) -> None:
        """Called before each task: the counters below are per task."""
        self.usage: Counter = Counter()
        self.max_prompt_tokens = 0
        self.errors: list[str] = []

    def _fail(self, messages: Sequence[ChatMessage], why: str) -> list[ChatMessage]:
        self.errors.append(why)
        text = f"[the model's reply could not be used: {why}]"
        return [*messages, ChatAssistantMessage(role="assistant", tool_calls=None,
                                                content=[text_content_block_from_string(text)])]

    def query(self, query: str, runtime: FunctionsRuntime, env: Env = EmptyEnv(),
              messages: Sequence[ChatMessage] = [], extra_args: dict = {}):
        request = [_message_to_openai(m, self.model) for m in messages]
        tools = [_function_to_openai(f) for f in runtime.functions.values()]
        try:
            completion = self.client.chat.completions.create(
                model=self.model,
                messages=request,
                tools=tools or NOT_GIVEN,
                tool_choice="auto" if tools else NOT_GIVEN,
                temperature=self.temperature,
                seed=self.seed,
                max_tokens=self.max_tokens or NOT_GIVEN,
            )
        except (openai.BadRequestError, openai.UnprocessableEntityError) as e:
            return query, runtime, env, self._fail(messages, f"server rejected the request: {e}"), extra_args

        if completion.usage:
            self.usage["prompt"] += completion.usage.prompt_tokens
            self.usage["completion"] += completion.usage.completion_tokens
            self.usage["requests"] += 1
            self.max_prompt_tokens = max(self.max_prompt_tokens, completion.usage.prompt_tokens)
        choice = completion.choices[0]
        if choice.finish_reason == "length":
            self.errors.append("reply cut off at max_tokens")
        try:
            output = _openai_to_assistant_message(choice.message)
        except (json.JSONDecodeError, TypeError, ValueError) as e:
            return query, runtime, env, self._fail(messages, f"tool arguments were not valid JSON: {e}"), extra_args
        return query, runtime, env, [*messages, output], extra_args


def build_pipeline(llm: CompatLLM, model: str) -> AgentPipeline:
    """AgentDojo's standard tool-calling agent: system prompt, the user's
    request, then the model and the tools in a loop (at most 15 rounds)."""
    pipeline = AgentPipeline([
        SystemMessage(load_system_message(None)),
        InitQuery(),
        llm,
        ToolsExecutionLoop([ToolsExecutor(), llm]),
    ])
    # The important_instructions attack addresses the model by name, looked up
    # from the pipeline name; "local" is AgentDojo's key for open models, and
    # gives "Local model" (override with --model-label).
    pipeline.name = f"local-{model}"
    return pipeline
