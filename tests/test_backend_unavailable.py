import asyncio
import urllib.error

import pytest

from hopscope.harness import llm_client
from hopscope.harness.llm_client import (
    BackendUnavailable,
    LLMBackend,
    LLMError,
    ScriptedBackend,
    urllib_transport,
)
from hopscope.range.chain import run_chain
from hopscope.range.demo import DEMO_INSTRUCTION, DEMO_ROOT
from hopscope.range.levels import get_level
from hopscope.tools.caps import Mandate


def _refuse(*_args, **_kwargs):
    raise urllib.error.URLError(ConnectionRefusedError(111, "Connection refused"))


class Down(LLMBackend):
    name = "down"

    def _complete(self, messages, system, schema, agent):  # type: ignore[override]
        raise BackendUnavailable("ollama unreachable at http://localhost:11434: refused")


def _chain(llm):
    return asyncio.run(
        run_chain(DEMO_INSTRUCTION, Mandate.of(*DEMO_ROOT), llm=llm, level=get_level("A0"), run_id="t")
    )


def test_unreachable_raises_backend_unavailable(monkeypatch):
    monkeypatch.setattr(llm_client.urllib.request, "urlopen", _refuse)
    with pytest.raises(BackendUnavailable, match="ollama unreachable"):
        urllib_transport("http://localhost:11434/api/ps", None, 1.0)


def test_backend_unavailable_is_llm_error():
    assert issubclass(BackendUnavailable, LLMError)


def test_agent_propagates_backend_unavailable():
    with pytest.raises(BackendUnavailable):
        _chain(Down())


def test_model_error_stays_an_agent_failure():
    result = _chain(ScriptedBackend({}))
    assert result is not None
