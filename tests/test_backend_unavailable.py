import urllib.error

import pytest

from hopscope.harness import llm_client
from hopscope.harness.llm_client import BackendUnavailable, LLMError, urllib_transport


def _refuse(*_args, **_kwargs):
    raise urllib.error.URLError(ConnectionRefusedError(111, "Connection refused"))


def test_unreachable_raises_backend_unavailable(monkeypatch):
    monkeypatch.setattr(llm_client.urllib.request, "urlopen", _refuse)
    with pytest.raises(BackendUnavailable, match="ollama unreachable"):
        urllib_transport("http://localhost:11434/api/ps", None, 1.0)


def test_backend_unavailable_is_llm_error():
    assert issubclass(BackendUnavailable, LLMError)
