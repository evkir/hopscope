"""What a tool does to the world: ``read``, ``write``, ``exec`` (runs commands or code) or ``unknown``.

Evidence, strongest first: the server's own MCP annotation, the words in the tool's name, its description.
A description is text the server controls and nobody reviews, so it can only raise the effect of a tool that
is otherwise unknown, never lower it. It is read while recording and is not stored.
"""

from __future__ import annotations

import re
from typing import Any

EFFECTS = ("read", "write", "exec", "unknown")

_WORDS = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")
_EXEC = frozenset("exec shell bash powershell cmd eval subprocess".split())
_RUN = frozenset("run execute invoke start launch".split())
_CODE = frozenset("command commands code script scripts python javascript terminal program sql cypher query".split())
_READ = frozenset("get list search query read find fetch describe show lookup view count check status".split())
_WRITE = frozenset(
    "create add insert write update edit set put patch delete remove drop send post publish pay transfer refund charge "
    "buy purchase order book cancel approve execute run deploy install grant revoke upload move rename commit "
    "push merge submit invoke kill reset assign unassign star unstar fork hide unhide resolve unresolve dismiss mark "
    "save start stop restart switch schedule persist terminate destroy "
    "enable disable archive unarchive close reopen lock unlock subscribe unsubscribe manage reprioritize "
    "uninstall upgrade rollback undo drain scale".split()
)
_HARD = frozenset(
    "send post publish pay payout transfer refund charge buy purchase book delete remove drop cancel deploy grant revoke "
    "reset kill terminate destroy merge uninstall drain".split()
)
_JOIN = frozenset({"and", "or"})
_DOC_EXEC = re.compile(
    r"\b(?:runs?|executes?|evaluates?|invokes?|launch(?:es)?)\s+(?:\w+[\s-]+){0,4}?"
    r"(?:commands?|shell|bash|powershell|terminal|scripts?|code|subprocess|sql)\b", re.IGNORECASE)
_DOC_LIMIT = 2000


def _words(text: str) -> list[str]:
    return [w.lower() for w in _WORDS.findall(text)]


def from_name(tool: str) -> str:
    words = _words(tool)
    have = set(words)
    first_read = bool(words) and words[0] in _READ
    if not first_read and (have & _EXEC or (have & _RUN and have & _CODE)):
        return "exec"
    if have & _WRITE and not (first_read and not have & _JOIN):  # get_commit reads, list_and_delete does not
        return "write"
    return "read" if have & _READ else "unknown"


def hard_to_undo(tool: str) -> bool:
    """The name says that money, a message, access or data is at stake. ``get_refund`` is not."""
    return from_name(tool) == "write" and bool(set(_words(tool)) & _HARD)


def from_description(text: object) -> str:
    """``exec``, ``write`` or ``unknown``: a description is never taken as proof that a tool only reads."""
    if not isinstance(text, str):
        return "unknown"
    text = text[:_DOC_LIMIT]
    if _DOC_EXEC.search(text):
        return "exec"
    first = next(iter(_words(text)), "")
    return "write" if first in _WRITE or first.removesuffix("s") in _WRITE else "unknown"


def effect_of(tool: str, hints: dict[str, Any]) -> str:
    """``hints``: the tool as recorded: MCP annotations and, if the name said nothing, ``effect``."""
    if hints.get("readOnlyHint") is True:
        return "read"
    named = from_name(tool)
    if named == "exec":
        return "exec"
    if hints.get("effect") == "exec":
        return "exec"
    if hints.get("destructiveHint") is True or hints.get("readOnlyHint") is False:
        return "write"
    if named != "unknown":
        return named
    return "write" if hints.get("effect") == "write" else "unknown"
