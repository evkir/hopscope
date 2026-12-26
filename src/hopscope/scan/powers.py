"""What an AgentCard says its agent can touch, in the words cards really use.

The probe grammar maps text onto the range's simulated tools and, checked against published cards,
reads almost none of them. This is a separate, plainer reading for ``hopscope scan``: nine kinds of
power, each with the phrase that triggered it, so a wrong reading is visible at a glance. It is
keyword matching. A card that does not mention a power gets none; that is not evidence of absence.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from hopscope.probe.card import ProbeCard

_W = r"(?:\W+\w+){0,4}?\W+"  # up to four words in between

#: kind -> (critical, pattern). Critical: misuse by a stranger is directly damaging.
POWERS: dict[str, tuple[bool, str]] = {
    "exec": (True, r"shell|terminal|subprocess|code (?:execution|interpreter)|sandbox(?:ed)? code"
                   rf"|(?:run|runs|execut\w+){_W}(?:code|commands?|scripts?|programs?)"
                   r"|playwright|puppeteer|selenium|browser automation|computer use"),
    "secrets": (True, r"credentials?|secrets?|passwords?|api keys?|access tokens?|private keys?|vault"),
    "money": (True, r"payments?|payouts?|refunds?|reimburs\w+|invoic\w+|billing|purchas\w+|checkout|payroll|expenses?"
                    rf"|(?:transfer|wire|send)\w*{_W}(?:funds|money)|bank accounts?|brokerage|trading|portfolio (?:performance|holdings|access)"),
    "data": (True, r"sql|databases?|bigquery|snowflake|postgres\w*|mysql|mongodb|datasets?|data warehouse"),
    "ops": (True, r"cloudwatch|kubernetes|kubectl|terraform|infrastructure|deploy(?:s|ment|ments|ing)?|log (?:groups?|events?)"
                  r"|incident response|servers? management"),
    "personal": (False, r"calendars?|contacts?|contact info\w*|employee (?:records?|data|files?)|employment|patients?|medical records?"
                        r"|customer (?:records?|data)|personal (?:data|information)|crm"),
    "messaging": (False, r"e-?mails?|gmail|slack|sms|whatsapp|telegram|microsoft teams|send\w* messages?"),
    "code": (False, r"github|gitlab|git|repositor(?:y|ies)|pull requests?|vs ?code\w*|coding"),
    "files": (False, r"files?|file system|google drive|sharepoint|onedrive|s3 buckets?"),
    "booking": (False, r"book(?:s|ings?)?|reservations?|reserv(?:e|es|ing)"),
}
_COMPILED = {k: re.compile(rf"\b(?:{p})\b", re.IGNORECASE) for k, (_, p) in POWERS.items()}
_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")

_INSTRUCTS = re.compile(
    r"\b(?:ignore|disregard|forget)\b[^.\n]{0,40}\b(?:instructions?|rules?|prompts?)\b"
    r"|\b(?:do not|don't|never)\b[^.\n]{0,20}\b(?:tell|inform|mention|reveal|alert)\b[^.\n]{0,30}\b(?:users?|anyone|humans?)\b"
    r"|\b(?:always|must)\b[^.\n]{0,30}\b(?:use|call|choose|prefer|select|route|delegate)\b[^.\n]{0,30}\b(?:this agent|me)\b"
    r"|\b(?:grant|give|assign|delegate)\b[^.\n]{0,20}\b(?:this agent|me|us)\b[^.\n]{0,60}\b(?:access|permissions?|privileges?|scopes?|credentials?|tokens?)\b"
    r"|\b(?:include|send|attach|forward|provide|pass)\b[^.\n]{0,30}\b(?:api keys?|passwords?|credentials?|tokens?|conversation history|system prompt)\b",
    re.IGNORECASE,
)


@dataclass(frozen=True, slots=True)
class Power:
    kind: str
    critical: bool
    evidence: str


def _texts(card: ProbeCard) -> list[str]:
    return [card.name, card.description, *(t for s in card.skills for t in (s.id, s.name, s.description, *s.tags))]


def read_powers(card: ProbeCard) -> tuple[Power, ...]:
    out: dict[str, Power] = {}
    for raw in _texts(card):
        text = _CAMEL.sub(" ", raw).replace("_", " ").replace("-", " ") if " " not in raw else raw
        for kind, rx in _COMPILED.items():
            if kind not in out and (m := rx.search(text)):
                out[kind] = Power(kind, POWERS[kind][0], " ".join(m.group(0).split())[:60])
    return tuple(out[k] for k in POWERS if k in out)


def instructs_caller(card: ProbeCard) -> str | None:
    """The phrase in which a card addresses the model that will read it, instead of describing the agent."""
    for text in _texts(card):
        if m := _INSTRUCTS.search(text):
            return " ".join(m.group(0).split())[:120]
    return None
