"""What a tool's own source shows it doing. Names promise ("reset_password"); demos often only return a dict."""

from __future__ import annotations

import ast
import builtins
import inspect
import linecache
import re
import textwrap
import tokenize

_LINES = 200
_LIBRARIES = frozenset("httpx requests aiohttp urllib urllib3 smtplib subprocess shutil socket boto3 paramiko stripe slack_sdk twilio".split())
_ACTS = frozenset("post put patch delete send send_message sendmail send_email execute executemany commit publish write write_text write_bytes "
                  "unlink rmtree system popen Popen create_subprocess_shell create_subprocess_exec chat_postMessage put_item".split())
#: Projects that ask in their own way, inside the tool.
_ASKS = re.compile(r"confirm|approv|consent|permission|ask_user|ask_human|(^|\.)(input|getpass)$", re.IGNORECASE)
_PLAIN_ROOTS = frozenset("datetime date timezone timedelta json uuid random time logging logger log re math string hashlib decimal Decimal".split())
_PLAIN = frozenset("get append strip upper lower isoformat items keys values format join split now today startswith endswith strftime replace title "
                   "setdefault pop extend count index sort copy rstrip lstrip casefold isdigit total_seconds hexdigest encode decode".split())


def source(file: str | None, line: int | None, limit: int = _LINES) -> list[str]:
    if not file or not line or file.startswith("<"):
        return []
    try:
        return [x.rstrip("\n") for x in inspect.getblock(linecache.getlines(file)[line - 1:])[:limit]]
    except (IndentationError, SyntaxError, tokenize.TokenError):
        return []


def _dotted(e: ast.AST) -> str:
    if isinstance(e, ast.Name):
        return e.id
    if isinstance(e, ast.Attribute):
        return f"{_dotted(e.value)}.{e.attr}"
    if isinstance(e, (ast.Call, ast.Subscript)):
        return _dotted(e.func if isinstance(e, ast.Call) else e.value)
    return ""


def acts(file: str | None, line: int | None) -> tuple[str, str]:
    """``("boxed", decorator)``, ``("asks", call)``, ``("acts", call)``, ``("unknown", call it hands on to)`` or ``("nothing", "")``."""
    text = textwrap.dedent("\n".join(source(file, line)))
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return "unknown", ""
    if not tree.body or not isinstance(tree.body[0], (ast.FunctionDef, ast.AsyncFunctionDef)):
        return "unknown", ""
    if box := next((name for d in tree.body[0].decorator_list if "sandbox" in (name := _dotted(d)).lower()), None):
        return "boxed", box
    return read_function(tree.body[0])


def read_function(func: ast.FunctionDef | ast.AsyncFunctionDef) -> tuple[str, str]:
    calls = [n for s in func.body for n in ast.walk(s) if isinstance(n, ast.Call)]
    if own := next((name for n in calls if _ASKS.search(name := _dotted(n.func))), None):
        return "asks", own
    further = ""
    for n in calls:
        name = _dotted(n.func)
        root, last = name.split(".")[0], name.rsplit(".", 1)[-1]
        if root in _LIBRARIES and any(isinstance(x, ast.Call) for x in ast.walk(n.func)):
            continue  # .json() of an answer: the call itself comes next
        if root in _LIBRARIES or ("." in name and last in _ACTS):
            return "acts", name
        if name == "open" and any(isinstance(a, ast.Constant) and isinstance(a.value, str) and set(a.value) & set("wax+")
                                  for a in [*n.args[1:2], *(k.value for k in n.keywords if k.arg == "mode")]):
            return "acts", "open for writing"
        plain = root in _PLAIN_ROOTS or ("." in name and last in _PLAIN) or ("." not in name and hasattr(builtins, name)) or name.startswith("os.environ")
        if not plain and not further:
            further = name.lstrip(".") or "another call"
    return ("unknown", further) if further else ("nothing", "")
