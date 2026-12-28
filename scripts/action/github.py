"""Annotations, job summary and outputs from a ``hopscope prove`` report. Standard library only: it also runs when hopscope could not."""

from __future__ import annotations

import json
import os
import sys

LEVELS = ("low", "medium", "high")
HINT = ("If packages or variables are missing, set `stand-ins: true`. For optional dependencies use `uv-args: --all-extras`; "
        "for your own environment use `python`.")


def command(kind: str, message: str, **props: object) -> str:
    def data(s: object) -> str:
        return str(s).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")

    where = ",".join(f"{k}={data(v).replace(':', '%3A').replace(',', '%2C')}" for k, v in props.items() if v)
    return f"::{kind}{' ' + where if where else ''}::{data(message)}"


def cell(text: object) -> str:
    return "".join(c if c.isprintable() else "?" for c in str(text)).replace("\\", "\\\\").replace("|", "\\|").replace("<", "&lt;").replace("`", "'")


def runs_of(report: str) -> list[dict] | None:
    try:
        with open(report, encoding="utf-8") as f:
            doc = json.load(f)
    except (OSError, ValueError):
        return None
    return doc["runs"] if isinstance(doc.get("runs"), list) else [doc]  # one agent: its number of runs


def main(report: str, code: str, fail_on: str) -> int:
    runs, rc = runs_of(report), int(code)
    page, found = ["### hopscope prove", ""], []
    if runs is None:
        rc = 2 if rc == 2 else 4  # uv fails with 1 or 2 too: without a report there are no findings
        print(command("error", "hopscope prove did not run, see the log of this step.", title="hopscope"))
        page.append("Did not run, see the log of this step.")
    else:
        floor = LEVELS.index(fail_on) if fail_on in LEVELS else len(LEVELS)
        for r in runs:
            if "error" in r:
                print(command("warning", f"{r['agent']} was not proved: {r['error']}. {HINT}", title="hopscope: agent not loaded"))
            for f in r.get("findings", ()):
                if not f["known"]:
                    found.append(f)
                    fails = LEVELS.index(f["severity"]) >= floor
                    print(command("error" if fails else "notice", f"{' -> '.join(f['path'])} -> {f['tool']}: {f['detail']}",
                                  file=f["at"], line=f["line"], title=f"{f['rule']} {f['severity']}"))
        proved = sum("error" not in r for r in runs)
        page += [f"{proved} of {len(runs)} root agents ran, new findings: {len(found)}. The model was a script and tool bodies were replaced.", ""]
        if found:
            page += ["| | Rule | Path | Where | What was seen |", "|---|---|---|---|---|"]
            page += [f"| {f['severity']} | {f['rule']} | `{cell(' -> '.join(f['path']))} -> {cell(f['tool'])}` | "
                     f"{cell(f['at'] or '')}{':' + str(f['line']) if f['line'] else ''} | {cell(f['detail'])} |" for f in found]
        if errors := [r for r in runs if "error" in r]:
            page += ["", "Not proved:", "", *(f"- `{cell(r['agent'])}`: {cell(r['error'])}" for r in errors), "", HINT]
    for name, text in (("GITHUB_STEP_SUMMARY", "\n".join(page) + "\n"),
                       ("GITHUB_OUTPUT", f"exit-code={rc}\nfindings={len(found)}\nreport={report}\n")):
        if os.environ.get(name):
            with open(os.environ[name], "a", encoding="utf-8") as f:
                f.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:4]))
