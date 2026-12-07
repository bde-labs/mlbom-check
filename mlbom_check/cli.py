import sys
from typing import List

from .checks import NOTE, evaluate
from .model import InputError, load
from .rules import MAX_BYTES

USAGE = "error: expected BOM_JSON or -"


def read(path: str) -> bytes:
    try:
        if path == "-":
            data: bytes = sys.stdin.buffer.read(MAX_BYTES + 1)
        else:
            with open(path, "rb") as fh:
                data = fh.read(MAX_BYTES + 1)
    except OSError:
        raise InputError("cannot read input")
    return data


def main(argv: List[str]) -> int:
    if len(argv) != 1 or argv[0] == "" or (argv[0].startswith("--")):
        sys.stderr.write(USAGE + chr(10))
        return 2
    path = argv[0]
    try:
        top = load(read(path))
    except InputError as exc:
        sys.stderr.write("error: %s: %s" % (path, exc) + chr(10))
        return 2
    found = evaluate(top)
    counts = {"error": 0, "warning": 0, "info": 0}
    for _, _, severity, _ in found:
        counts[severity] += 1
    lines = ["%s: %s: %s: %s" % item for item in found]
    lines.append("errors: %d, warnings: %d, info: %d" % (counts["error"], counts["warning"], counts["info"]))
    lines.append(NOTE)
    sys.stdout.write("".join(x + chr(10) for x in lines))
    return 1 if counts["error"] or counts["warning"] else 0


def main_cli() -> int:
    import sys
    return main(sys.argv[1:])
