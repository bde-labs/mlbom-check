import json
from decimal import Decimal, DecimalException
from typing import Any, Dict, List, Optional, Tuple

from .rules import BOM_FORMAT, MAX_BYTES, MAX_DEPTH, SPEC_VERSION

Finding = Tuple[str, str, str, str]


class InputError(Exception):
    pass


class Entry:
    """One component or service with its path, for example components[0].components[1]."""

    def __init__(self, path: str, node: Dict[str, Any], kind: str) -> None:
        self.path = path
        self.node = node
        self.kind = kind


def unique_pairs(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("repeated key")
        out[key] = value
    return out


def refuse_constant(name: str) -> Any:
    raise ValueError("not a JSON value")


def load(data: bytes) -> Dict[str, Any]:
    if len(data) > MAX_BYTES:
        raise InputError("the file is larger than 1,000,000 bytes")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise InputError("the file is not UTF-8")
    if text.strip() == "":
        raise InputError("the file is empty")
    try:
        top = json.loads(text, object_pairs_hook=unique_pairs, parse_float=Decimal, parse_constant=refuse_constant)
    except (ValueError, RecursionError, DecimalException):
        raise InputError("the file is not valid JSON with unique keys")
    if not isinstance(top, dict):
        raise InputError("the top level must be a JSON object")
    if top.get("bomFormat") != BOM_FORMAT:
        raise InputError("bomFormat must be CycloneDX")
    if top.get("specVersion") != SPEC_VERSION:
        raise InputError("specVersion must be 1.7 (only 1.7 is supported)")
    return top


def list_of_objects(parent: Dict[str, Any], key: str, path: str, found: List[Finding]) -> List[Tuple[str, Dict[str, Any]]]:
    """Return (path, object) for each item of parent[key]; a wrong shape is a structure finding and is skipped."""
    if key not in parent:
        return []
    value = parent[key]
    if not isinstance(value, list):
        found.append((path, "structure", "error", "must be a list"))
        return []
    out: List[Tuple[str, Dict[str, Any]]] = []
    for i, item in enumerate(value):
        item_path = "%s[%d]" % (path, i)
        if isinstance(item, dict):
            out.append((item_path, item))
        else:
            found.append((item_path, "structure", "error", "must be an object"))
    return out


def walk(node: Dict[str, Any], path: str, kind: str, depth: int, out: List[Entry], found: List[Finding]) -> None:
    out.append(Entry(path, node, kind))
    if depth >= MAX_DEPTH:
        if "components" in node or "services" in node:
            found.append((path, "structure", "error", "nesting is deeper than 50 levels; deeper parts are not checked"))
        return
    child_key = "components" if kind == "component" else "services"
    for child_path, child in list_of_objects(node, child_key, path + "." + child_key, found):
        walk(child, child_path, kind, depth + 1, out, found)


def entries(top: Dict[str, Any], found: List[Finding]) -> List[Entry]:
    """Every component and service in document order: metadata.component, components, services."""
    out: List[Entry] = []
    if "metadata" in top:
        meta: Optional[Any] = top["metadata"]
        if not isinstance(meta, dict):
            found.append(("metadata", "structure", "error", "must be an object"))
        elif "component" in meta:
            if isinstance(meta["component"], dict):
                walk(meta["component"], "metadata.component", "component", 0, out, found)
            else:
                found.append(("metadata.component", "structure", "error", "must be an object"))
    for path, node in list_of_objects(top, "components", "components", found):
        walk(node, path, "component", 0, out, found)
    for path, node in list_of_objects(top, "services", "services", found):
        walk(node, path, "service", 0, out, found)
    return out
