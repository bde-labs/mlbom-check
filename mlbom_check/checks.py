from typing import Any, Dict, List, Tuple

from .model import Entry, Finding, entries, list_of_objects
from .rules import BOM_LINK, HASH_LENGTHS, MODEL_TYPE, is_hex

NOTE = "note: this checks internal consistency only; it is not a schema validator and says nothing about whether a model is safe or licensed for use"


def collect_refs(found: List[Finding], items: List[Entry]) -> Dict[str, str]:
    """Check bom-ref uniqueness over components, services and model cards; return the first path of each value."""
    first: Dict[str, str] = {}
    refs: List[Tuple[str, Any]] = []
    for item in items:
        if "bom-ref" in item.node:
            refs.append((item.path + ".bom-ref", item.node["bom-ref"]))
        card = item.node.get("modelCard")
        if isinstance(card, dict) and "bom-ref" in card:
            refs.append((item.path + ".modelCard.bom-ref", card["bom-ref"]))
    for path, value in refs:
        if not isinstance(value, str) or value == "":
            found.append((path, "bom-ref-unique", "error", "bom-ref must be a non-empty string"))
            continue
        if value.startswith(BOM_LINK):
            found.append((path, "bom-link-prefix", "warning", "bom-ref starts with urn:cdx:, which the schema text says SHOULD NOT"))
        if value in first:
            found.append((path, "bom-ref-unique", "error", "duplicates the bom-ref at " + first[value]))
        else:
            first[value] = path
    return first


def check_dependencies(found: List[Finding], top: Dict[str, Any], refs: Dict[str, str]) -> None:
    def one(path: str, value: Any) -> None:
        if not isinstance(value, str) or value == "":
            found.append((path, "dependency-ref", "error", "the reference must be a non-empty string"))
        elif value.startswith(BOM_LINK):
            found.append((path, "dependency-ref", "info", "BOM-Link skipped"))
        elif value not in refs:
            found.append((path, "dependency-ref", "error", "no component, service or model card has this bom-ref"))

    for path, dep in list_of_objects(top, "dependencies", "dependencies", found):
        if "ref" not in dep:
            found.append((path, "structure", "error", "ref is missing"))
        else:
            one(path + ".ref", dep["ref"])
        for key in ("dependsOn", "provides"):
            if key not in dep:
                continue
            if not isinstance(dep[key], list):
                found.append((path + "." + key, "structure", "error", "must be a list"))
                continue
            for i, value in enumerate(dep[key]):
                one("%s.%s[%d]" % (path, key, i), value)


def check_model_cards(found: List[Finding], items: List[Entry]) -> None:
    for item in items:
        if item.kind != "component":
            continue
        has_card = "modelCard" in item.node
        is_model = item.node.get("type") == MODEL_TYPE
        if has_card and not is_model:
            found.append((item.path + ".modelCard", "model-card", "error", "modelCard must not be specified for other component types"))
        if is_model and not has_card:
            found.append((item.path, "model-card", "warning", "a machine-learning-model component should have a modelCard"))
        if has_card and not isinstance(item.node["modelCard"], dict):
            found.append((item.path + ".modelCard", "structure", "error", "must be an object"))


def check_hashes(found: List[Finding], items: List[Entry]) -> None:
    for item in items:
        for path, entry in list_of_objects(item.node, "hashes", item.path + ".hashes", found):
            alg, content = entry.get("alg"), entry.get("content")
            expected = HASH_LENGTHS.get(alg) if isinstance(alg, str) else None
            if expected is None:
                found.append((path + ".alg", "hash-malformed", "error", "alg is missing or is not a value of the schema's hash-alg list"))
            if not isinstance(content, str) or not is_hex(content):
                found.append((path + ".content", "hash-malformed", "error", "content must be a non-empty string of hex digits"))
            elif expected and len(content) != expected:
                found.append((path + ".content", "hash-length", "error", "alg %s needs %d hex characters but the value has %d" % (alg, expected, len(content))))


def evaluate(top: Dict[str, Any]) -> List[Finding]:
    found: List[Finding] = []
    items = entries(top, found)
    refs = collect_refs(found, items)
    check_dependencies(found, top, refs)
    check_model_cards(found, items)
    check_hashes(found, items)
    return found
