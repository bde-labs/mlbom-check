import contextlib
import io
import json
import os
import sys
import unittest
from typing import Any, Dict, List, Optional, Tuple

from mlbom_check.checks import NOTE, evaluate
from mlbom_check.cli import main
from mlbom_check.model import InputError, load
from mlbom_check.rules import HASH_LENGTHS

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
Doc = Dict[str, Any]


def bom(**parts: Any) -> Doc:
    doc: Doc = {"bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1}
    doc.update(parts)
    return doc


def lib(name: str, ref: Optional[str] = None, **more: Any) -> Doc:
    node: Doc = {"type": "library", "name": name}
    if ref is not None:
        node["bom-ref"] = ref
    node.update(more)
    return node


def model(name: str, ref: str, card: bool = True) -> Doc:
    node: Doc = {"type": "machine-learning-model", "name": name, "bom-ref": ref}
    if card:
        node["modelCard"] = {"bom-ref": ref + "-card"}
    return node


def findings(doc: Doc) -> List[Tuple[str, str, str]]:
    return [(path, rule, severity) for path, rule, severity, _ in evaluate(load(json.dumps(doc).encode("utf-8")))]


def details(doc: Doc) -> List[str]:
    return [text for _, _, _, text in evaluate(load(json.dumps(doc).encode("utf-8")))]


def error_of(data: bytes) -> str:
    try:
        load(data)
    except InputError as exc:
        return str(exc)
    return ""


def run(args: List[str], stdin: Optional[bytes] = None) -> List[object]:
    out, err = io.StringIO(), io.StringIO()
    saved = sys.stdin
    if stdin is not None:
        sys.stdin = io.TextIOWrapper(io.BytesIO(stdin), encoding="utf-8")
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(args)
    finally:
        sys.stdin = saved
    return [code, out.getvalue(), err.getvalue()]


def sample(name: str) -> str:
    return os.path.join(ROOT, "samples", name)


def sample_doc(name: str) -> Doc:
    with open(sample(name), "r", encoding="utf-8") as fh:
        loaded: Doc = json.load(fh)
    return loaded


class MlbomCheckTests(unittest.TestCase):
    def test_valid_bom_passes(self) -> None:
        self.assertEqual(findings(sample_doc("clean.json")), [])
        self.assertEqual(findings(bom()), [])
        nested = bom(metadata={"component": dict(lib("root", "root"), components=[lib("inner", "inner")])},
                     components=[model("m", "m"), lib("l", "l", components=[lib("l2", "l2", components=[lib("l3", "l3")])])],
                     services=[{"name": "s", "bom-ref": "s", "services": [{"name": "s2", "bom-ref": "s2"}]}],
                     dependencies=[{"ref": "root", "dependsOn": ["inner", "m", "m-card", "l3", "s2"]}, {"ref": "s", "provides": ["l2"]}])
        self.assertEqual(findings(nested), [])

    def test_duplicate_bom_ref(self) -> None:
        doc = bom(components=[lib("a", "x"), lib("b", "x"), lib("c", "x")])
        self.assertEqual(findings(doc), [("components[1].bom-ref", "bom-ref-unique", "error"), ("components[2].bom-ref", "bom-ref-unique", "error")])
        self.assertEqual(details(doc)[1], "duplicates the bom-ref at components[0].bom-ref")
        spread = bom(metadata={"component": lib("root", "r")}, components=[lib("a", "m", components=[lib("b", "r")]), model("n", "n")],
                     services=[{"name": "s", "bom-ref": "m", "services": [{"name": "t", "bom-ref": "n-card"}]}])
        self.assertEqual([(p, d) for (p, _, _), d in zip(findings(spread), details(spread))],
                         [("components[0].components[0].bom-ref", "duplicates the bom-ref at metadata.component.bom-ref"),
                          ("services[0].bom-ref", "duplicates the bom-ref at components[0].bom-ref"),
                          ("services[0].services[0].bom-ref", "duplicates the bom-ref at components[1].modelCard.bom-ref")])
        self.assertEqual(findings(bom(components=[lib("a", "x"), lib("b", "X")])), [])
        self.assertEqual(findings(bom(components=[lib("a", ""), lib("b", "")])), [("components[0].bom-ref", "bom-ref-unique", "error"), ("components[1].bom-ref", "bom-ref-unique", "error")])
        self.assertEqual(details(bom(components=[lib("a", None, **{"bom-ref": 5})])), ["bom-ref must be a non-empty string"])

    def test_bom_link_prefix_warning(self) -> None:
        doc = bom(components=[lib("a", "urn:cdx:made-up/1"), lib("b", "urn:cdx:made-up/1"), lib("c", "urn:cdx")])
        self.assertEqual(findings(doc), [("components[0].bom-ref", "bom-link-prefix", "warning"), ("components[1].bom-ref", "bom-link-prefix", "warning"), ("components[1].bom-ref", "bom-ref-unique", "error")])
        self.assertEqual(details(doc)[0], "bom-ref starts with urn:cdx:, which the schema text says SHOULD NOT")
        self.assertEqual(run(["--"])[0], 2)

    def test_dependency_refs(self) -> None:
        parts = dict(components=[lib("a", "a"), model("m", "m")], services=[{"name": "s", "bom-ref": "s"}])
        good = bom(dependencies=[{"ref": "a", "dependsOn": ["m", "s", "m-card"], "provides": ["s"]}, {"ref": "s"}], **parts)
        self.assertEqual(findings(good), [])
        bad = bom(dependencies=[{"ref": "gone", "dependsOn": ["a", "nope"], "provides": ["nope2", 5]}], **parts)
        self.assertEqual(findings(bad), [("dependencies[0].ref", "dependency-ref", "error"), ("dependencies[0].dependsOn[1]", "dependency-ref", "error"),
                                         ("dependencies[0].provides[0]", "dependency-ref", "error"), ("dependencies[0].provides[1]", "dependency-ref", "error")])
        self.assertEqual(details(bad)[0], "no component, service or model card has this bom-ref")
        self.assertEqual(details(bad)[3], "the reference must be a non-empty string")
        link = bom(dependencies=[{"ref": "urn:cdx:made-up/1#x", "dependsOn": ["urn:cdx:other/2#y"]}], **parts)
        self.assertEqual(findings(link), [("dependencies[0].ref", "dependency-ref", "info"), ("dependencies[0].dependsOn[0]", "dependency-ref", "info")])
        self.assertEqual(details(link), ["BOM-Link skipped", "BOM-Link skipped"])
        self.assertEqual(run(["-"], json.dumps(link).encode("utf-8"))[0], 0)

    def test_model_card_rules(self) -> None:
        doc = bom(metadata={"component": lib("root", "r", modelCard={})}, components=[
            lib("a", "a", modelCard={"bom-ref": "card"}), model("ok", "ok"), model("bare", "bare", card=False),
            lib("outer", "o", components=[model("deep", "deep", card=False), lib("inner", "i", modelCard={})])])
        self.assertEqual(findings(doc), [("metadata.component.modelCard", "model-card", "error"), ("components[0].modelCard", "model-card", "error"),
                                         ("components[2]", "model-card", "warning"), ("components[3].components[0]", "model-card", "warning"),
                                         ("components[3].components[1].modelCard", "model-card", "error")])
        self.assertEqual(details(doc)[0], "modelCard must not be specified for other component types")
        self.assertEqual(details(doc)[2], "a machine-learning-model component should have a modelCard")
        untyped = bom(components=[{"name": "no-type", "modelCard": {}}])
        self.assertEqual(findings(untyped), [("components[0].modelCard", "model-card", "error")])
        self.assertEqual(findings(bom(services=[{"name": "s", "bom-ref": "s"}])), [])

    def test_hash_rules(self) -> None:
        def one(alg: Any, content: Any) -> List[Tuple[str, str, str]]:
            return findings(bom(components=[lib("a", "a", hashes=[{"alg": alg, "content": content}])]))
        self.assertEqual(len(HASH_LENGTHS), 14)
        for alg, length in HASH_LENGTHS.items():
            self.assertEqual(one(alg, "a" * (length or 64)), [], alg)
            if length:
                self.assertEqual(one(alg, "A" * 32 if length != 32 else "A" * 40), [("components[0].hashes[0].content", "hash-length", "error")], alg)
        self.assertEqual(one("SHA-256", "a" * 32), [("components[0].hashes[0].content", "hash-length", "error")])
        self.assertEqual(details(bom(components=[lib("a", "a", hashes=[{"alg": "SHA-256", "content": "a" * 32}])])), ["alg SHA-256 needs 64 hex characters but the value has 32"])
        self.assertEqual(one("BLAKE3", "ab" * 3), [])
        self.assertEqual(one("BLAKE3", "xyz"), [("components[0].hashes[0].content", "hash-malformed", "error")])
        self.assertEqual(one("SHA-999", "a" * 64), [("components[0].hashes[0].alg", "hash-malformed", "error")])
        self.assertEqual(one("sha-256", "a" * 64), [("components[0].hashes[0].alg", "hash-malformed", "error")])
        self.assertEqual(one(None, "a" * 64), [("components[0].hashes[0].alg", "hash-malformed", "error")])
        self.assertEqual(one("SHA-1", "g" * 40), [("components[0].hashes[0].content", "hash-malformed", "error")])
        self.assertEqual(one("SHA-1", ""), [("components[0].hashes[0].content", "hash-malformed", "error")])
        self.assertEqual(one("SHA-1", 40), [("components[0].hashes[0].content", "hash-malformed", "error")])
        self.assertEqual(one("SHA-999", "zz"), [("components[0].hashes[0].alg", "hash-malformed", "error"), ("components[0].hashes[0].content", "hash-malformed", "error")])
        nested = bom(components=[lib("a", "a", components=[lib("b", "b", hashes=[{"alg": "MD5", "content": "a" * 40}])])], services=[{"name": "s", "bom-ref": "s", "hashes": [{"alg": "SHA-1", "content": "a" * 32}]}])
        self.assertEqual(findings(nested), [("components[0].components[0].hashes[0].content", "hash-length", "error"), ("services[0].hashes[0].content", "hash-length", "error")])

    def test_structure_findings(self) -> None:
        cases: List[Tuple[Doc, List[Tuple[str, str, str]]]] = [
            (bom(metadata=[]), [("metadata", "structure", "error")]),
            (bom(metadata={"component": 5}), [("metadata.component", "structure", "error")]),
            (bom(components={}), [("components", "structure", "error")]),
            (bom(components=[1, lib("a", "a")]), [("components[0]", "structure", "error")]),
            (bom(services=[[]]), [("services[0]", "structure", "error")]),
            (bom(components=[lib("a", "a", hashes={})]), [("components[0].hashes", "structure", "error")]),
            (bom(components=[lib("a", "a", hashes=[7])]), [("components[0].hashes[0]", "structure", "error")]),
            (bom(dependencies={}), [("dependencies", "structure", "error")]),
            (bom(dependencies=[{}]), [("dependencies[0]", "structure", "error")]),
            (bom(dependencies=[{"ref": "x", "dependsOn": "y"}]), [("dependencies[0].ref", "dependency-ref", "error"), ("dependencies[0].dependsOn", "structure", "error")]),
            (bom(components=[lib("a", "a", modelCard=5)]), [("components[0].modelCard", "model-card", "error"), ("components[0].modelCard", "structure", "error")]),
        ]
        for doc, expected in cases:
            with self.subTest(expected=expected):
                self.assertEqual(findings(doc), expected)
        deep: Doc = lib("leaf", "leaf")
        for i in range(52):
            deep = lib("n%d" % i, "n%d" % i, components=[deep])
        result = findings(bom(components=[deep]))
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0][1:], ("structure", "error"))
        self.assertEqual(details(bom(components=[deep]))[0], "nesting is deeper than 50 levels; deeper parts are not checked")

    def test_input_errors_exit_two(self) -> None:
        good = json.dumps(bom()).encode("utf-8")
        cases = [
            (b"", "the file is empty"), (b" " + bytes([10]), "the file is empty"), (bytes([255, 254, 65]), "the file is not UTF-8"),
            (b"x" * 1000001, "the file is larger than 1,000,000 bytes"),
            (b"{bad", "the file is not valid JSON with unique keys"), (b'{"a": 1, "a": 2}', "the file is not valid JSON with unique keys"),
            (b"NaN", "the file is not valid JSON with unique keys"), (b"[" * 100000, "the file is not valid JSON with unique keys"),
            (b'{"bomFormat": "CycloneDX", "specVersion": "1.7", "extra": 1e9999999999999999999}', "the file is not valid JSON with unique keys"),
            (b"[1]", "the top level must be a JSON object"), (b"{}", "bomFormat must be CycloneDX"),
            (b'{"bomFormat": "cyclonedx", "specVersion": "1.7"}', "bomFormat must be CycloneDX"),
            (b'{"bomFormat": "CycloneDX"}', "specVersion must be 1.7 (only 1.7 is supported)"),
            (b'{"bomFormat": "CycloneDX", "specVersion": "1.6"}', "specVersion must be 1.7 (only 1.7 is supported)"),
            (b'{"bomFormat": "CycloneDX", "specVersion": 1.7}', "specVersion must be 1.7 (only 1.7 is supported)"),
            (b'{"bomFormat": "CycloneDX", "specVersion": "1.7.1"}', "specVersion must be 1.7 (only 1.7 is supported)"),
        ]
        for data, message in cases:
            with self.subTest(message=message):
                self.assertEqual(error_of(data), message)
        self.assertEqual(error_of(good), "")
        code, out, err = run([sample("missing.json")])
        self.assertEqual((code, out, err), (2, "", "error: " + sample("missing.json") + ": cannot read input" + chr(10)))
        code, out, err = run([sample("bad_version.json")])
        self.assertEqual((code, out, err), (2, "", "error: " + sample("bad_version.json") + ": specVersion must be 1.7 (only 1.7 is supported)" + chr(10)))
        self.assertEqual(run(["-"], b"{bad"), [2, "", "error: -: the file is not valid JSON with unique keys" + chr(10)])
        self.assertEqual(run(["-"], b'{"bomFormat": "CycloneDX", "specVersion": "1.7", "extra": 1e9999999999999999999}'),
                         [2, "", "error: -: the file is not valid JSON with unique keys" + chr(10)])
        for args in ([], ["a", "b"], [""], ["--bogus"], ["--"]):
            with self.subTest(args=args):
                self.assertEqual(run(args), [2, "", "error: expected BOM_JSON or -" + chr(10)])
        self.assertEqual(run(["-"], good), [0, "errors: 0, warnings: 0, info: 0" + chr(10) + NOTE + chr(10), ""])

    def test_samples_and_output(self) -> None:
        self.assertEqual(run([sample("clean.json")]), [0, "errors: 0, warnings: 0, info: 0" + chr(10) + NOTE + chr(10), ""])
        code, out, err = run([sample("defects.json")])
        self.assertEqual((code, err), (1, ""))
        lines = out.split(chr(10))
        self.assertEqual(lines[0], "components[1].bom-ref: bom-ref-unique: error: duplicates the bom-ref at components[0].bom-ref")
        self.assertIn("components[0].modelCard: model-card: error: modelCard must not be specified for other component types", lines)
        self.assertIn("components[2]: model-card: warning: a machine-learning-model component should have a modelCard", lines)
        self.assertIn("components[1].hashes[0].content: hash-length: error: alg SHA-256 needs 64 hex characters but the value has 32", lines)
        self.assertIn("dependencies[0].dependsOn[2]: dependency-ref: info: BOM-Link skipped", lines)
        self.assertEqual(lines[-3], "errors: 9, warnings: 2, info: 1")
        self.assertEqual(lines[-2], NOTE)
        self.assertEqual(len(lines), 15)
        self.assertTrue(all(32 <= ord(ch) < 127 for ch in out.replace(chr(10), "")))
        warn_only = bom(components=[lib("a", "urn:cdx:made-up/1")])
        self.assertEqual(run(["-"], json.dumps(warn_only).encode("utf-8"))[0], 1)


if __name__ == "__main__":
    unittest.main()
