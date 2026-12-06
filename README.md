# mlbom-check

Checks CycloneDX machine learning bills of materials for internal consistency.

[![Checks](https://github.com/bde-labs/mlbom-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/mlbom-check/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Dependencies](https://img.shields.io/badge/dependencies-zero-green) ![License](https://img.shields.io/badge/license-MIT-blue)

## Quickstart

Run these commands from a clone of this repository to use its sample:

```sh
uvx --from git+https://github.com/bde-labs/mlbom-check mlbom-check samples/clean.json
pipx install git+https://github.com/bde-labs/mlbom-check
mlbom-check samples/clean.json
python3 -B -m mlbom_check samples/clean.json
```

Example output includes:

```text
errors: 0, warnings: 0, info: 0
```

This is an offline checker for one CycloneDX 1.7 bill of materials saved as JSON (an inventory that can list AI models as parts). It catches mistakes that the format's own JSON schema lets through: two parts with the same `bom-ref`, a `modelCard` on something that is not a model, a dependency that points at a `bom-ref` that does not exist, and a checksum whose length does not fit its algorithm. It does not replace schema validation, never downloads anything, writes no file and does not import a JSON schema library. The sample BOMs are invented: made-up component and model names, no real package URL, model, hash or company.

The rules follow the descriptions in `schema/bom-1.7.schema.json` of the CycloneDX specification repository (Apache-2.0): the `bom-ref` text (a value SHOULD not start with `urn:cdx:`), the `modelCard` text (must not be specified for other component types), the `dependency` definition and the `hash-alg` list. The schema's `hash-content` pattern accepts 32, 40, 64, 96 or 128 hex characters whatever `alg` says; the hash rule here is stricter.

## Use

    python3 -B -m mlbom_check BOM_JSON
    python3 -B -m mlbom_check -
    bash check

The argument is a file path, or `-` for standard input.

Output is one line per finding, `PATH: RULE: SEVERITY: DETAIL`, where PATH is a JSON path such as `components[1].hashes[0].content`, then `errors: E, warnings: W, info: I` and a fixed note line. Exit 0 when there is no error and no warning (info lines do not count), 1 when there is at least one, 2 for a usage problem or an input that cannot be used: a file that cannot be read, is empty, is over 1,000,000 bytes, is not UTF-8 or not JSON, repeats a key, has NaN, is not a JSON object, has a `bomFormat` other than `CycloneDX` or a `specVersion` other than `1.7` (only 1.7 is supported). The input problem is one stderr line `error: <input>: <reason>` and nothing on stdout. Messages never repeat text from the file.

## Rules

- `bom-ref-unique`: every `bom-ref` in `metadata.component`, `components` (nested components too, also under `metadata.component`), `services` (nested too) and each component's `modelCard.bom-ref` is collected in document order. A value that appears again is an error naming the first path. A `bom-ref` that is not a non-empty string is an error. `bom-link-prefix` is a warning for a value starting with `urn:cdx:`.
- `dependency-ref`: every `dependencies[].ref` and every item of `dependsOn` and `provides` must equal a collected `bom-ref`. A value starting with `urn:cdx:` is a BOM-Link and gets an info line. Anything else that matches nothing is an error.
- `model-card`: a `modelCard` on a component whose `type` is not `machine-learning-model` is an error. A `machine-learning-model` component without a `modelCard` is a warning (the schema text says SHOULD).
- `hash-length`: for each `hashes` entry on a component or service, the hex length of `content` must match `alg`: MD5 32; SHA-1 40; SHA-256, SHA3-256, BLAKE2b-256, Streebog-256 64; SHA-384, SHA3-384, BLAKE2b-384 96; SHA-512, SHA3-512, BLAKE2b-512, Streebog-512 128. BLAKE3 is not length-checked because its name does not fix the length. `hash-malformed` is an error for an `alg` outside the schema's list or a `content` that is not a non-empty string of hex digits.
- `structure`: a part of the document that has the wrong shape for these rules (a list that is not a list, an item that is not an object, a missing `ref`, nesting deeper than 50 levels) is an error and is skipped.

## Open facts and out of scope

Open: whether CycloneDX's own conformance tests already hold these schema-valid-but-wrong cases; the model card wording in 1.5 and 1.6 (the tool is 1.7 only); whether the `bom-ref` uniqueness rule also covers `bom-ref` values inside `vulnerabilities`, `compositions` and `formulation` (this tool scans only components, services and model cards). Out of scope: JSON-schema validation, XML or protobuf input, SPDX, the content of a model card, verifying hashes against real files, vulnerability data.

## Contributing

Report bugs and suggest changes in [issues](https://github.com/bde-labs/mlbom-check/issues). Discuss ideas in [Discussions](https://github.com/bde-labs/mlbom-check/discussions). Run `bash check` before submitting changes.
