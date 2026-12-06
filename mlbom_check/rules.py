"""Fixed values for the CycloneDX 1.7 consistency check (names from schema/bom-1.7.schema.json, Apache-2.0)."""
from typing import Dict

MAX_BYTES = 1000000
MAX_DEPTH = 50
SPEC_VERSION = "1.7"
BOM_FORMAT = "CycloneDX"
BOM_LINK = "urn:cdx:"
MODEL_TYPE = "machine-learning-model"
HEX_DIGITS = "0123456789abcdefABCDEF"

# The 14 values of the schema's hash-alg enum. The number is the hex length of a value, or 0 when the
# algorithm name does not fix it (BLAKE3).
HASH_LENGTHS: Dict[str, int] = {
    "MD5": 32,
    "SHA-1": 40,
    "SHA-256": 64,
    "SHA-384": 96,
    "SHA-512": 128,
    "SHA3-256": 64,
    "SHA3-384": 96,
    "SHA3-512": 128,
    "BLAKE2b-256": 64,
    "BLAKE2b-384": 96,
    "BLAKE2b-512": 128,
    "BLAKE3": 0,
    "Streebog-256": 64,
    "Streebog-512": 128,
}


def is_hex(value: str) -> bool:
    return value != "" and all(ch in HEX_DIGITS for ch in value)
