"""Verify the signed Sio OTA manifest and its matching ESP-IDF application."""
import argparse
import hashlib
import json
import re
import struct
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

ROOT = Path(__file__).resolve().parent


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def version_tuple(version):
    parts = version.split(".")
    require(len(parts) == 3 and all(re.fullmatch(r"0|[1-9][0-9]{0,4}", p) and int(p) <= 65535
                                    for p in parts), "Invalid release version")
    return tuple(map(int, parts))


def fields(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "Duplicate manifest fields")
    return obj


def verify(path):
    raw = path.read_bytes()
    require(0 < len(raw) <= 1023, "Manifest too large or empty")
    m = json.loads(raw, object_pairs_hook=fields)
    require(set(m) == {"device", "version", "size", "sha256", "signature"}, "Unexpected fields")
    require(m["device"] == "sio-esp32s3", "Wrong model")
    version_tuple(m["version"])
    require(type(m["size"]) is int and 320 <= m["size"] <= 5 * 1024 * 1024, "Size out of bounds")
    require(re.fullmatch("[0-9a-f]{64}", m["sha256"]), "Invalid SHA-256")
    require(re.fullmatch("[0-9a-f]{128}", m["signature"]), "Invalid signature format")
    payload = "{device}\n{version}\n{size}\n{sha256}\n".format(**m).encode()
    sig = m["signature"]
    der = utils.encode_dss_signature(int(sig[:64], 16), int(sig[64:], 16))
    key = serialization.load_pem_public_key((ROOT / "ota-public.pem").read_bytes())
    require(isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1),
            "Expected a P-256 release key")
    key.verify(der, payload, ec.ECDSA(hashes.SHA256()))

    image = (ROOT / "firmware" / (m["version"] + ".bin")).read_bytes()
    require(len(image) == m["size"] and hashlib.sha256(image).hexdigest() == m["sha256"],
            "Firmware does not match the signed manifest")
    # 24-byte ESP-IDF image header, 8-byte segment header, esp_app_desc_t.
    require(image[0] == 0xE9 and struct.unpack_from("<H", image, 12)[0] == 9, "Expected ESP32-S3")
    require(struct.unpack_from("<I", image, 32)[0] == 0xABCD5432, "Not an ESP-IDF application")
    require(image[80:112].split(b"\0")[0] == b"thermostat_sender", "Wrong application")
    require(image[48:80].split(b"\0")[0] == m["version"].encode(), "Image version mismatch")
    require(image[23] == 1 and hashlib.sha256(image[:-32]).digest() == image[-32:],
            "Missing or invalid ESP-IDF image digest")
    return m


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--previous", type=Path, help="Previously published stable manifest")
    args = parser.parse_args()
    current = verify(ROOT / "version.json")
    if args.previous:
        prev = verify(args.previous)
        require(current == prev or version_tuple(current["version"]) > version_tuple(prev["version"]),
                "Version replacement or downgrade refused")
    print(current["version"])
