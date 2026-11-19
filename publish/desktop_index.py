"""Signs and checks the desktop agent's release index, as the app checks it.

The app (faden-agent-desktop, Faden.Desktop.Core's FeedSignature; desktop-agent/34 PD10, PD14) trusts
releases.<channel>-<runtime>.json only beside a .sig whose statement a key built into it signed:

    .sig       {"key_id": "...", "algorithm": "ES256", "statement": "<base64>", "signature": "<base64>"}
    statement  {"schema": 1, "product": "fadenstack-desktop", "index": "releases.preview-win-x64.json",
                "sha256": "<hex>", "generated_at": "2026-11-10T21:00:00Z", "expires": "2026-11-24T21:00:00Z"}

ES256 is ECDSA over P-256 with SHA-256, the signature in its fixed 64-byte form (r || s). A statement is valid 14 days,
so the app list job signs every published index anew each day (TUF's protection against a freeze).

    python publish/desktop_index.py sign --key-file KEY INDEX...      writes INDEX.sig beside each, valid 14 days
    python publish/desktop_index.py verify [--allow-expired] INDEX...  checks each against the app's keys

KEY is the private key as tools/release/feed-sign.cs keygen writes it: PKCS#8, base64, one line. It must be one of the
keys the app trusts (TRUSTED below), or nothing is signed: an index signed with another key is one no copy would take.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature

ALGORITHM = "ES256"
PRODUCT = "fadenstack-desktop"
SCHEMA = 1
VALID_FOR = timedelta(days=14)
MAX_SIGNATURE_BYTES = 4096

#: The keys the app trusts (Faden.Desktop.Core's TrustedFeedKeys.Release): key id to the P-256 public key, base64
#: SubjectPublicKeyInfo. Change them only together with a desktop release that ships the new key.
TRUSTED: dict[str, str] = {
    "fadenstack-desktop-2026-11": "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE6oDgwo/afJ28CHAr2UX7xwFt6nN07ufNL0AnOVspI6EEDWmE2NA3I15O0N3vY8YJl9ZzMB2tuJ2tpQuzOh8lfA==",
    "fadenstack-desktop-backup-2026-11": "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEUH7TrhPJr+q7HLksqNpfMny/3prEWjh9eMxPY+73ZImpzjHHWXZz7xKpFohCm2I7Yu9ViV/+qngt8buTFew/XA==",
}

_STAMP = "%Y-%m-%dT%H:%M:%SZ"


class IndexProblem(Exception):
    """An index that cannot be signed, or a signature the app would refuse."""


def _stamp(when: datetime) -> str:
    return when.astimezone(UTC).strftime(_STAMP)


def _public_key_text(key: ec.EllipticCurvePublicKey) -> str:
    return base64.b64encode(
        key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    ).decode()


def load_private_key(text: str) -> ec.EllipticCurvePrivateKey:
    """A P-256 private key as feed-sign.cs keygen writes it (PKCS#8, base64)."""
    try:
        key = serialization.load_der_private_key(base64.b64decode(text.strip(), validate=True), password=None)
    except (ValueError, binascii.Error) as exc:
        raise IndexProblem("the key is not a base64 PKCS#8 private key") from exc
    if not isinstance(key, ec.EllipticCurvePrivateKey) or key.curve.name != "secp256r1":
        raise IndexProblem("the key is not a P-256 key")
    return key


def key_id_of(key: ec.EllipticCurvePrivateKey, trusted: dict[str, str]) -> str:
    """The id the app knows this key by; refused when the app does not trust it."""
    public = _public_key_text(key.public_key())
    found = next((kid for kid, pub in trusted.items() if pub == public), None)
    if found is None:
        raise IndexProblem(f"this key is not one the app trusts (TrustedFeedKeys.Release); its public key: {public}")
    return found


def sign(index: bytes, index_name: str, key: ec.EllipticCurvePrivateKey, key_id: str, now: datetime,
         valid_for: timedelta = VALID_FOR) -> bytes:
    """The .sig for *index*, as FeedSignature.Sign writes it."""
    made = now.astimezone(UTC).replace(microsecond=0)
    statement = json.dumps(
        {
            "schema": SCHEMA,
            "product": PRODUCT,
            "index": index_name,
            "sha256": hashlib.sha256(index).hexdigest(),
            "generated_at": _stamp(made),
            "expires": _stamp(made + valid_for),
        },
        separators=(",", ":"),
    ).encode()
    r, s = decode_dss_signature(key.sign(statement, ec.ECDSA(hashes.SHA256())))
    signature = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return json.dumps(
        {
            "key_id": key_id,
            "algorithm": ALGORITHM,
            "statement": base64.b64encode(statement).decode(),
            "signature": base64.b64encode(signature).decode(),
        },
        separators=(",", ":"),
    ).encode()


def _time(text: object) -> datetime | None:
    if not isinstance(text, str):
        return None
    try:
        return datetime.strptime(text, _STAMP).replace(tzinfo=UTC)
    except ValueError:
        return None


def verify(index: bytes, signature_file: bytes, index_name: str, now: datetime, trusted: dict[str, str] = TRUSTED,
           *, allow_expired: bool = False) -> tuple[str, datetime]:
    """Checks *signature_file* against *index* as FeedSignature.Verify does; returns the key id and the expiry.

    With *allow_expired* a statement past its expiry still counts (the check of a prerelease signed days ago).
    """
    if not signature_file:
        raise IndexProblem("not signed")
    if len(signature_file) > MAX_SIGNATURE_BYTES:
        raise IndexProblem("the signature file is too large")
    try:
        envelope = json.loads(signature_file)
    except (ValueError, UnicodeDecodeError) as exc:
        raise IndexProblem("the signature file is not JSON") from exc
    if not isinstance(envelope, dict) or set(envelope) != {"key_id", "algorithm", "statement", "signature"} \
            or not all(isinstance(v, str) for v in envelope.values()):
        raise IndexProblem("the signature file has other fields than key_id, algorithm, statement, signature")
    if envelope["algorithm"] != ALGORITHM:
        raise IndexProblem(f"the algorithm is not {ALGORITHM}")
    public = trusted.get(envelope["key_id"])
    if public is None:
        raise IndexProblem(f"signed with a key the app does not trust: {envelope['key_id']}")
    try:
        statement = base64.b64decode(envelope["statement"], validate=True)
        raw = base64.b64decode(envelope["signature"], validate=True)
    except binascii.Error as exc:
        raise IndexProblem("the statement or the signature is not base64") from exc
    if len(raw) != 64 or not statement:
        raise IndexProblem("the signature is not 64 bytes, or the statement is empty")
    key = serialization.load_der_public_key(base64.b64decode(public))
    if not isinstance(key, ec.EllipticCurvePublicKey):
        raise IndexProblem(f"the trusted key {envelope['key_id']} is not a P-256 key")
    try:
        key.verify(encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big")), statement,
                   ec.ECDSA(hashes.SHA256()))
    except InvalidSignature as exc:
        raise IndexProblem("the signature does not match the statement") from exc
    try:
        body = json.loads(statement)
    except (ValueError, UnicodeDecodeError) as exc:
        raise IndexProblem("the statement is not JSON") from exc
    if not isinstance(body, dict) or set(body) != {"schema", "product", "index", "sha256", "generated_at", "expires"}:
        raise IndexProblem("the statement does not have exactly its six fields")
    if body["schema"] != SCHEMA or isinstance(body["schema"], bool) or body["product"] != PRODUCT:
        raise IndexProblem("the statement is not about a desktop index")
    if body["index"] != index_name:
        raise IndexProblem(f"the statement names another index: {body['index']}")
    if body["sha256"] != hashlib.sha256(index).hexdigest():
        raise IndexProblem("the index is not the one that was signed")
    made, expires = _time(body["generated_at"]), _time(body["expires"])
    if made is None or expires is None or expires <= made:
        raise IndexProblem("the statement's times are not valid")
    if now >= expires and not allow_expired:
        raise IndexProblem(f"the statement expired at {_stamp(expires)}")
    return envelope["key_id"], expires


def _main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    p_sign = sub.add_parser("sign", help="write INDEX.sig beside each index, valid 14 days")
    p_sign.add_argument("--key-file", type=Path, required=True)
    p_sign.add_argument("indexes", nargs="+", type=Path)
    p_verify = sub.add_parser("verify", help="check each index against its .sig with the app's keys")
    p_verify.add_argument("--allow-expired", action="store_true")
    p_verify.add_argument("indexes", nargs="+", type=Path)
    args = parser.parse_args(argv)
    now = datetime.now(UTC)
    try:
        if args.command == "sign":
            key = load_private_key(args.key_file.read_text(encoding="ascii"))
            key_id = key_id_of(key, TRUSTED)
            for index in args.indexes:
                data = index.read_bytes()
                sig = sign(data, index.name, key, key_id, now)
                verify(data, sig, index.name, now)
                Path(f"{index}.sig").write_bytes(sig)
                print(f"{index}.sig: signed with {key_id} until {_stamp(now + VALID_FOR)}")
        else:
            for index in args.indexes:
                sig_path = Path(f"{index}.sig")
                key_id, expires = verify(index.read_bytes(), sig_path.read_bytes() if sig_path.exists() else b"",
                                         index.name, now, allow_expired=args.allow_expired)
                print(f"{index}: signed with {key_id}, valid until {_stamp(expires)}")
    except (IndexProblem, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:]))
