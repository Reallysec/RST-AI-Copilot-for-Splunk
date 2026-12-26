# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Signature check for what the app downloads: the release manifest.

Wire format: ``base64(json) "." base64(RSA-PSS / SHA-256 over the first part)``.
License tokens use the same format but another key; ``ee/`` verifies those with
its own code, so online update works in the open-source build too.
"""
from __future__ import annotations

import base64
import json
import logging

logger = logging.getLogger(__name__)

# Public half of the key that signs update-manifest.token (scripts/sign_release.sh).
# A constant, not app.conf: that file is editable over REST. Not the license key.
RELEASE_PUBLIC_KEYS = (b"""-----BEGIN PUBLIC KEY-----
MIIBojANBgkqhkiG9w0BAQEFAAOCAY8AMIIBigKCAYEAo3UCWL9NK4jjOk47UnTH
/C+hSswBaJ+2AH5Hc3q4G7fbSY9eJkuWA1Af4TxUCN0Hpgi2ceHGdSbZOXw6TuSp
/Iblb9x9twP5EsBVMQbkerwVymER5IOQUa5YW7CCN8Na4kkicWR56m2EW5wz6VRT
hW+KC8Axxn6j6W7kEu/hVC6InNmo5qPnT2GbI43KyWMEXGKTP7shqa0HEgRG2Mm4
gEKz8V3wck/wSC8YUmVRGx181SYCa7zbZkxaDSzX3qpSdlMr0IL79GWaSNWul0sD
px3KhGxNbZlWnO9lhTFC/wzKBdfV5BxBGZFVmuRMW/ZlXkuElcBU5geP0TTxZpMM
t9TiFUfHecX8/NF7iNJjmVUGD29Iu1wCwrmSminZv/kIF5JOp7GAIcPIhwx6DnE0
P5cbcylWvAmN/fsyKAwZUtSVpMKSvmjVqSoaNmLpo5lTv2Xqi7TtfGQ+FGszU42w
HwYTL2d7czvptut+7BqbarDxZtNnACQycru7G9YsW0b9AgMBAAE=
-----END PUBLIC KEY-----
""",)


class SignedTokenError(Exception):
    """The token is malformed, or no trusted key signed it."""


def verify_token(token: str, public_pems) -> dict:
    """The decoded payload, once any one of the keys verifies the signature."""
    # Lazy: the update job starts (and reports a coded error) without it.
    from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    payload_b64, dot, sig_b64 = (token or "").strip().partition(".")
    if not dot or "." in sig_b64:
        raise SignedTokenError("token must be 'base64.base64'")
    try:
        message = payload_b64.encode("ascii")
        sig = base64.b64decode(sig_b64)
    except ValueError as e:
        raise SignedTokenError(f"token is not base64: {e}") from e
    for pem in public_pems:
        # One bad key in a rotation list must not block the others.
        try:
            key = serialization.load_pem_public_key(pem)
        except (ValueError, UnsupportedAlgorithm):
            key = None
        if not isinstance(key, rsa.RSAPublicKey):
            logger.warning("skipping unusable public key")
            continue
        try:
            # AUTO: signers differ in salt length.
            key.verify(sig, message,
                       padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.AUTO),
                       hashes.SHA256())
        except InvalidSignature:
            continue
        try:
            payload = json.loads(base64.b64decode(payload_b64))
        except ValueError as e:
            raise SignedTokenError(f"payload is not valid JSON: {e}") from e
        if not isinstance(payload, dict):
            raise SignedTokenError("payload is not a JSON object")
        return payload
    raise SignedTokenError("RSA-PSS signature verification failed")
