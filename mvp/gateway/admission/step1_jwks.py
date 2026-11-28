"""
Step 1 (v1.1 §6.1): Access Token / JWKS Validation.
Verify the JWT access token signature against the issuer's published JWKS.
Supports classical (RS256, ES256) and post-quantum (ML-DSA-65, ML-DSA-87) algorithms.
"""
import base64
import json
from typing import Any

import jwt
from jwt.algorithms import RSAAlgorithm, ECAlgorithm
from fastapi import HTTPException

PQC_ALGORITHMS = {"ML-DSA-65", "ML-DSA-87"}


def _verify_pqc_token(token: str, matching_key: dict) -> dict:
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("malformed JWT")
    header_b64, payload_b64, sig_b64 = parts
    message = f"{header_b64}.{payload_b64}".encode()
    padding = lambda s: s + "=" * (4 - len(s) % 4) if len(s) % 4 else s
    signature = base64.urlsafe_b64decode(padding(sig_b64))
    pub_bytes = base64.urlsafe_b64decode(padding(matching_key["pub"]))
    alg = matching_key.get("alg", "ML-DSA-65")
    try:
        from oqs import Signature
        _alg_map = {"ML-DSA-65": "Dilithium3", "ML-DSA-87": "Dilithium5"}
        sig = Signature(_alg_map[alg])
        if not sig.verify(message, signature, pub_bytes):
            raise ValueError("PQC signature verification failed")
    except ImportError:
        raise RuntimeError(f"{alg} verification requires liboqs-python")
    claims_json = base64.urlsafe_b64decode(padding(payload_b64))
    return json.loads(claims_json)


def validate(ctx: dict[str, Any], jwks: dict[str, Any]) -> dict[str, Any]:
    """
    Extract Bearer token from Authorization header, verify signature via JWKS,
    return the decoded claims.
    """
    auth = ctx["request_headers"].get("authorization", "")
    if not auth.lower().startswith("bearer "):
        e = HTTPException(status_code=401, detail="missing_bearer_token")
        e.step = "step1_jwks"
        raise e
    token = auth.split(" ", 1)[1].strip()

    try:
        unverified_header = jwt.get_unverified_header(token)
    except jwt.InvalidTokenError as ex:
        e = HTTPException(status_code=401, detail=f"malformed_token:{ex}")
        e.step = "step1_jwks"
        raise e

    kid = unverified_header.get("kid")
    matching_key = None
    for key in jwks.get("keys", []):
        if key.get("kid") == kid:
            matching_key = key
            break
    if matching_key is None:
        e = HTTPException(
            status_code=401,
            detail=f"unknown_kid:{kid}",
        )
        e.step = "step1_jwks"
        raise e

    alg = matching_key.get("alg", "RS256")
    if alg in PQC_ALGORITHMS:
        try:
            claims = _verify_pqc_token(token, matching_key)
        except Exception as ex:
            e = HTTPException(status_code=401, detail=f"pqc_verification_failed:{ex}")
            e.step = "step1_jwks"
            raise e
        return {"token_claims": claims, "token_kid": kid}
    kty = matching_key.get("kty", "RSA")
    if kty == "EC":
        public_key = ECAlgorithm.from_jwk(matching_key)
    else:
        public_key = RSAAlgorithm.from_jwk(matching_key)
    try:
        claims = jwt.decode(
            token,
            key=public_key,
            algorithms=[alg],
            options={"verify_aud": False, "verify_iss": False},
        )
    except jwt.ExpiredSignatureError:
        e = HTTPException(status_code=401, detail="token_expired")
        e.step = "step1_jwks"
        raise e
    except jwt.InvalidTokenError as ex:
        e = HTTPException(status_code=401, detail=f"invalid_signature:{ex}")
        e.step = "step1_jwks"
        raise e

    return {"token_claims": claims, "token_kid": kid}
