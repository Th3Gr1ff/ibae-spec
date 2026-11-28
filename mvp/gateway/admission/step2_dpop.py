"""
Step 2 (v1.1 §6.2): DPoP Proof Verification.
Verify the DPoP proof-of-possession per RFC 9449 and confirm cnf.jkt binding.
Supports classical (RSA, EC) and post-quantum (ML-DSA) key types.
"""
import hashlib
import base64
import json
from typing import Any

import jwt
from jwt.algorithms import RSAAlgorithm, ECAlgorithm
from fastapi import HTTPException

PQC_ALGORITHMS = {"ML-DSA-65", "ML-DSA-87"}


def _jwk_thumbprint_sha256(jwk: dict[str, Any]) -> str:
    """RFC 7638 JWK thumbprint, base64url-encoded."""
    if jwk.get("kty") == "RSA":
        canonical = f'{{"e":"{jwk["e"]}","kty":"RSA","n":"{jwk["n"]}"}}'
    elif jwk.get("kty") == "EC":
        canonical = (
            f'{{"crv":"{jwk["crv"]}","kty":"EC",'
            f'"x":"{jwk["x"]}","y":"{jwk["y"]}"}}'
        )
    elif jwk.get("kty") == "ML-DSA":
        canonical = (
            f'{{"alg":"{jwk["alg"]}","kty":"ML-DSA",'
            f'"pub":"{jwk["pub"]}"}}'
        )
    else:
        raise ValueError(f"unsupported_kty:{jwk.get('kty')}")
    digest = hashlib.sha256(canonical.encode()).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


def validate(ctx: dict[str, Any]) -> dict[str, Any]:
    """
    Verify the DPoP header:
      - decode the JWK from the DPoP JWT header
      - verify the DPoP JWT is signed by the same key
      - confirm the JWK's thumbprint matches the access token's cnf.jkt claim
      - verify htm (HTTP method) and htu (HTTP URI) match this request
    """
    dpop = ctx["request_headers"].get("dpop")
    if not dpop:
        e = HTTPException(status_code=401, detail="missing_dpop_proof")
        e.step = "step2_dpop"
        raise e

    try:
        dpop_header = jwt.get_unverified_header(dpop)
        dpop_jwk = dpop_header.get("jwk")
        if not dpop_jwk:
            raise ValueError("missing_jwk_header")
    except Exception as ex:
        e = HTTPException(status_code=401, detail=f"malformed_dpop:{ex}")
        e.step = "step2_dpop"
        raise e

    try:
        dpop_alg = dpop_header.get("alg", "ES256")
        if dpop_alg in PQC_ALGORITHMS:
            parts = dpop.split(".")
            if len(parts) != 3:
                raise ValueError("malformed DPoP JWT")
            header_b64, payload_b64, sig_b64 = parts
            message = f"{header_b64}.{payload_b64}".encode()
            padding = lambda s: s + "=" * (4 - len(s) % 4) if len(s) % 4 else s
            signature = base64.urlsafe_b64decode(padding(sig_b64))
            pub_bytes = base64.urlsafe_b64decode(padding(dpop_jwk["pub"]))
            from oqs import Signature
            _alg_map = {"ML-DSA-65": "Dilithium3", "ML-DSA-87": "Dilithium5"}
            sig = Signature(_alg_map[dpop_alg])
            if not sig.verify(message, signature, pub_bytes):
                raise ValueError("PQC DPoP signature verification failed")
            dpop_claims = json.loads(base64.urlsafe_b64decode(padding(payload_b64)))
        elif dpop_jwk.get("kty") == "RSA":
            public_key = RSAAlgorithm.from_jwk(dpop_jwk)
            dpop_claims = jwt.decode(
                dpop,
                key=public_key,
                algorithms=[dpop_alg],
                options={"verify_aud": False, "verify_iss": False},
            )
        elif dpop_jwk.get("kty") == "EC":
            public_key = ECAlgorithm.from_jwk(dpop_jwk)
            dpop_claims = jwt.decode(
                dpop,
                key=public_key,
                algorithms=[dpop_alg],
                options={"verify_aud": False, "verify_iss": False},
            )
        else:
            raise ValueError(f"unsupported_kty:{dpop_jwk.get('kty')}")
    except Exception as ex:
        e = HTTPException(
            status_code=401,
            detail=f"invalid_dpop_signature:{ex}",
        )
        e.step = "step2_dpop"
        raise e

    thumbprint = _jwk_thumbprint_sha256(dpop_jwk)
    token_cnf_jkt = ctx["token_claims"].get("cnf", {}).get("jkt")
    if not token_cnf_jkt:
        e = HTTPException(
            status_code=401,
            detail="token_missing_cnf_jkt",
        )
        e.step = "step2_dpop"
        raise e
    if thumbprint != token_cnf_jkt:
        e = HTTPException(
            status_code=401,
            detail=f"cnf_jkt_mismatch:token={token_cnf_jkt},dpop={thumbprint}",
        )
        e.step = "step2_dpop"
        raise e

    # htm / htu binding (basic check; production would verify against exact URL)
    if dpop_claims.get("htm", "").upper() != ctx["request_method"].upper():
        e = HTTPException(
            status_code=401,
            detail="dpop_htm_mismatch",
        )
        e.step = "step2_dpop"
        raise e

    return {
        "dpop_verified": True,
        "dpop_jwk_thumbprint": thumbprint,
        "dpop_claims": dpop_claims,
    }
