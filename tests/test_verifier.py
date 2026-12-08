import base64
import json

import httpx
import jwt
import pytest
import respx
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization

from src.verifier import JWKSFetchError, fetch_jwks, verify_signature, find_key_by_kid


@pytest.fixture
def rsa_key_pair():
    """Genera un par de claves RSA 2048 y devuelve (private_key, jwks_dict)."""
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )
    public_numbers = private_key.public_key().public_numbers()

    def to_base64url_uint(val: int) -> str:
        raw = val.to_bytes((val.bit_length() + 7) // 8, byteorder="big")
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    jwks_dict = {
        "keys": [
            {
                "kty": "RSA",
                "use": "sig",
                "alg": "RS256",
                "kid": "test-key-1",
                "n": to_base64url_uint(public_numbers.n),
                "e": to_base64url_uint(public_numbers.e),
            }
        ]
    }
    return private_key, jwks_dict


@pytest.fixture
def signed_token(rsa_key_pair):
    """Genera un JWT firmado con RS256 usando la clave privada del fixture."""
    private_key, _ = rsa_key_pair
    payload = {"sub": "1234567890", "name": "Test User", "iat": 1516239022}
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    token = jwt.encode(payload, pem, algorithm="RS256", headers={"kid": "test-key-1"})
    return token


@respx.mock
def test_fetch_jwks_success(rsa_key_pair):
    """Verifica que fetch_jwks devuelve el diccionario JWKS correctamente."""
    _, jwks_dict = rsa_key_pair
    url = "https://example.com/.well-known/jwks.json"
    respx.get(url).mock(return_value=httpx.Response(200, json=jwks_dict))

    result = fetch_jwks(url)
    assert isinstance(result, dict)
    assert "keys" in result
    assert result["keys"][0]["kid"] == "test-key-1"


@respx.mock
def test_fetch_jwks_error_raises():
    """Verifica que un error HTTP 500 lanza JWKSFetchError."""
    url = "https://example.com/.well-known/jwks.json"
    respx.get(url).mock(return_value=httpx.Response(500))

    with pytest.raises(JWKSFetchError):
        fetch_jwks(url)


def test_verify_signature_valid(rsa_key_pair, signed_token):
    """Verifica que un token firmado correctamente devuelve True."""
    _, jwks_dict = rsa_key_pair
    assert verify_signature(signed_token, jwks_dict) is True


def test_verify_signature_invalid(rsa_key_pair, signed_token):
    """Verifica que un token manipulado devuelve False."""
    _, jwks_dict = rsa_key_pair
    tampered = signed_token + "x"
    result = verify_signature(tampered, jwks_dict)
    assert result is False


def test_find_key_by_kid(rsa_key_pair):
    """Verifica que find_key_by_kid filtra correctamente por kid."""
    _, jwks_dict = rsa_key_pair
    key = find_key_by_kid(jwks_dict, "test-key-1")
    assert key is not None
    assert key["kid"] == "test-key-1"

    missing = find_key_by_kid(jwks_dict, "non-existent")
    assert missing is None
