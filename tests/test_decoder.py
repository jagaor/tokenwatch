import pytest
import jwt as pyjwt
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization

from src.decoder import decode_token, decode_header
from src.models import TokenHeader, TokenPayload


@pytest.fixture(scope="module")
def rsa_private_key():
    """Genera una clave RSA de 512 bits solo para tests (no usar en producción)."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=512)
    return key


@pytest.fixture(scope="module")
def rsa_public_pem(rsa_private_key):
    return rsa_private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


@pytest.fixture(scope="module")
def sample_token_rs256(rsa_private_key):
    """Token JWT de ejemplo firmado con RS256."""
    payload = {
        "sub": "user-123",
        "iss": "https://test.example.com",
        "aud": "test-api",
        "exp": 9999999999,
        "iat": 1700000000,
        "jti": "abc-123",
    }
    return pyjwt.encode(payload, rsa_private_key, algorithm="RS256")


def test_decode_token_returns_header_and_payload(sample_token_rs256):
    header, payload = decode_token(sample_token_rs256)
    assert isinstance(header, TokenHeader)
    assert isinstance(payload, TokenPayload)
    assert header.alg == "RS256"
    assert payload.sub == "user-123"


def test_decode_token_malformed_raises_value_error():
    with pytest.raises(ValueError):
        decode_token("not.a.token")


def test_decode_token_none_alg():
    token = pyjwt.encode({"sub": "x"}, key=None, algorithm="none")
    header, payload = decode_token(token)
    assert header.alg == "none"
    assert payload.sub == "x"


def test_decode_header_only(sample_token_rs256):
    header = decode_header(sample_token_rs256)
    assert isinstance(header, TokenHeader)
    assert header.alg == "RS256"
