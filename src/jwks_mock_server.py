import base64
import json
import threading
import uuid
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa


# Kid fijo para que los tests y demos puedan referenciarlo sin ambigüedad.
MOCK_KID = "mock-key-2024"
MOCK_ISSUER = "https://mock.tokenwatch.local"
MOCK_AUDIENCE = "api://tokenwatch-demo"


def _b64url_uint(value: int) -> str:
    """Codifica un entero como base64url sin padding, formato exigido por JWKS."""
    raw = value.to_bytes((value.bit_length() + 7) // 8, byteorder="big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _generate_rsa_keypair() -> rsa.RSAPrivateKey:
    """Genera un par RSA de 2048 bits en tiempo de arranque."""
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _build_jwks(private_key: rsa.RSAPrivateKey) -> dict[str, Any]:
    """Construye el documento JWKS a partir de la clave pública derivada."""
    public_numbers = private_key.public_key().public_numbers()
    return {
        "keys": [
            {
                "kty": "RSA",
                "use": "sig",
                "alg": "RS256",
                "kid": MOCK_KID,
                "n": _b64url_uint(public_numbers.n),
                "e": _b64url_uint(public_numbers.e),
            }
        ]
    }


def _build_sample_token(private_key: rsa.RSAPrivateKey) -> str:
    """Firma un JWT de ejemplo con claims realistas para demos y tests."""
    now = datetime.now(timezone.utc)
    claims = {
        "iss": MOCK_ISSUER,
        "sub": "demo@example.com",
        "aud": MOCK_AUDIENCE,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(hours=1)).timestamp()),
        "jti": str(uuid.uuid4()),
    }
    return jwt.encode(
        claims,
        private_key,
        algorithm="RS256",
        headers={"kid": MOCK_KID, "typ": "JWT"},
    )


class _MockHandler(BaseHTTPRequestHandler):
    """Handler mínimo que sirve el JWKS y un token de ejemplo."""

    jwks_document: dict[str, Any] = {}
    sample_token: str = ""

    def do_GET(self) -> None:  # noqa: N802 (nombre impuesto por BaseHTTPRequestHandler)
        if self.path == "/.well-known/jwks.json":
            body = json.dumps(self.jwks_document).encode("utf-8")
            self._respond(200, "application/json", body)
        elif self.path == "/token":
            body = self.sample_token.encode("utf-8")
            self._respond(200, "text/plain; charset=utf-8", body)
        else:
            self._respond(404, "text/plain; charset=utf-8", b"not found")

    def _respond(self, status: int, content_type: str, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        # Silenciamos el log por defecto para no ensuciar la salida de la CLI.
        return


def start_mock_server(port: int = 9000) -> tuple[HTTPServer, rsa.RSAPrivateKey]:
    """Arranca el servidor JWKS en un hilo daemon y devuelve (servidor, clave privada).

    La clave privada se devuelve para que los tests puedan verificar firmas
    o generar tokens adicionales sin reiniciar el servidor.
    """
    private_key = _generate_rsa_keypair()
    jwks_document = _build_jwks(private_key)
    sample_token = _build_sample_token(private_key)

    _MockHandler.jwks_document = jwks_document
    _MockHandler.sample_token = sample_token

    server = HTTPServer(("127.0.0.1", port), _MockHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, private_key


def main() -> None:
    """Punto de entrada para ejecutar el mock como script independiente."""
    server, _private_key = start_mock_server()
    host, port = server.server_address
    base_url = f"http://{host}:{port}"
    print(f"JWKS disponible en {base_url}/.well-known/jwks.json")
    print(f"Token de ejemplo en {base_url}/token")
    print(f"Kid publicado: {MOCK_KID}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("Servidor detenido por el usuario.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
