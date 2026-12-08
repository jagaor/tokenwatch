import base64
import json
from .models import TokenHeader, TokenPayload


def _b64url_decode(segmento: str) -> bytes:
    """Decodifica base64url añadiendo el padding necesario."""
    padding = "=" * ((4 - len(segmento) % 4) % 4)
    try:
        return base64.urlsafe_b64decode(segmento + padding)
    except Exception as exc:
        raise ValueError(f"Segmento base64url inválido: {exc}") from exc


def _parsear_json(data: bytes, nombre: str) -> dict:
    """Parsea bytes JSON y devuelve un diccionario."""
    try:
        return json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"El {nombre} no contiene JSON válido: {exc}") from exc


def _limpiar_token(token: str) -> str:
    """Elimina espacios en blanco y saltos de línea del token."""
    return "".join(token.split())


def decode_token(token: str) -> tuple[TokenHeader, TokenPayload, str]:
    """Decodifica un JWT sin verificar la firma.

    Devuelve una tupla (header, payload, firma_raw_base64url).
    Lanza ValueError si el token no tiene exactamente tres partes o si
    alguna de ellas no es base64url/JSON válido.
    """
    token_limpio = _limpiar_token(token)
    if not token_limpio:
        raise ValueError("El token está vacío")

    partes = token_limpio.split(".")
    if len(partes) != 3:
        raise ValueError(
            f"Un JWT debe tener 3 partes separadas por puntos; se encontraron {len(partes)}"
        )

    header_b64, payload_b64, firma_b64 = partes

    header_dict = _parsear_json(_b64url_decode(header_b64), "header")
    payload_dict = _parsear_json(_b64url_decode(payload_b64), "payload")

    try:
        header = TokenHeader(**header_dict)
        payload = TokenPayload(**payload_dict)
    except Exception as exc:
        raise ValueError(f"El token no cumple el esquema esperado: {exc}") from exc

    return header, payload, firma_b64


def decode_header_only(token: str) -> TokenHeader:
    """Decodifica únicamente el header del JWT para inspección rápida."""
    token_limpio = _limpiar_token(token)
    if not token_limpio:
        raise ValueError("El token está vacío")

    partes = token_limpio.split(".")
    if len(partes) < 1 or not partes[0]:
        raise ValueError("No se pudo extraer el header del token")

    header_dict = _parsear_json(_b64url_decode(partes[0]), "header")
    try:
        return TokenHeader(**header_dict)
    except Exception as exc:
        raise ValueError(f"El header no cumple el esquema esperado: {exc}") from exc
