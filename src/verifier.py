import httpx
import jwt
from jwt.algorithms import RSAAlgorithm, ECAlgorithm
from .models import TokenHeader


class JWKSFetchError(Exception):
    """Error al obtener o parsear el JWKS remoto."""


# Caché en memoria para no re-descargar el JWKS en la misma ejecución
_jwks_cache: dict[str, dict] = {}


def fetch_jwks(url: str, timeout: float = 5.0) -> dict:
    """Descarga el JWKS desde la URL indicada y devuelve el JSON parseado.

    Lanza JWKSFetchError si la petición falla, el status no es 200 o el
    cuerpo no es JSON válido.
    """
    if url in _jwks_cache:
        return _jwks_cache[url]

    try:
        response = httpx.get(url, timeout=timeout)
    except httpx.HTTPError as exc:
        raise JWKSFetchError(f"No se pudo conectar con {url}: {exc}") from exc

    if response.status_code != 200:
        raise JWKSFetchError(
            f"El servidor JWKS respondió con status {response.status_code}"
        )

    try:
        jwks = response.json()
    except (ValueError, TypeError) as exc:
        raise JWKSFetchError(f"Respuesta JWKS no es JSON válido: {exc}") from exc

    if not isinstance(jwks, dict) or "keys" not in jwks:
        raise JWKSFetchError("El JWKS no contiene el campo 'keys'")

    _jwks_cache[url] = jwks
    return jwks


def find_key(jwks: dict, kid: str | None) -> dict:
    """Localiza la clave adecuada dentro del JWKS.

    Si se proporciona kid, se filtra por ese identificador. Si es None,
    se devuelve la primera clave de tipo RSA o EC disponible.
    Lanza JWKSFetchError si no se encuentra ninguna clave válida.
    """
    keys = jwks.get("keys", [])
    if not keys:
        raise JWKSFetchError("El JWKS no contiene claves")

    if kid is not None:
        for key in keys:
            if key.get("kid") == kid:
                return key
        raise JWKSFetchError(f"No se encontró ninguna clave con kid='{kid}'")

    # Sin kid: usar la primera clave RSA o EC
    for key in keys:
        if key.get("kty") in ("RSA", "EC"):
            return key

    raise JWKSFetchError("No hay claves RSA o EC en el JWKS")


def _build_public_key(jwk: dict):
    """Construye la clave pública a partir del JWK usando PyJWT."""
    kty = jwk.get("kty")
    if kty == "RSA":
        return RSAAlgorithm.from_jwk(jwk)
    if kty == "EC":
        return ECAlgorithm.from_jwk(jwk)
    raise JWKSFetchError(f"Tipo de clave no soportado: {kty}")


def verify_signature(token: str, header: TokenHeader, jwks: dict) -> bool:
    """Verifica la firma del token contra el JWKS proporcionado.

    La caducidad (exp) se ignora aquí porque ya la analiza ClaimsAnalyzer.
    Devuelve True si la firma es válida, False en caso contrario.
    """
    try:
        jwk = find_key(jwks, header.kid)
        public_key = _build_public_key(jwk)
    except JWKSFetchError:
        return False
    except Exception:
        return False

    try:
        jwt.decode(
            token,
            key=public_key,
            algorithms=[header.alg],
            options={"verify_exp": False, "verify_aud": False},
        )
        return True
    except jwt.InvalidTokenError:
        return False
    except Exception:
        return False
