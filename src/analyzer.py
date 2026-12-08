from datetime import datetime, UTC
from typing import Any

from .models import TokenHeader, TokenPayload, Finding, Severity


# Lista de algoritmos considerados débiles o inseguros
ALGORITMOS_DEBILES = {"HS256", "HS384", "HS512", "RS1"}

# Palabras clave que indican posible filtración de datos sensibles
PALABRAS_SENSIBLES = {"password", "secret", "key", "token"}


class HeaderAnalyzer:
    """Analiza la cabecera del token JWT en busca de configuraciones inseguras."""

    def analyze(self, header: TokenHeader) -> list[Finding]:
        findings: list[Finding] = []
        alg = header.alg

        # ALG-001: El algoritmo no debe ser 'none'
        if alg.lower() == "none":
            findings.append(Finding(
                id="ALG-001",
                severity=Severity.CRITICAL,
                message="El algoritmo 'none' está deshabilitado (sin firma).",
                recommendation="Nunca uses 'none' como algoritmo; el token no está firmado."
            ))
        else:
            findings.append(Finding(
                id="ALG-001",
                severity=Severity.INFO,
                message="El algoritmo no es 'none'.",
                recommendation=""
            ))

        # ALG-002: El algoritmo no debe estar en la lista de débiles
        if alg in ALGORITMOS_DEBILES:
            findings.append(Finding(
                id="ALG-002",
                severity=Severity.HIGH,
                message=f"El algoritmo '{alg}' es considerado débil.",
                recommendation="Usa algoritmos asimétricos fuertes como RS256, ES256 o EdDSA."
            ))
        else:
            findings.append(Finding(
                id="ALG-002",
                severity=Severity.INFO,
                message=f"El algoritmo '{alg}' no está en la lista de débiles.",
                recommendation=""
            ))

        # ALG-003: Debe existir el campo 'kid'
        if not header.kid:
            findings.append(Finding(
                id="ALG-003",
                severity=Severity.WARN,
                message="Falta el campo 'kid' en la cabecera.",
                recommendation="Incluye un 'kid' para facilitar la rotación de claves."
            ))
        else:
            findings.append(Finding(
                id="ALG-003",
                severity=Severity.INFO,
                message="El campo 'kid' está presente.",
                recommendation=""
            ))

        # ALG-004: El campo 'typ' debe ser 'JWT'
        if header.typ != "JWT":
            findings.append(Finding(
                id="ALG-004",
                severity=Severity.WARN,
                message=f"El campo 'typ' es '{header.typ}', se esperaba 'JWT'.",
                recommendation="Establece 'typ' a 'JWT' para cumplir con la especificación."
            ))
        else:
            findings.append(Finding(
                id="ALG-004",
                severity=Severity.INFO,
                message="El campo 'typ' es 'JWT'.",
                recommendation=""
            ))

        return findings


class ClaimsAnalyzer:
    """Analiza los claims del payload para detectar problemas de seguridad y buenas prácticas."""

    def analyze(self, payload: TokenPayload) -> list[Finding]:
        findings: list[Finding] = []
        ahora = datetime.now(UTC)

        # EXP-001: 'exp' debe existir y no haber expirado
        if payload.exp is None:
            findings.append(Finding(
                id="EXP-001",
                severity=Severity.HIGH,
                message="El claim 'exp' no está presente.",
                recommendation="Incluye siempre una fecha de expiración ('exp') en el token."
            ))
        elif payload.exp < ahora:
            findings.append(Finding(
                id="EXP-001",
                severity=Severity.CRITICAL,
                message="El token ha expirado.",
                recommendation="Renueva el token; no uses tokens expirados."
            ))
        else:
            findings.append(Finding(
                id="EXP-001",
                severity=Severity.INFO,
                message="El token no ha expirado.",
                recommendation=""
            ))

        # EXP-002: La vida útil (exp - iat) no debe superar 8 horas (28800 segundos)
        if payload.exp is not None and payload.iat is not None:
            vida_util = (payload.exp - payload.iat).total_seconds()
            if vida_util > 28800:
                findings.append(Finding(
                    id="EXP-002",
                    severity=Severity.WARN,
                    message=f"La vida útil del token es de {vida_util:.0f} segundos (> 8 horas).",
                    recommendation="Reduce la vida útil del token a 8 horas o menos."
                ))
            else:
                findings.append(Finding(
                    id="EXP-002",
                    severity=Severity.INFO,
                    message=f"La vida útil del token es de {vida_util:.0f} segundos (<= 8 horas).",
                    recommendation=""
                ))
        else:
            findings.append(Finding(
                id="EXP-002",
                severity=Severity.WARN,
                message="No se puede calcular la vida útil: falta 'exp' o 'iat'.",
                recommendation="Incluye 'iat' y 'exp' para permitir el cálculo de la vida útil."
            ))

        # EXP-003: 'nbf' debe estar presente
        if payload.nbf is None:
            findings.append(Finding(
                id="EXP-003",
                severity=Severity.WARN,
                message="El claim 'nbf' no está presente.",
                recommendation="Incluye 'nbf' para indicar el inicio de validez del token."
            ))
        else:
            findings.append(Finding(
                id="EXP-003",
                severity=Severity.INFO,
                message="El claim 'nbf' está presente.",
                recommendation=""
            ))

        # CLM-001: 'iss' debe estar presente
        if not payload.iss:
            findings.append(Finding(
                id="CLM-001",
                severity=Severity.HIGH,
                message="El claim 'iss' (emisor) no está presente.",
                recommendation="Incluye el emisor ('iss') para validar el origen del token."
            ))
        else:
            findings.append(Finding(
                id="CLM-001",
                severity=Severity.INFO,
                message="El claim 'iss' está presente.",
                recommendation=""
            ))

        # CLM-002: 'sub' debe estar presente
        if not payload.sub:
            findings.append(Finding(
                id="CLM-002",
                severity=Severity.HIGH,
                message="El claim 'sub' (sujeto) no está presente.",
                recommendation="Incluye el sujeto ('sub') para identificar al usuario."
            ))
        else:
            findings.append(Finding(
                id="CLM-002",
                severity=Severity.INFO,
                message="El claim 'sub' está presente.",
                recommendation=""
            ))

        # CLM-003: 'aud' debe estar presente
        if not payload.aud:
            findings.append(Finding(
                id="CLM-003",
                severity=Severity.HIGH,
                message="El claim 'aud' (audiencia) no está presente.",
                recommendation="Incluye la audiencia ('aud') para restringir el uso del token."
            ))
        else:
            findings.append(Finding(
                id="CLM-003",
                severity=Severity.INFO,
                message="El claim 'aud' está presente.",
                recommendation=""
            ))

        # CLM-004: 'jti' debe estar presente (mitigación de replay)
        if not payload.jti:
            findings.append(Finding(
                id="CLM-004",
                severity=Severity.WARN,
                message="El claim 'jti' (identificador único) no está presente.",
                recommendation="Incluye 'jti' para mitigar ataques de replay."
            ))
        else:
            findings.append(Finding(
                id="CLM-004",
                severity=Severity.INFO,
                message="El claim 'jti' está presente.",
                recommendation=""
            ))

        # CLM-005: 'scope' debe estar presente (WARN si falta)
        if not payload.scope:
            findings.append(Finding(
                id="CLM-005",
                severity=Severity.WARN,
                message="El claim 'scope' no está presente.",
                recommendation="Incluye 'scope' para definir los permisos del token."
            ))
        else:
            findings.append(Finding(
                id="CLM-005",
                severity=Severity.INFO,
                message="El claim 'scope' está presente.",
                recommendation=""
            ))

        # CLM-006: 'email_verified' no debe ser False si el campo existe
        if hasattr(payload, "email_verified") and payload.email_verified is False:
            findings.append(Finding(
                id="CLM-006",
                severity=Severity.WARN,
                message="El claim 'email_verified' es False.",
                recommendation="Verifica el correo electrónico antes de emitir el token."
            ))
        elif hasattr(payload, "email_verified"):
            findings.append(Finding(
                id="CLM-006",
                severity=Severity.INFO,
                message="El claim 'email_verified' no es False.",
                recommendation=""
            ))

        return findings


class SecurityLinter:
    """Busca datos sensibles expuestos en los claims del token."""

    def analyze(self, payload: TokenPayload) -> list[Finding]:
        findings: list[Finding] = []
        # Recorremos todos los campos del payload para buscar palabras sensibles
        for campo, valor in payload.model_dump().items():
            if valor is None:
                continue
            texto = str(valor).lower()
            if any(palabra in campo.lower() or palabra in texto for palabra in PALABRAS_SENSIBLES):
                findings.append(Finding(
                    id="SEN-001",
                    severity=Severity.HIGH,
                    message=f"El claim '{campo}' contiene información potencialmente sensible.",
                    recommendation="Evita incluir datos sensibles en el payload; usa claims opacos o cifrado."
                ))
        if not findings:
            findings.append(Finding(
                id="SEN-001",
                severity=Severity.INFO,
                message="No se detectaron datos sensibles en los claims.",
                recommendation=""
            ))
        return findings
