from __future__ import annotations

from src.models import Finding, Severity

# Pesos de riesgo por severidad de hallazgo
PESOS_SEVERIDAD: dict[Severity, int] = {
    Severity.CRITICAL: 40,
    Severity.HIGH: 20,
    Severity.WARN: 10,
    Severity.INFO: 0,
}

# Penalizaciones adicionales por el estado de la firma
PENALIZACION_FIRMA_INVALIDA = 50
PENALIZACION_FIRMA_NO_VERIFICADA = 15


def _clamp(valor: int, minimo: int = 0, maximo: int = 100) -> int:
    """Recorta un valor entero dentro del rango [minimo, maximo]."""
    return max(minimo, min(maximo, valor))


def _derivar_nivel(score: int) -> str:
    """Traduce la puntuación numérica a una etiqueta de riesgo legible."""
    if score <= 20:
        return "BAJO"
    if score <= 50:
        return "MEDIO"
    if score <= 75:
        return "ALTO"
    return "CRÍTICO"


def compute_score(
    findings: list[Finding], signature_valid: bool | None
) -> tuple[int, str]:
    """Calcula el score de riesgo (0-100) y su nivel a partir de los hallazgos.

    - Suma el peso de cada finding según su severidad.
    - Si la firma es inválida suma una penalización fuerte; si no se pudo
      verificar (None) suma una penalización moderada.
    - El resultado se recorta a 100 y se clasifica en BAJO/MEDIO/ALTO/CRÍTICO.
    """
    score = 0

    for finding in findings:
        score += PESOS_SEVERIDAD.get(finding.severity, 0)

    if signature_valid is False:
        score += PENALIZACION_FIRMA_INVALIDA
    elif signature_valid is None:
        score += PENALIZACION_FIRMA_NO_VERIFICADA

    score = _clamp(score)
    return score, _derivar_nivel(score)
