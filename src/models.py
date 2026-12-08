from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field, model_validator


class Severity(str, Enum):
    """Niveles de severidad de un hallazgo de seguridad."""

    INFO = "INFO"
    WARN = "WARN"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class TokenHeader(BaseModel):
    """Cabecera JWT decodificada. Permite campos adicionales no estándar."""

    model_config = {"extra": "allow"}

    alg: str
    typ: Optional[str] = None
    kid: Optional[str] = None


class TokenPayload(BaseModel):
    """Payload JWT decodificado. Los claims estándar son opcionales."""

    model_config = {"extra": "allow"}

    iss: Optional[str] = None
    sub: Optional[str] = None
    aud: Optional[str] = None
    exp: Optional[int] = None
    iat: Optional[int] = None
    nbf: Optional[int] = None
    jti: Optional[str] = None


class Finding(BaseModel):
    """Hallazgo individual producido por un analizador."""

    id: str = Field(..., description="Identificador único del hallazgo, p.ej. ALG-001")
    severity: Severity
    message: str
    recommendation: str


class AnalysisResult(BaseModel):
    """Resultado completo del análisis de un token JWT."""

    header: TokenHeader
    payload: TokenPayload
    findings: list[Finding] = Field(default_factory=list)
    score: int = Field(..., ge=0, le=100)
    risk_level: str
    signature_valid: Optional[bool] = None
    analyzed_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    @model_validator(mode="after")
    def _check_risk_level_consistency(self) -> AnalysisResult:
        """Valida que risk_level sea coherente con el score numérico."""
        niveles = {"BAJO", "MEDIO", "ALTO", "CRÍTICO"}
        if self.risk_level not in niveles:
            raise ValueError(f"risk_level debe ser uno de {niveles}, recibido: {self.risk_level}")
        return self
