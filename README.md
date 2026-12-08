![banner](docs/banner.png)

## Arquitectura

![architecture](docs/architecture.png)

## Demo

![demo](docs/demo.png)

> 🇬🇧 Read this in [English](README.en.md).

# TokenWatch

![Python](https://img.shields.io/badge/python-3.11-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![PRs](https://img.shields.io/badge/PRs-welcome-brightgreen)

## Descripción y motivación

Los tokens JWT y los flujos OIDC son hoy el pegamento de la mayoría de arquitecturas de identidad (IAM). Un token mal configurado puede significar sesiones eternas, suplantación de identidad o bypass de autorización sin que nadie lo note hasta que es tarde.

TokenWatch nace de la necesidad de auditar tokens en profundidad sin depender de servicios externos: decodifica, valida la firma contra un JWKS real o simulado, y aplica un conjunto de reglas de seguridad basadas en RFC 7519, RFC 8725 y las buenas prácticas de OIDC. El resultado es un informe legible con hallazgos clasificados por severidad y un score de riesgo agregado.

Inspeccionar JWT no es un lujo: es parte del ciclo de vida de cualquier sistema IAM. Un `alg: none` aceptado, un `exp` a diez años o un `kid` ausente son vectores reales que TokenWatch detecta en segundos.

## Características

- Decodificación de header y payload en base64url sin verificar la firma, con modelos Pydantic tipados.
- Verificación de firma RS256 y ES256 contra un JWKS remoto (descarga con `httpx`, caché en memoria, filtrado por `kid`).
- Más de 10 reglas de seguridad sobre header, claims y firma.
- Score de riesgo 0-100 con niveles BAJO, MEDIO, ALTO y CRÍTICO.
- Servidor JWKS mock local que genera un par RSA en tiempo de arranque, ideal para demos y tests sin proveedor externo.
- Salida humana con Rich (tabla de hallazgos y panel de score) o JSON serializado para integrar en pipelines.
- Acepta el token como argumento o por stdin, lo que facilita su uso en scripts.

## Arquitectura

TokenWatch se organiza en cuatro capas:

1. **Entrada** (`src/main.py`): CLI con Typer. Acepta token posicional o por stdin, URL de JWKS opcional y flags `--json`, `--verbose`, `--no-color`.
2. **Decodificación** (`src/decoder.py`): split por puntos, decodificación base64url de header y payload, modelos `TokenHeader` y `TokenPayload`.
3. **Análisis** (`src/analyzer.py`, `src/verifier.py`): `HeaderAnalyzer`, `ClaimsAnalyzer` y `SignatureVerifier` producen listas de `Finding`.
4. **Puntuación y presentación** (`src/scorer.py`, `src/reporter.py`): agrega hallazgos en un score y renderiza la salida.

```mermaid
flowchart LR
    A[Token / stdin] --> B[decoder.py]
    B --> C[analyzer.py]
    B --> D[verifier.py]
    E[JWKS URL] --> D
    F[jwks_mock_server.py] -.-> E
    C --> G[scorer.py]
    D --> G
    G --> H[reporter.py]
    H --> I[Tabla Rich / JSON]
```

## Instalación

Requiere Python 3.11 o superior.

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Uso

### Analizar un token

```bash
tokenwatch eyJhbGciOiJSUzI1NiIsImtpZCI6ImFiYzEyMyIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyLTEiLCJpc3MiOiJodHRwczovL2lkcy5leGFtcGxlLmNvbSIsImV4cCI6MTcwMDAwMDAwMH0.firma
```

### Leer el token desde stdin

```bash
cat token.txt | tokenwatch --verbose
```

### Verificar firma contra un JWKS

```bash
tokenwatch "$TOKEN" --jwks-url https://ids.example.com/.well-known/jwks.json
```

### Levantar el servidor JWKS mock

```bash
python -m src.jwks_mock_server --port 8080
# En otra terminal:
tokenwatch "$TOKEN" --jwks-url http://127.0.0.1:8080/.well-known/jwks.json
```

### Salida JSON para pipelines

```bash
tokenwatch "$TOKEN" --json | jq '.score, .findings[].id'
```

## Reglas de seguridad implementadas

| ID | Descripción | Severidad | Referencia |
|----|-------------|-----------|------------|
| ALG-001 | `alg` igual a `none` o variantes | CRÍTICA | RFC 8725 §3.1 |
| ALG-002 | `alg` débil (HS256 con clave corta detectable) | ALTA | RFC 8725 §3.2 |
| ALG-003 | `typ` distinto de `JWT` o ausente | MEDIA | RFC 7519 §5.1 |
| HDR-001 | `kid` ausente en el header | MEDIA | RFC 7515 §4.1.4 |
| CLM-001 | `exp` ausente | ALTA | RFC 7519 §4.1.4 |
| CLM-002 | Token caducado (`exp` en el pasado) | CRÍTICA | RFC 7519 §4.1.4 |
| CLM-003 | `nbf` en el futuro | MEDIA | RFC 7519 §4.1.5 |
| CLM-004 | Vida útil excesiva (`exp - iat` > 8 h) | ALTA | OIDC Core §2 |
| CLM-005 | `iss` ausente | ALTA | OIDC Core §2 |
| CLM-006 | `sub` ausente | MEDIA | OIDC Core §2 |
| CLM-007 | `aud` ausente | MEDIA | OIDC Core §2 |
| CLM-008 | `jti` ausente (sin trazabilidad) | BAJA | RFC 7519 §4.1.7 |
| CLM-009 | Claims con datos sensibles en claro | ALTA | OWASP ASVS V3 |
| SIG-001 | Firma no verificable sin JWKS | MEDIA | RFC 7515 §6 |
| SIG-002 | `kid` no encontrado en el JWKS | ALTA | RFC 7515 §4.1.4 |

## Relevancia en MITRE ATT&CK

TokenWatch ayuda a detectar y prevenir dos tácticas recurrentes en ataques a identidad:

- **T1552.004 — Unsecured Credentials: Private Keys.** Tokens firmados con claves débiles o `alg: none` aceptados por el verificador equivalen a credenciales sin protección. La regla `ALG-001` y la validación estricta de firma cierran esa puerta.
- **T1550 — Use of Alternate Authentication Material.** Un atacante que roba un JWT puede reutilizarlo si el token tiene vida útil excesiva o carece de `jti` y `aud`. Las reglas `CLM-004`, `CLM-007` y `CLM-008` señalan exactamente esos indicios.

Integrar TokenWatch en el pipeline de CI o en la revisión de configuración del proveedor de identidad reduce la superficie de ataque de forma medible.

## Contribución

Las contribuciones son bienvenidas. Para proponer cambios:

1. Abre un issue describiendo el caso de uso o la regla nueva.
2. Crea una rama `feature/nombre-corto`.
3. Añade tests en `tests/` y asegúrate de que `pytest` pasa.
4. Envía un pull request con una descripción clara del cambio.

Mantén el estilo del proyecto: comentarios en español, sin secretos hardcodeados y con cobertura de tests para cada regla nueva.

## Licencia

Distribuido bajo licencia MIT. Consulta el fichero [LICENSE](LICENSE) para los términos completos.

Autor: Javier Garrido Ortiz.