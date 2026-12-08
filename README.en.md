![banner](docs/banner.png)

## Architecture

![architecture](docs/architecture.png)

## Demo

![demo](docs/demo.png)

> 🇪🇸 Read this in [Spanish](README.md).

# TokenWatch

TokenWatch is a command-line tool for deep analysis of JWT and OIDC tokens. It inspects signature, claims, expiration, and detects security bad practices. It is designed for security engineers, developers, and auditors who need a quick and thorough assessment of JSON Web Tokens.

## Features

- Decodes JWT header and payload without prior verification.
- Analyzes header for weak algorithms (`none`, `HS256` with short keys), presence of `kid`, and correct `typ`.
- Evaluates claims: expiration (`exp`), not-before (`nbf`), excessive lifetime (>8h), required claims (`iss`, `sub`, `aud`, `jti`), and sensitive data in unencrypted claims.
- Verifies signature against a JWKS endpoint (with in-memory caching) or a local mock server.
- Scores token security from 0 to 100 (LOW/MEDIUM/HIGH/CRITICAL) and provides actionable recommendations.
- Outputs human-readable tables (Rich) or JSON for automation.
- Includes a built-in JWKS mock server for demos and testing.

## Architecture

TokenWatch is organized in four layers:

1. **Entry layer** (`src/main.py`): Typer-based CLI. Accepts token as positional argument or via stdin, optional JWKS URL, and output flags (`--json`, `--verbose`, `--no-color`).
2. **Decoding layer** (`src/decoder.py`): Splits token by dots, decodes header and payload in base64url without verifying signature, returns Pydantic models (`TokenHeader`, `TokenPayload`).
3. **Analysis layer** (`src/analyzer.py`): Three independent sub-analyzers:
   - `HeaderAnalyzer`: checks `alg` is not `none` or weak, `kid` exists, `typ` is JWT.
   - `ClaimsAnalyzer`: evaluates `exp`, `nbf`, `iat`-`exp` difference, required claims, and sensitive data.
   - `SignatureVerifier` (`src/verifier.py`): downloads JWKS from provided URL (httpx with in-memory cache), filters key by `kid`, builds public key with cryptography, and validates signature using PyJWT.
   - `src/jwks_mock_server.py`: minimal HTTP server (stdlib `http.server`) serving a sample JWKS with a locally generated RSA key pair for demos.
   Each sub-analyzer returns a list of `Finding` (Pydantic: id, severity, message, recommendation).
4. **Scoring and presentation** (`src/scorer.py` and `src/reporter.py`): aggregates findings into a 0-100 score (LOW/MEDIUM/HIGH/CRITICAL). Reporter uses Rich to render findings table and score panel; with `--json` outputs serialized Pydantic model.

## Installation

Requires Python 3.11 or higher.

```bash
pip install -r requirements.txt
```

For development, install test dependencies:

```bash
pip install -r requirements-dev.txt  # if available, or use pytest directly
```

## Usage

Analyze a token passed as argument:

```bash
tokenwatch eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...
```

Analyze a token from stdin:

```bash
echo $TOKEN | tokenwatch
```

Verify signature against a JWKS endpoint:

```bash
tokenwatch $TOKEN --jwks-url https://example.com/.well-known/jwks.json
```

Output JSON for automation:

```bash
tokenwatch $TOKEN --json
```

Start the mock JWKS server (for testing):

```bash
python -m src.jwks_mock_server --port 8080
```

Then use `--jwks-url http://localhost:8080/jwks.json`.

## Security Rules

TokenWatch checks the following security rules:

| Rule | Severity | Description |
|------|----------|-------------|
| `alg-none` | CRITICAL | Algorithm `none` is not allowed. |
| `alg-weak` | HIGH | Weak algorithms (e.g., HS256 with short key) are discouraged. |
| `missing-kid` | MEDIUM | `kid` header is missing, complicating key rotation. |
| `invalid-typ` | LOW | `typ` is not `JWT`. |
| `expired` | HIGH | Token is expired (`exp` in the past). |
| `not-yet-valid` | MEDIUM | Token is not yet valid (`nbf` in the future). |
| `long-lifetime` | MEDIUM | Token lifetime exceeds 8 hours. |
| `missing-iss` | MEDIUM | Issuer claim is missing. |
| `missing-sub` | MEDIUM | Subject claim is missing. |
| `missing-aud` | MEDIUM | Audience claim is missing. |
| `missing-jti` | LOW | JWT ID claim is missing. |
| `sensitive-data` | HIGH | Sensitive data found in unencrypted claims. |
| `signature-invalid` | CRITICAL | Signature verification failed. |
| `jwks-unreachable` | HIGH | JWKS endpoint could not be reached. |

## MITRE ATT&CK References

TokenWatch helps detect techniques related to token abuse:

- **T1550.001** - Use Alternate Authentication Material: Application Access Token
- **T1528** - Steal Application Access Token
- **T1078** - Valid Accounts
- **T1606** - Forge Web Credentials

## Contributing

Contributions are welcome. Please open an issue or submit a pull request. Ensure tests pass and code follows the existing style.

## License

This project is licensed under the MIT License. See the [LICENSE](LICENSE) file for details.

Author: Javier Garrido Ortiz