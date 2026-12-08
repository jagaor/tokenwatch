"""Punto de entrada de la CLI de TokenWatch.

Expone los comandos `analyze` y `mock-server` usando Typer.
"""

from __future__ import annotations

import sys
from typing import Optional

import typer
from rich.console import Console

from src import __version__
from src import decoder, verifier, scorer, reporter
from src.analyzer import HeaderAnalyzer, ClaimsAnalyzer, SecurityLinter
from src.models import AnalysisResult

app = typer.Typer(
    name="tokenwatch",
    help="Analiza tokens JWT y OIDC en profundidad: firma, claims, caducidad y malas prácticas.",
    add_completion=False,
)

console = Console()


def _version_callback(value: bool) -> None:
    """Muestra la versión y sale si se pasa --version."""
    if value:
        console.print(f"TokenWatch {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: bool = typer.Option(
        False,
        "--version",
        callback=_version_callback,
        is_eager=True,
        help="Muestra la versión de TokenWatch y sale.",
    ),
) -> None:
    """TokenWatch: análisis de seguridad de tokens JWT/OIDC."""
    pass


@app.command()
def analyze(
    token: str = typer.Argument(
        ...,
        help="Token JWT/OIDC a analizar. Usar '-' para leer desde stdin.",
    ),
    jwks_url: Optional[str] = typer.Option(
        None,
        "--jwks-url",
        help="URL del endpoint JWKS para verificar la firma.",
    ),
    json_output: bool = typer.Option(
        False,
        "--json",
        help="Salida en formato JSON.",
    ),
    verbose: bool = typer.Option(
        False,
        "--verbose",
        help="Muestra información detallada.",
    ),
    no_verify: bool = typer.Option(
        False,
        "--no-verify",
        help="Omite la verificación de firma.",
    ),
) -> None:
    """Analiza un token JWT/OIDC y reporta hallazgos de seguridad."""
    # Leer token desde stdin si se indica '-'
    if token == "-":
        token = sys.stdin.read().strip()

    if not token:
        console.print("[red]Error: el token está vacío.[/red]")
        raise typer.Exit(code=1)

    try:
        # 1. Decodificación del token
        decoded = decoder.decode_token(token)

        # 2. Análisis de cabecera, claims y linter de seguridad
        findings = []
        findings.extend(HeaderAnalyzer().analyze(decoded.header))
        findings.extend(ClaimsAnalyzer().analyze(decoded.payload))
        findings.extend(SecurityLinter().analyze(decoded))

        # 3. Verificación de firma si se proporciona JWKS y no se omite
        signature_valid: Optional[bool] = None
        if jwks_url and not no_verify:
            try:
                jwks = verifier.fetch_jwks(jwks_url)
                signature_valid = verifier.verify_signature(token, decoded.header, jwks)
            except Exception as exc:
                console.print(f"[yellow]Advertencia: no se pudo verificar la firma: {exc}[/yellow]")
                signature_valid = False

        # 4. Cálculo del score de seguridad
        score = scorer.compute_score(findings)

        # 5. Construcción del resultado y presentación
        result = AnalysisResult(
            header=decoded.header,
            payload=decoded.payload,
            findings=findings,
            score=score,
            signature_valid=signature_valid,
        )

        reporter.print_report(result, json_output=json_output, verbose=verbose)

    except Exception as exc:
        console.print(f"[red]Error al analizar el token: {exc}[/red]")
        raise typer.Exit(code=1)


@app.command()
def mock_server(
    port: int = typer.Option(
        9000,
        "--port",
        help="Puerto donde escuchar el servidor JWKS de ejemplo.",
    ),
) -> None:
    """Levanta un servidor JWKS de ejemplo para demostraciones locales."""
    try:
        from src import jwks_mock_server

        console.print(f"[green]Iniciando servidor JWKS de ejemplo en http://127.0.0.1:{port}[/green]")
        console.print("[dim]Pulsa Ctrl+C para detenerlo.[/dim]")
        jwks_mock_server.start_mock_server(port=port)
    except KeyboardInterrupt:
        console.print("[yellow]Servidor detenido.[/yellow]")
    except Exception as exc:
        console.print(f"[red]Error al iniciar el servidor: {exc}[/red]")
        raise typer.Exit(code=1)


if __name__ == "__main__":
    app()
