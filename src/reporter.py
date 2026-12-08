import json
from typing import Optional

from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.text import Text

from .models import AnalysisResult, Severity, Finding


def _severity_color(sev: Severity) -> str:
    """Devuelve el color Rich asociado a una severidad."""
    mapping = {
        Severity.BAJO: "green",
        Severity.MEDIO: "yellow",
        Severity.ALTO: "red",
        Severity.CRITICO: "bright_red",
    }
    return mapping.get(sev, "white")


def _header_status_icon(ok: bool) -> str:
    """Icono para indicar si un campo del header es correcto."""
    return "✔" if ok else "✗"


def print_report(result: AnalysisResult, verbose: bool = False, use_json: bool = False) -> None:
    """Imprime el informe de análisis de un token JWT.

    Args:
        result: Resultado completo del análisis.
        verbose: Si es True, muestra información adicional (por ejemplo, todos los claims).
        use_json: Si es True, imprime el resultado en formato JSON y no usa Rich.
    """
    if use_json:
        print(result.model_dump_json(indent=2))
        return

    console = Console()

    # Panel de cabecera
    console.print(Panel.fit("TokenWatch - Análisis de seguridad JWT", style="bold blue"))

    # Tabla de claims del header
    header_table = Table(title="Header Claims", show_header=True, header_style="bold")
    header_table.add_column("Campo", style="cyan")
    header_table.add_column("Valor")
    header_table.add_column("Estado", justify="center")

    header = result.header
    # Campos típicos del header
    for field in ("alg", "typ", "kid"):
        value = getattr(header, field, None)
        if value is None:
            value_str = "[dim]ausente[/dim]"
            ok = False
        else:
            value_str = str(value)
            # Consideramos correcto si no es 'none' para alg, y si existe para typ/kid
            if field == "alg":
                ok = value.lower() != "none"
            else:
                ok = True
        icon = _header_status_icon(ok)
        color = "green" if ok else "red"
        header_table.add_row(field, value_str, f"[{color}]{icon}[/{color}]")

    # Si verbose, mostrar todos los campos del header
    if verbose:
        for field, value in header.model_dump().items():
            if field not in ("alg", "typ", "kid"):
                header_table.add_row(field, str(value), "")

    console.print(header_table)

    # Tabla de findings
    findings_table = Table(title="Hallazgos de seguridad", show_header=True, header_style="bold")
    findings_table.add_column("ID", style="dim")
    findings_table.add_column("Severidad", justify="center")
    findings_table.add_column("Mensaje")
    findings_table.add_column("Recomendación")

    for finding in result.findings:
        color = _severity_color(finding.severity)
        severity_text = Text(finding.severity.value, style=color)
        findings_table.add_row(
            finding.id,
            severity_text,
            finding.message,
            finding.recommendation,
        )

    console.print(findings_table)

    # Panel de score final
    score = result.score
    score_color = _severity_color(result.severity)
    score_panel = Panel(
        f"[bold {score_color}]Score: {score}/100 - Nivel: {result.severity.value}[/bold {score_color}]",
        title="Puntuación de seguridad",
        border_style=score_color,
    )
    console.print(score_panel)
