"""Caminhos e constantes. Tudo pode ser trocado por variável de ambiente para rodar fora do container."""

import os
from pathlib import Path

DADOS = Path(os.environ.get("RADAR_DADOS", "/data"))
FONTES_DB = Path(os.environ.get("RADAR_FONTES_DB", DADOS / "src" / "sources.db"))
DOWNLOADS = DADOS / "downloads"
MEDICOES = DADOS / "medicoes.jsonl"
SEGREDOS = Path(os.environ.get("RADAR_SEGREDOS", "/run/secrets"))
AGENTE = "radar/2 (+https://github.com/edcarllos/radar)"


def segredo(nome: str) -> str | None:
    """Lê um segredo montado como arquivo (Docker secrets). Nunca vem de variável de ambiente."""
    try:
        return (SEGREDOS / nome).read_text(encoding="utf-8").strip() or None
    except OSError:
        return None
