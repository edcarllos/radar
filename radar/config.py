"""Caminhos e constantes. Tudo pode ser trocado por variável de ambiente para rodar fora do container."""

import os
from pathlib import Path

DADOS = Path(os.environ.get("RADAR_DADOS", "/data"))
FONTES_DB = Path(os.environ.get("RADAR_FONTES_DB", DADOS / "src" / "sources.db"))
SERVE = DADOS / "serve"              # gen-N/serve.db e o link "atual"
ESTADO_DB = DADOS / "state" / "state.db"
CTL = DADOS / "ctl"                  # pulso do coletor, trava
PEDIDOS = DADOS / "pedidos"          # pedido de "Atualizar agora": a única pasta em que a API escreve
DOWNLOADS = DADOS / "downloads"
MEDICOES = DADOS / "medicoes.jsonl"
SEGREDOS = Path(os.environ.get("RADAR_SEGREDOS", "/run/secrets"))
AGENTE = "radar/2 (+https://github.com/edcarllos/radar)"
BUILD = os.environ.get("RADAR_BUILD", "dev")
# Fase 5: compara com a v1 (Pages) a cada coleta nova dela. Desligado por padrão (testes); o compose liga.
CONVIVENCIA = os.environ.get("RADAR_CONVIVENCIA") == "1"
SITE = os.environ.get("RADAR_SITE", "https://radar.esantos.info").rstrip("/")  # links absolutos (feeds, NOTICE)


def segredo(nome: str) -> str | None:
    """Lê um segredo montado como arquivo (Docker secrets). Nunca vem de variável de ambiente."""
    try:
        return (SEGREDOS / nome).read_text(encoding="utf-8").strip() or None
    except OSError:
        return None


def serve_atual() -> Path | None:
    """Banco publicado em uso (o link "atual" aponta para a geração mais recente)."""
    link = SERVE / "atual"
    try:
        return (SERVE / os.readlink(link)) / "serve.db"
    except OSError:
        return None

# Agenda das fontes (o coletor usa; a API usa para dizer quando uma fonte está atrasada).
# Pesadas (arquivos grandes, minutos de CPU): uma vez por dia, e nunca no "Atualizar agora".
DIARIAS = frozenset({"debian", "ubuntu", "redhat", "msrc"})
# Fora do "Atualizar agora": dependem da ubuntu.com, que às vezes leva minutos.
LENTAS = frozenset({"usn", "ubuntu_cve"})
