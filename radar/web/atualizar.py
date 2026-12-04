"""'Atualizar agora': um pedido global, sem identificar quem clicou.

- POST /api/v1/refresh exige o cabeçalho `X-Radar-Atualizar: 1` e mesma origem (Origin igual ao site ou ao próprio
  Host; Sec-Fetch-Site, quando vem, "same-origin"). Sem isso: 403.
- Uma trava de arquivo (`pedidos/.trava`, flock) serializa os pedidos entre os workers e threads do gunicorn.
- Dentro da trava:
  - coleta em andamento ou pedido já na fila: 202, sem criar nada;
  - menos de 30 min desde o último pedido aceito ou o fim da última coleta: 429 com Retry-After;
  - senão grava `pedidos/ultimo` (hora do pedido aceito) e cria `pedidos/atualizar.pedido` com O_EXCL: 202.
- Todos recebem a mesma resposta; nada do pedido (IP, navegador) é guardado.
"""

import contextlib
import fcntl
import json
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path

JANELA = timedelta(minutes=30)
CABECALHO = "HTTP_X_RADAR_ATUALIZAR"


def _quando(v) -> datetime | None:
    if not v:
        return None
    with contextlib.suppress(ValueError, TypeError):
        d = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
        return d if d.tzinfo else d.replace(tzinfo=UTC)
    return None


def _iso(d: datetime) -> str:
    return d.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def mesma_origem(environ, site: str) -> bool:
    if environ.get(CABECALHO) != "1":
        return False
    if environ.get("HTTP_SEC_FETCH_SITE", "same-origin") != "same-origin":
        return False
    origem = environ.get("HTTP_ORIGIN")
    if not origem:
        return False
    host = environ.get("HTTP_HOST", "")
    return origem in (site, f"https://{host}", f"http://{host}")


def situacao(pedidos: Path, estado: dict, agora: datetime | None = None) -> dict:
    """O que a página mostra: coletando, pedido na fila e a partir de quando um pedido novo é aceito."""
    agora = agora or datetime.now(UTC)
    ultimo = None
    with contextlib.suppress(OSError):
        ultimo = _quando((pedidos / "ultimo").read_text(encoding="utf-8").strip())
    fim = _quando((estado.get("ultima_coleta") or {}).get("fim"))
    base = max((x for x in (ultimo, fim) if x), default=None)
    proximo = base + JANELA if base else agora
    return {"coletando": bool(estado.get("coletando")), "na_fila": (pedidos / "atualizar.pedido").exists(),
            "proximo_possivel": _iso(max(proximo, agora)), "espera_s": max(int((proximo - agora).total_seconds()), 0)}


def pedir(pedidos: Path, ler_estado, agora: datetime | None = None) -> tuple[str, dict, list]:
    """Devolve (status HTTP, corpo, cabeçalhos extras). `ler_estado()` lê o estado do coletor dentro da trava."""
    pedidos.mkdir(exist_ok=True)
    with open(pedidos / ".trava", "a+") as trava:
        fcntl.flock(trava, fcntl.LOCK_EX)
        try:
            agora = agora or datetime.now(UTC)
            s = situacao(pedidos, ler_estado(), agora)
            if s["coletando"] or s["na_fila"]:
                return "202 Accepted", {"resultado": "em_andamento", **s}, []
            if s["espera_s"] > 0:
                return "429 Too Many Requests", {"resultado": "aguarde", **s}, [("Retry-After", str(s["espera_s"]))]
            tmp = pedidos / "ultimo.tmp"
            tmp.write_text(_iso(agora), encoding="utf-8")
            os.replace(tmp, pedidos / "ultimo")
            try:
                fd = os.open(pedidos / "atualizar.pedido", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
                os.write(fd, json.dumps({"quando": _iso(agora)}).encode())
                os.close(fd)
            except FileExistsError:
                pass
            s = situacao(pedidos, {}, agora) | {"coletando": False, "na_fila": True}
            return "202 Accepted", {"resultado": "pedido_aceito", **s}, []
        finally:
            fcntl.flock(trava, fcntl.LOCK_UN)
