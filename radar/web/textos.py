"""Textos da interface por língua (i18n/<lingua>.json) e filtros de formatação para os templates."""

import json
import math
from datetime import date
from functools import cache
from pathlib import Path

PASTA = Path(__file__).parent / "i18n"
LINGUAS = ("pt", "en")


@cache
def _carregar(lingua: str) -> dict[str, str]:
    try:
        return json.loads((PASTA / f"{lingua}.json").read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}


class Textos:
    def __init__(self, lingua: str):
        self.lingua = lingua
        self._t = _carregar(lingua)
        self._pt = _carregar("pt")

    def __call__(self, chave: str, **kw) -> str:
        s = self._t.get(chave) or self._pt.get(chave) or chave
        return s.format(**kw) if kw else s


def data(v: str | None, lingua: str = "pt") -> str:
    if not v:
        return "–"
    v = str(v)[:10]
    if lingua == "pt" and len(v) == 10:
        return f"{v[8:10]}/{v[5:7]}/{v[0:4]}"
    return v


def numero(v, casas: int = 1, lingua: str = "pt") -> str:
    if v is None:
        return "–"
    s = f"{float(v):.{casas}f}"
    return s.replace(".", ",") if lingua == "pt" else s


def topo(v, lingua: str = "pt") -> str:
    """Percentil do EPSS como "entre os X% mais altos" (nunca "maior que 100%")."""
    if v is None:
        return "–"
    return pct(max(1 - float(v), 0.001), lingua)


def pct(v, lingua: str = "pt") -> str:
    """Porcentagem curta. Acima de 99% mostra centésimos truncados, para 0,9999 não virar "100%"."""
    if v is None:
        return "–"
    x = float(v) * 100
    if x < 10:
        s = f"{x:.1f}"
    elif x < 99 or x >= 100:
        s = f"{x:.0f}"
    else:
        s = f"{math.floor(x * 100) / 100:.2f}".rstrip("0").rstrip(".")
    return (s.replace(".", ",") if lingua == "pt" else s) + "%"


def dias_desde(v: str | None, hoje: str) -> int:
    """Dias de v (AAAA-MM-DD) até hoje: positivo quando v já passou, 0 no próprio dia, negativo no futuro."""
    try:
        return (date.fromisoformat(str(hoje)[:10]) - date.fromisoformat(str(v)[:10])).days
    except (TypeError, ValueError):
        return 0


def milhar(v, lingua: str = "pt") -> str:
    s = f"{int(v or 0):,}"
    return s.replace(",", ".") if lingua == "pt" else s


FILTROS = {"data": data, "numero": numero, "pct": pct, "topo": topo, "milhar": milhar, "dias_desde": dias_desde}
