"""NVD API 2.0: carga completa retomável e atualização incremental por data de modificação.

Carga completa: páginas de 2.000 por `startIndex`. Cada página e o cursor entram na mesma transação, então
um `kill -9` no meio retoma da página seguinte. Ao terminar, o incremental começa do instante em que a carga
começou (menos 1 h de sobreposição), o que pega tudo o que mudou durante a carga.

Incremental: janelas de no máximo 120 dias (limite da API) em `lastModStartDate/lastModEndDate`.
Um registro só é regravado se o `lastModified` dele for mais novo que o guardado.
O cursor `nvd.modificado` só avança por janela que trouxe registros. Janela vazia (totalResults 0) para o laço e
deixa o cursor onde estava: a NVD já respondeu 0 por horas seguidas e depois publicou o que mudou nesse meio-tempo,
com `lastModified` dentro do período vazio. A próxima coleta pergunta de novo a partir do cursor (pergunta vazia
custa um pedido). Quieta de verdade, a NVD passa sem mudanças até ~7 h numa noite de fim de semana (12 a 13/12);
o status avisa com o cursor parado há mais de 10 h.

O registro inteiro (objeto `cve` da API) fica comprimido com zstd; as tabelas de consulta são montadas
na publicação, a partir daqui.
"""

import json
import time
from collections.abc import Callable
from compression import zstd
from datetime import UTC, datetime, timedelta
from urllib.parse import urlencode

from .. import banco, cve, rede

API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
POR_PAGINA = 2000
JANELA_MAX = timedelta(days=119)
SOBREPOSICAO = timedelta(hours=1)
PAUSA_COM_CHAVE = 1.2  # 50 pedidos em 30 s com chave
PAUSA_SEM_CHAVE = 6.5  # 5 pedidos em 30 s sem chave
NIVEL_ZSTD = 6

ESQUEMA = """
CREATE TABLE IF NOT EXISTS nvd_cve(
  cve INTEGER PRIMARY KEY,   -- radar.cve.para_int
  publicado TEXT NOT NULL,
  modificado TEXT NOT NULL,
  status TEXT NOT NULL,
  dados BLOB NOT NULL        -- objeto "cve" da API 2.0, JSON comprimido com zstd
);
CREATE INDEX IF NOT EXISTS nvd_cve_modificado ON nvd_cve(modificado);
"""

Log = Callable[[str], None]


def _agora() -> datetime:
    return datetime.now(UTC)


def _fmt(t: datetime) -> str:
    return t.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.000+00:00")


class Cliente:
    """Pedidos à API com a pausa mínima entre eles."""

    def __init__(self, chave: str | None):
        self.chave = chave
        self.pausa = PAUSA_COM_CHAVE if chave else PAUSA_SEM_CHAVE
        self._ultimo = 0.0
        self.pedidos = 0

    def pagina(self, **params) -> dict:
        falta = self._ultimo + self.pausa - time.monotonic()
        if falta > 0:
            time.sleep(falta)
        cab = {"apiKey": self.chave} if self.chave else {}
        url = API + "?" + urlencode(params)
        # 403 e 503 são as respostas da NVD para "limite excedido" e "sobrecarregado".
        d = rede.obter_json(url, cabecalhos=cab, tentaveis=(403, 429, 500, 502, 503, 504), espera=10.0)
        self._ultimo = time.monotonic()
        self.pedidos += 1
        if not isinstance(d, dict) or "vulnerabilities" not in d or "totalResults" not in d:
            raise rede.ErroFonte(f"resposta inesperada da NVD em {url}")
        return d


def _linhas(vulns: list) -> tuple[list[tuple], int]:
    linhas, invalidos = [], 0
    for v in vulns:
        c = (v or {}).get("cve") or {}
        try:
            n = cve.para_int(c.get("id", ""))
        except ValueError:
            invalidos += 1
            continue
        mod = c.get("lastModified") or ""
        pub = c.get("published") or ""
        blob = zstd.compress(json.dumps(c, separators=(",", ":"), ensure_ascii=False).encode(), level=NIVEL_ZSTD)
        linhas.append((n, pub, mod, c.get("vulnStatus") or "", blob))
    return linhas, invalidos


def gravar(con, vulns: list) -> tuple[int, int]:
    """Grava os registros mais novos que os guardados. Devolve (gravados, inválidos). Chamar dentro de transação."""
    linhas, invalidos = _linhas(vulns)
    if not linhas:
        return 0, invalidos
    ids = json.dumps([x[0] for x in linhas])
    atuais = dict(
        con.execute("SELECT cve, modificado FROM nvd_cve WHERE cve IN (SELECT value FROM json_each(?))", (ids,))
    )
    novas = [x for x in linhas if x[0] not in atuais or x[2] > atuais[x[0]]]
    con.executemany(
        "INSERT INTO nvd_cve(cve, publicado, modificado, status, dados) VALUES(?,?,?,?,?) "
        "ON CONFLICT(cve) DO UPDATE SET publicado=excluded.publicado, modificado=excluded.modificado, "
        "status=excluded.status, dados=excluded.dados",
        novas,
    )
    con.executemany("INSERT OR IGNORE INTO alterado(fonte, cve) VALUES('nvd', ?)", [(x[0],) for x in novas])
    return len(novas), invalidos


def carga_completa(con, cliente: Cliente, log: Log = print) -> dict:
    banco.preparar(con, ESQUEMA)
    estado = json.loads(banco.ler_cursor(con, "nvd.carga") or "null") or {"inicio": _fmt(_agora()), "indice": 0}
    if estado["indice"]:
        log(f"nvd: retomando a carga no índice {estado['indice']}")
    gravados = invalidos = 0
    total = None
    while True:
        d = cliente.pagina(resultsPerPage=POR_PAGINA, startIndex=estado["indice"])
        total = d["totalResults"]
        vulns = d["vulnerabilities"]
        with banco.transacao(con):
            g, i = gravar(con, vulns)
            estado["indice"] += len(vulns)
            banco.gravar_cursor(con, "nvd.carga", json.dumps(estado))
        gravados += g
        invalidos += i
        if cliente.pedidos % 20 == 0:
            log(f"nvd: {estado['indice']}/{total}")
        if not vulns or estado["indice"] >= total:
            break
    with banco.transacao(con):
        inicio = datetime.fromisoformat(estado["inicio"])
        banco.gravar_cursor(con, "nvd.modificado", _fmt(inicio - SOBREPOSICAO))
        banco.apagar_cursor(con, "nvd.carga")
    return {"total_api": total, "gravados": gravados, "invalidos": invalidos, "pedidos": cliente.pedidos,
            "cursor": banco.ler_cursor(con, "nvd.modificado")}


def incremental(con, cliente: Cliente, log: Log = print, agora: datetime | None = None) -> dict:
    banco.preparar(con, ESQUEMA)
    if banco.ler_cursor(con, "nvd.carga") or not banco.ler_cursor(con, "nvd.modificado"):
        return carga_completa(con, cliente, log)
    desde = datetime.fromisoformat(banco.ler_cursor(con, "nvd.modificado")) - SOBREPOSICAO
    fim = agora or _agora()
    gravados = invalidos = vistos = 0
    while desde < fim:
        ate = min(desde + JANELA_MAX, fim)
        indice = 0
        while True:
            d = cliente.pagina(
                lastModStartDate=_fmt(desde), lastModEndDate=_fmt(ate), resultsPerPage=POR_PAGINA, startIndex=indice
            )
            vulns = d["vulnerabilities"]
            with banco.transacao(con):
                g, i = gravar(con, vulns)
            gravados += g
            invalidos += i
            vistos += len(vulns)
            indice += len(vulns)
            if not vulns or indice >= d["totalResults"]:
                break
        if not indice:  # janela vazia: o cursor não passa dela (ver o início do módulo)
            log(f"nvd: janela {_fmt(desde)} a {_fmt(ate)} voltou vazia; o cursor fica onde estava")
            break
        with banco.transacao(con):
            banco.gravar_cursor(con, "nvd.modificado", _fmt(ate))
        desde = ate
    log(f"nvd: incremental com {vistos} registros vistos, {gravados} gravados")
    return {"vistos": vistos, "gravados": gravados, "invalidos": invalidos, "pedidos": cliente.pedidos,
            "cursor": banco.ler_cursor(con, "nvd.modificado")}


def registro(con, cve_id: str) -> dict | None:
    linha = con.execute("SELECT dados FROM nvd_cve WHERE cve=?", (cve.para_int(cve_id),)).fetchone()
    return json.loads(zstd.decompress(linha[0])) if linha else None
