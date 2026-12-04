"""Ubuntu por CVE (`ubuntu.com/security/cves/<CVE>.json`), só para os CVEs dos itens curados, como na v1.

Os itens curados precisam do estado por pacote com "não afetado" e "não existe nesta versão" (DNE), que o OVAL e
o VEX não distinguem. Renova cópias com mais de 1 dia (v1), 4 pedidos em paralelo, no máximo 10 minutos por coleta.
Guarda só o que a montagem usa: nota CVSS 3, vetor, prioridade e os estados nas versões acompanhadas.
"""

import contextlib
import json
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

from .. import banco, cve, itens, rede
from .ubuntu import RELEASES

URL = "https://ubuntu.com/security/cves/{cve}.json"
RENOVAR = timedelta(days=1)
PRAZO_S = 600
PARALELO = 4
LOTE = 8  # o prazo é conferido entre lotes

ESQUEMA = """
CREATE TABLE IF NOT EXISTS ubu_cve(
  cve INTEGER PRIMARY KEY,
  obtido TEXT NOT NULL,
  dados TEXT                 -- NULL: a Ubuntu não tem esse CVE (404)
);
"""


def reduzir(d: dict) -> dict:
    vetor = None
    with contextlib.suppress(TypeError, KeyError):
        vetor = d["impact"]["baseMetricV3"]["cvssV3"]["vectorString"]
    pacotes = []
    for p in d.get("packages") or []:
        st = [{"release_codename": s.get("release_codename"), "status": s.get("status"),
               "description": s.get("description") or ""}
              for s in p.get("statuses") or [] if s.get("release_codename") in RELEASES]
        pacotes.append({"name": p.get("name"), "statuses": st})
    return {"id": d.get("id"), "cvss3": d.get("cvss3"), "priority": d.get("priority"), "vetor": vetor,
            "packages": pacotes}


def _baixar(c: str) -> tuple[str, str | None]:
    try:
        return c, json.dumps(reduzir(json.loads(rede.obter(URL.format(cve=c), tentaveis=(429, 500, 502, 503, 504),
                                                           tentativas=3, timeout=30))), separators=(",", ":"))
    except rede.ErroFonte as e:
        if "HTTP 404" in str(e):
            return c, None
        raise


def atualizar(con, _downloads: Path) -> dict:
    banco.preparar(con, ESQUEMA)
    agora = datetime.now(UTC)
    d = itens.Dados(con, date.today().isoformat())
    lista = itens.cves_curados(d)
    with banco.transacao(con):  # a convivência com a v1 (fase 5) usa a lista sem remontar os itens (~1 GB)
        banco.gravar_cursor(con, "ubuntu_cve.lista", json.dumps(lista))
    vencidos = []
    for c in lista:
        r = con.execute("SELECT obtido FROM ubu_cve WHERE cve=?", (cve.para_int(c),)).fetchone()
        if not r or agora - datetime.fromisoformat(r[0]) >= RENOVAR:
            vencidos.append(c)
    t0, feitos, falhas = time.monotonic(), 0, 0
    with ThreadPoolExecutor(PARALELO) as ex:
        for i in range(0, len(vencidos), LOTE):
            if time.monotonic() - t0 > PRAZO_S:
                break
            lote = vencidos[i:i + LOTE]
            res = []
            for f in [ex.submit(_baixar, c) for c in lote]:
                try:
                    res.append(f.result())
                except rede.ErroFonte:
                    falhas += 1
            with banco.transacao(con):
                for c, dados in res:
                    n = cve.para_int(c)
                    antes = con.execute("SELECT dados FROM ubu_cve WHERE cve=?", (n,)).fetchone()
                    con.execute("INSERT OR REPLACE INTO ubu_cve VALUES(?,?,?)", (n, agora.isoformat(), dados))
                    if not antes or antes[0] != dados:
                        con.execute("INSERT OR IGNORE INTO alterado(fonte, cve) VALUES('ubuntu_cve', ?)", (n,))
            feitos += len(res)
    if vencidos and feitos == 0:
        raise rede.ErroFonte(f"Ubuntu por CVE: nenhum dos {len(vencidos)} CVEs respondeu")
    return {"cves_curados": len(lista), "a_renovar": len(vencidos), "baixados": feitos, "falhas": falhas,
            "faltam": len(vencidos) - feitos - falhas}
