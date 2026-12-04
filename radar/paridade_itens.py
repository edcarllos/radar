"""Paridade dos itens curados com a v1 (fase 3), com a mesma entrada.

    python -m radar.paridade_itens --cache CACHE_V1 --v1 CLONE_V1 --anterior VULNS_ANTES.json --referencia VULNS_V1.json
        --data AAAA-MM-DD [--fontes SOURCES_V2.db]

1. Monta um sources.db temporário com os arquivos do cache da v1 (`coletar.sh --so-baixar`), lidos pelos leitores
   da v2: Debian, listas DSA/DLA, 16 páginas de USN, Ubuntu por CVE, KEV, EPSS, NVD (por CVE e por produto) e os
   alertas do CTIR e do CAIS. A curadoria vem do clone da v1.
2. O RHEL vem do sources.db da v2 (`--fontes`, VEX): na v1 vinha da API Hydra (fonte diferente, como na fase 2).
3. Monta os itens com `radar.itens` (mesma data, mesmo `vulns.json` anterior que a v1 leu) e compara com o
   `vulns.json` que a v1 gerou desse cache (`construir_dados.py --cache CACHE --data D`).

Saída: JSON com o total por campo e os itens diferentes.
"""

import argparse
import glob
import json
import os
import sys
import tempfile
from pathlib import Path

from . import banco, cve, itens
from .fontes import curadoria, debian, dsa, epss, kev, nacionais, nvd, ubuntu_cve, usn


def _ler(caminho, padrao=None):
    try:
        return json.loads(Path(caminho).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return padrao


def montar_fontes(con, cache: Path, clone: Path, fontes_v2: Path | None) -> dict:
    banco.preparar(con, curadoria.ESQUEMA, debian.ESQUEMA, dsa.ESQUEMA, usn.ESQUEMA, ubuntu_cve.ESQUEMA, kev.ESQUEMA,
                   epss.ESQUEMA, nvd.ESQUEMA, nacionais.ESQUEMA)
    st = {}
    with banco.transacao(con):
        for nome in curadoria.ARQUIVOS:
            d = _ler(clone / nome, {})
            con.execute("INSERT INTO curadoria VALUES(?,?,?,?)", (nome, json.dumps(d), "-", "-"))
        con.executemany("INSERT INTO deb_estado VALUES(?,?,?,?,?,?,?)", debian.ler(cache / "deb.json"))
        inicio = 0
        avisos, cves_a, pacotes = {}, {}, {}
        for arq in ("dsa-list.txt", "dla-list.txt"):
            for x in dsa.ler((cache / arq).read_text(encoding="utf-8", errors="replace"), inicio):
                if x[0] == "a":
                    avisos[x[1]] = x[2]
                elif x[0] == "c":
                    cves_a[(x[1], x[2])] = x[3]
                else:
                    pacotes[x[1:5]] = x[5]
            inicio += 100_000_000
        con.executemany("INSERT INTO deb_aviso VALUES(?,?)", avisos.items())
        con.executemany("INSERT INTO deb_aviso_cve VALUES(?,?,?)", ((a, c, o) for (a, c), o in cves_a.items()))
        con.executemany("INSERT INTO deb_aviso_pacote VALUES(?,?,?,?,?)", ((*k, o) for k, o in pacotes.items()))
        vistos, linhas, avs = set(), [], []
        for off in range(0, 320, 20):
            d = _ler(cache / "usn" / f"p{off}.json", {})
            linhas += usn.linhas_pagina(d, vistos, avs)
        con.executemany("INSERT OR IGNORE INTO ubu_usn_recente VALUES(?,?,?,?,?,?)", linhas)
        con.executemany("INSERT OR IGNORE INTO ubu_usn_aviso VALUES(?,?,?,?)", avs)
        st["usn"] = len(vistos)
        n = 0
        for f in glob.glob(str(cache / "ubuntu" / "CVE-*.json")):
            d = _ler(f)
            if isinstance(d, dict) and d.get("id"):
                con.execute("INSERT OR REPLACE INTO ubu_cve VALUES(?,?,?)",
                            (cve.para_int(d["id"]), "-", json.dumps(ubuntu_cve.reduzir(d))))
                n += 1
        st["ubuntu_cve"] = n
        con.executemany(f"INSERT OR REPLACE INTO kev({kev.COLUNAS}) VALUES({','.join('?' * 11)})",
                        kev.ler(cache / "kev.json"))
        ger = epss.ler(cache / "epss.csv.gz")
        next(ger)
        for lote in ger:
            con.executemany("INSERT OR REPLACE INTO epss(cve, nota, percentil) VALUES(?,?,?)", lote)
        n = 0
        for f in sorted(glob.glob(str(cache / "nvd" / "CVE-*.json"))) + sorted(
                glob.glob(str(cache / "nvd-produtos" / "*.json"))):
            d = _ler(f, {}) or {}
            n += nvd.gravar(con, d.get("vulnerabilities") or [])[0]
        st["nvd"] = n
        for f in glob.glob(str(cache / "cais" / "*.txt")):
            url = (Path(f + ".url").read_text().strip() if os.path.exists(f + ".url") else "")
            if not url.startswith("https://plataforma.rnp.br/"):
                continue
            a = nacionais.ler_cais(Path(f).read_text(encoding="utf-8", errors="replace"), url)
            ass = Path(f + ".verif").read_text().strip() if os.path.exists(f + ".verif") else "desconhecida"
            if a["data"]:
                nacionais._gravar(con, a, ass, "-")
        for f in glob.glob(str(cache / "ctir" / "alerta-*.html")):
            if not os.path.exists(f + ".url"):
                continue
            a = nacionais.ler_ctir(Path(f).read_text(encoding="utf-8", errors="replace"),
                                   Path(f + ".url").read_text().strip())
            if a["url"] and a["data"]:
                nacionais._gravar(con, a, "n/a", "-")
        con.execute("DELETE FROM alterado")
    if fontes_v2:
        import sqlite3
        v2 = sqlite3.connect(f"file:{fontes_v2}?mode=ro&immutable=1", uri=True)
        sql = v2.execute("SELECT sql FROM sqlite_master WHERE name='rh_estado'").fetchone()[0]
        cur = v2.execute("SELECT * FROM rh_estado")
        with banco.transacao(con):
            con.execute(sql)
            marcas = ",".join("?" * len(cur.description))
            while lote := cur.fetchmany(5000):
                con.executemany(f"INSERT INTO rh_estado VALUES({marcas})", lote)
        v2.close()
    return st


def _linhas(item: dict, familias: tuple[str, ...]) -> dict:
    from . import distros
    out = {}
    for rel, ls in (item.get("linhas") or {}).items():
        if distros.VERSOES.get(rel, {}).get("familia") in familias:
            out[rel] = sorted((x["pacote"], x["estado"], x.get("versao") or "", x.get("aviso") or "") for x in ls)
    return out


CAMPOS = {
    "situacao": lambda i: i["situacao"],
    "cves": lambda i: i["cves"],
    "decisao": lambda i: (i["decisao"]["codigo"], i["decisao"]["missao"], i["decisao"]["exploracao"],
                          i["decisao"]["automatizavel"], i["decisao"]["impacto_total"]),
    "prazo": lambda i: (i["decisao"]["referencia"], i["decisao"]["vence_em"]),
    "kev": lambda i: (i["kev"], i["kev_prazo"], i["ransomware"], i["kev_cves"]),
    "pontuacao": lambda i: (i["pontuacao"]["valor"], i["pontuacao"]["versao"], i["pontuacao"]["fonte"],
                            i["pontuacao"]["epss"], i["pontuacao"]["prioridade_ubuntu"]),
    "linhas_deb_ubu": lambda i: _linhas(i, ("debian", "ubuntu")),
    "linhas_rhel": lambda i: _linhas(i, ("rhel",)),
    "alertas": lambda i: sorted(a["url"] for a in i["alertas_nacionais"]),
    "textos": lambda i: (i["titulo"], i["resumo"], i["afetadas"], i["publicado_em"], i["exploracao"]),
    "app": lambda i: (i.get("app"), i.get("upstream_minimos"), i.get("plugins")),
}


def comparar(v1: list[dict], v2: list[dict], limite: int | None = 8) -> dict:
    a = {i["id"]: i for i in v1}
    b = {i["id"]: i for i in v2}
    out = {"itens_v1": len(a), "itens_v2": len(b), "so_v1": sorted(set(a) - set(b)), "so_v2": sorted(set(b) - set(a)),
           "campos": {}}
    for nome, f in CAMPOS.items():
        dif = []
        for i in sorted(set(a) & set(b)):
            x, y = f(a[i]), f(b[i])
            if json.dumps(x, sort_keys=True, default=list) != json.dumps(y, sort_keys=True, default=list):
                dif.append({"id": i, "v1": x, "v2": y})
        out["campos"][nome] = {"iguais": len(set(a) & set(b)) - len(dif), "diferentes": len(dif),
                               "exemplos": dif[:limite]}
    return out


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="radar.paridade_itens")
    ap.add_argument("--cache", type=Path, required=True)
    ap.add_argument("--v1", type=Path, required=True, help="clone da v1 (curadoria)")
    ap.add_argument("--anterior", type=Path, required=True, help="vulns.json que a v1 leu como anterior")
    ap.add_argument("--referencia", type=Path, required=True, help="vulns.json que a v1 gerou")
    ap.add_argument("--data", required=True)
    ap.add_argument("--fontes", type=Path)
    args = ap.parse_args(argv)
    with tempfile.TemporaryDirectory() as tmp:
        con = banco.abrir(Path(tmp) / "s.db")
        banco.preparar(con)
        st = montar_fontes(con, args.cache, args.v1, args.fontes)
        d = itens.Dados(con, args.data)
        ant = {i["id"]: i for i in (_ler(args.anterior, {}) or {}).get("itens", [])}
        alertas, _ = nacionais.alertas(con, args.data)
        r = itens.montar(d, ant, alertas)
    ref = _ler(args.referencia, {}) or {}
    out = {"entrada": st, **comparar(ref.get("itens", []), r["itens"]),
           "fora_do_marco": {"v1": ref.get("coleta", {}).get("fora_do_marco"), "v2": r["fora_do_marco"]},
           "sem_cve": {"v1": ref.get("coleta", {}).get("produtos_sem_cve"), "v2": r["produtos_sem_cve"]}}
    json.dump(out, sys.stdout, ensure_ascii=False, indent=1, default=list)
    print()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
