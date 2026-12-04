"""Paridade com a v1 (fase 2).

Dois modos:

  python -m radar.paridade indice --v1 completo.py --serve serve.db --downloads DIR
      Mesma entrada: roda o `completo.py indice` da v1 sobre os mesmos arquivos que a v2 baixou (JSON do Debian,
      OVAL do Ubuntu) e compara, por versão, o conjunto (tipo, pacote, estado, versão, CVE). No Ubuntu, a v1 roda
      sem o UCT, então os estados em aberto da v2 (a, d, t) são comparados como "u". Meta: 100%.

  python -m radar.paridade kev --exploradas exploradas.json --serve serve.db
      Mesmo dia: compara o "so" de cada CVE do KEV na exploradas.json da v1 com o pior caso da v2 (`cve_distro`).
      Estado e versão contam; o pacote só quando o estado é c ou p (nos estados em aberto do RHEL a v1 pegava o
      primeiro pacote na ordem da Hydra, que o VEX não reproduz).
      Diferença explicada (contada à parte): no Ubuntu, v1 "t" e v2 "d". A v1 lia só `active/` do Ubuntu CVE
      Tracker; CVEs em `retired/` caíam no padrão "em triagem". O VEX traz o estado real ("ignored" -> d).
      Outra: no Windows, CVE só na v2 cujo fornecedor no KEV não é "Microsoft" (a v1 nem consultava a Microsoft).

Saída: JSON com totais por versão e exemplos das diferenças.
"""

import argparse
import importlib.util
import json
import sqlite3
import sys
import tempfile
import types
from collections import Counter
from pathlib import Path

from . import cve, distros


def _v1(caminho: Path):
    spec = importlib.util.spec_from_file_location("completo_v1", caminho)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _ler_idx(caminho: Path) -> set[tuple]:
    out = set()
    for linha in caminho.read_text(encoding="utf-8").splitlines():
        p = linha.split("|")
        if p[0] in ("P", "K") and len(p) == 5:
            for c in p[4].split():
                out.add((p[0], p[1], p[2], p[3], c))
    return out


def indice(v1: Path, serve: Path, downloads: Path) -> dict:
    comp = _v1(v1)
    con = sqlite3.connect(f"file:{serve}?mode=ro", uri=True)
    rel_por_cod = {v["codinome"]: k for k, v in distros.VERSOES.items() if "codinome" in v}
    out = {}
    with tempfile.TemporaryDirectory() as tmp:
        for cod, rel in rel_por_cod.items():
            fam = distros.VERSOES[rel]["familia"]
            fonte = downloads / ("debian.json" if fam == "debian" else f"ubuntu-{cod}.oval.xml.bz2")
            if not fonte.exists():
                continue
            saida = Path(tmp) / f"idx-{rel}.txt"
            comp.gerar_indice(types.SimpleNamespace(familia=fam, codinome=cod, fonte=str(fonte), kev=None, notas=None,
                                                    notas_saida=None, data="x", usn=None, epss=None, uct=None,
                                                    saida=str(saida)))
            a = _ler_idx(saida)
            b = set()
            for c, tipo, pkg, est, ver in con.execute(
                    "SELECT cve, tipo, pacote, estado, versao FROM distro WHERE rel=?", (rel,)):
                if est == "n":
                    continue
                if fam == "ubuntu" and est in ("a", "d", "t"):
                    est = "u"
                b.add((tipo, pkg, est, ver, cve.para_id(c)))
            if fam == "ubuntu":
                # a v2 junta os avisos USN recentes ao OVAL (a v1 também, mas aqui roda sem eles): compara só o OVAL
                usn = {x for x in b - a if x[2] in ("c", "p")}
                b -= usn
            out[rel] = {"v1": len(a), "v2": len(b), "iguais": len(a & b), "so_v1": len(a - b), "so_v2": len(b - a),
                        "pct": round(100 * len(a & b) / max(len(a | b), 1), 3),
                        "exemplos_so_v1": sorted(a - b)[:15], "exemplos_so_v2": sorted(b - a)[:15]}
    return out


def kev(exploradas: Path | dict, serve: Path, limite: int | None = 12) -> dict:
    d = exploradas if isinstance(exploradas, dict) else json.loads(exploradas.read_text(encoding="utf-8"))
    con = sqlite3.connect(f"file:{serve}?mode=ro", uri=True)
    # só as linhas dos CVEs do KEV: a tabela inteira passa de 1 GB em memória no Python
    v2 = {(cve.para_id(c), r): (e, v, p) for c, r, e, v, p in con.execute(
        "SELECT d.cve, d.rel, d.estado, d.versao, d.pacote FROM cve_distro d JOIN kev k USING(cve)")}
    kev_v2 = {cve.para_id(c) for (c,) in con.execute("SELECT cve FROM kev")}
    por_rel: dict[str, Counter] = {r: Counter() for r in distros.VERSOES}
    exemplos: dict[str, list] = {r: [] for r in distros.VERSOES}
    for item in d.get("itens", []):
        c = item["cve"]
        if c not in kev_v2:
            continue
        for rel in distros.VERSOES:
            a = item.get("so", {}).get(rel)
            b = v2.get((c, rel))
            a_t = (a["e"], a.get("v") or "-", a.get("p")) if a else None
            if a_t is None and b is None:
                continue
            if (a_t is None and distros.VERSOES[rel]["familia"] == "windows"
                    and item.get("f") != "Microsoft"):
                tipo = "explicada_fornecedor"  # a v1 só consultava a Microsoft com fornecedor "Microsoft" no KEV
            elif a_t is None or b is None:
                tipo = "so_v1" if b is None else "so_v2"
            elif (distros.VERSOES[rel]["familia"] == "ubuntu" and a_t[0] == "t" and b[0] == "d"
                  and a_t[1] == b[1]):
                tipo = "explicada_uct_retired"
            elif a_t[0] != b[0] or a_t[1] != b[1]:
                tipo = "estado_ou_versao"
            elif a_t[0] in ("c", "p") and a_t[2] != b[2]:
                tipo = "pacote"
            else:
                tipo = "igual"
            por_rel[rel][tipo] += 1
            if tipo != "igual" and (limite is None or len(exemplos[rel]) < limite):
                exemplos[rel].append({"cve": c, "v1": a_t, "v2": b, "tipo": tipo})
    out = {}
    for rel, cont in por_rel.items():
        total = sum(cont.values())
        ok = cont["igual"] + cont["explicada_uct_retired"] + cont["explicada_fornecedor"]
        out[rel] = {"total": total, **cont, "pct": round(100 * cont["igual"] / max(total, 1), 2),
                    "pct_com_explicadas": round(100 * ok / max(total, 1), 2),
                    "exemplos": exemplos[rel]}
    return out


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="radar.paridade")
    sub = ap.add_subparsers(dest="modo", required=True)
    a = sub.add_parser("indice")
    a.add_argument("--v1", type=Path, required=True)
    a.add_argument("--serve", type=Path, required=True)
    a.add_argument("--downloads", type=Path, required=True)
    k = sub.add_parser("kev")
    k.add_argument("--exploradas", type=Path, required=True)
    k.add_argument("--serve", type=Path, required=True)
    args = ap.parse_args(argv)
    r = indice(args.v1, args.serve, args.downloads) if args.modo == "indice" else kev(args.exploradas, args.serve)
    json.dump(r, sys.stdout, ensure_ascii=False, indent=1, default=list)
    print()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
