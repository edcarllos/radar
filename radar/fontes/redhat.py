"""Red Hat: VEX (CSAF 2.0), dados de segurança da Red Hat sob CC BY 4.0 (atribuição e link para o original).

Mesmas regras da v1 (que lia a API Hydra), reproduzidas sobre o VEX:
- Só o RHEL "comum" 8, 9 e 10: a plataforma vale se o CPE dela for `enterprise_linux:<N>` (com ou sem `.x`) nos
  canais baseos, appstream, crb e afins. Ficam de fora EUS, AUS, TUS, E4S, SAP, tempo real e NFV.
- Corrigido: o pacote-fonte (`.src`) e a versão `época:versão-release`, com o RHSA. Pacotes de módulo
  (`php:8.2`...) ficam de fora, como na v1.
- Em aberto (`known_affected`): "Will not fix" e "Out of support scope" viram d; o resto (Affected, Fix deferred,
  em análise) vira a. `known_not_affected` vira n.
- Carga completa pelo arquivo `.tar.zst` (cerca de 450 MB); depois, só os documentos listados em `changes.csv`
  e `deletions.csv` desde a última leitura.

Uma linha por (CVE, RHEL, pacote, estado), com a maior versão corrigida (comparação RPM).
"""

import csv
import io
import json
import re
import tarfile
from collections.abc import Iterable, Iterator
from compression import zstd
from pathlib import Path

from .. import banco, cve, rede, versoes

BASE = "https://security.access.redhat.com/data/csaf/v2/vex/"
RE_CPE_EL = re.compile(r"^cpe:/[oa]:redhat:enterprise_linux:(8|9|10)(?:\.\d+)?"
                       r"(?:::(?:baseos|appstream|crb|codeready_builder|highavailability|resilientstorage|"
                       r"supplementary))?$")
RE_SRC = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._+-]{0,99}?)-(\d{1,6}):([0-9A-Za-z._+~^]{1,80})-"
                    r"([0-9A-Za-z._+~^]{1,100})\.src$")
RE_NOME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,99}$")
RE_AVISO = re.compile(r"RHSA-\d{4}:\d{3,6}")
RE_DOC = re.compile(r"^\d{4}/cve-\d{4}-\d{4,7}\.json$")
LIMITE_DOC = 256 * 1024 * 1024
MAX_INCREMENTAL = 5000  # mais documentos alterados que isso: recarrega o arquivo completo

ESQUEMA = """
CREATE TABLE IF NOT EXISTS rh_estado(
  cve INTEGER NOT NULL,
  major TEXT NOT NULL,
  pacote TEXT NOT NULL,
  estado TEXT NOT NULL,      -- c corrigido, a afetado, d não será corrigido / fora do escopo, n não afetado
  versao TEXT NOT NULL,      -- época:versão-release (só em c)
  aviso TEXT NOT NULL,       -- RHSA (só em c)
  PRIMARY KEY(cve, major, pacote, estado)
) WITHOUT ROWID;
"""
COLUNAS = ("cve", "major", "pacote", "estado", "versao", "aviso")


def _plataformas(doc: dict) -> dict[str, str]:
    """product_id da plataforma -> major, para as plataformas do RHEL comum."""
    out = {}

    def andar(ramos):
        for b in ramos or []:
            p = b.get("product") or {}
            cpe = (p.get("product_identification_helper") or {}).get("cpe") or ""
            m = RE_CPE_EL.match(cpe)
            if m and p.get("product_id"):
                out[p["product_id"]] = m[1]
            andar(b.get("branches"))

    andar((doc.get("product_tree") or {}).get("branches"))
    return out


def linhas_doc(doc: dict) -> Iterator[tuple]:
    plat = _plataformas(doc)
    if not plat:
        return
    for v in doc.get("vulnerabilities") or []:
        try:
            n = cve.para_int(v.get("cve", ""))
        except ValueError:
            continue
        aviso, sem_correcao = {}, {}
        for r in v.get("remediations") or []:
            cat = r.get("category")
            if cat == "vendor_fix":
                m = RE_AVISO.search(r.get("url") or "") or RE_AVISO.search(r.get("details") or "")
                for pid in r.get("product_ids") or []:
                    aviso[pid] = m[0] if m else ""
            elif cat == "no_fix_planned":
                for pid in r.get("product_ids") or []:
                    sem_correcao[pid] = "d"
        consolidado: dict[tuple, tuple] = {}
        st = v.get("product_status") or {}
        for pid in st.get("fixed") or []:
            base, _, comp = pid.partition(":")
            major = plat.get(base)
            m = RE_SRC.match(comp) if major else None
            if not m:
                continue
            evr = f"{m[2]}:{m[3]}-{m[4]}"
            chave = (major, m[1], "c")
            atual = consolidado.get(chave)
            if atual is None or versoes.cmp_evr(evr, atual[0]) > 0:
                consolidado[chave] = (evr, aviso.get(pid, ""))
        for chave_st, padrao in (("known_affected", "a"), ("under_investigation", "a"), ("known_not_affected", "n")):
            por_major: dict[str, list[tuple[str, str]]] = {}
            for pid in st.get(chave_st) or []:
                base, _, comp = pid.partition(":")
                major = plat.get(base)
                if major and "::" not in comp:  # pacote de módulo: fora, como na v1
                    por_major.setdefault(major, []).append((pid, comp))
            for major, itens in por_major.items():
                # o VEX lista binários e o .src; a Hydra (v1) listava o componente: fica só o .src quando há
                fontes = [(p, c) for p, c in itens if c.endswith(".src")] or itens
                for pid, comp in fontes:
                    nome = comp.removesuffix(".src")
                    if not RE_NOME.match(nome):
                        continue
                    estado = sem_correcao.get(pid, padrao) if padrao == "a" else padrao
                    consolidado.setdefault((major, nome, estado), ("", ""))
        for (major, nome, estado), (evr, av) in consolidado.items():
            yield (n, major, nome, estado, evr, av)


def _documentos_arquivo(arq: Path, estat: dict) -> Iterator[dict]:
    with open(arq, "rb") as bruto, zstd.ZstdFile(bruto) as z, tarfile.open(fileobj=z, mode="r|") as tar:
        for m in tar:
            if not m.isfile() or not m.name.endswith(".json"):
                continue
            estat["documentos"] += 1
            if m.size > LIMITE_DOC:
                estat["pulados"] += 1
                continue
            f = tar.extractfile(m)
            try:
                yield json.loads(f.read()) if f else {}
            except ValueError:
                estat["invalidos"] += 1


def _carga_completa(con, downloads: Path) -> dict:
    nome = rede.obter(BASE + "archive_latest.txt").decode().strip()
    if not re.fullmatch(r"csaf_vex_\d{4}-\d{2}-\d{2}\.tar\.zst", nome):
        raise rede.ErroFonte(f"nome de arquivo VEX inesperado: {nome!r}")
    arq = downloads / "redhat-vex.tar.zst"
    rede.baixar(BASE + nome, arq, timeout=3600, condicional=False)
    estat = {"arquivo": nome, "documentos": 0, "pulados": 0, "invalidos": 0}

    def linhas():
        for doc in _documentos_arquivo(arq, estat):
            yield from linhas_doc(doc)

    r = banco.substituir(con, "rh_estado", COLUNAS, linhas(), "redhat")
    if estat["documentos"] < 10_000:
        raise rede.ErroFonte(f"arquivo VEX da Red Hat com só {estat['documentos']} documentos")
    # o arquivo é de "hoje de manhã": changes.csv cobre o que mudou depois disso
    data = nome[len("csaf_vex_"):-len(".tar.zst")]
    with banco.transacao(con):
        banco.gravar_cursor(con, "redhat.desde", data + "T00:00:00+00:00")
    arq.unlink(missing_ok=True)  # 450 MB que não servem mais
    return {"modo": "completo", **estat, **r}


def _ler_csv(dados: bytes) -> list[tuple[str, str]]:
    out = []
    for linha in csv.reader(io.StringIO(dados.decode("utf-8", "replace"))):
        if len(linha) >= 2 and RE_DOC.match(linha[0]):
            out.append((linha[0], linha[1]))
    return out


def _incremental(con, desde: str) -> dict | None:
    mudancas = [x for x in _ler_csv(rede.obter(BASE + "changes.csv")) if x[1] > desde]
    apagados = [x for x in _ler_csv(rede.obter(BASE + "deletions.csv")) if x[1] > desde]
    if len(mudancas) > MAX_INCREMENTAL:
        return None
    novo_desde = max([desde, *(t for _, t in mudancas + apagados)])
    docs = sorted({p for p, _ in mudancas})
    alterados = 0
    for caminho in docs:
        doc = json.loads(rede.obter(BASE + caminho))
        n = cve.para_int(caminho.rsplit("/", 1)[-1][:-5].upper())
        alterados += _trocar_cve(con, n, list(linhas_doc(doc)))
    for caminho, _ in apagados:
        n = cve.para_int(caminho.rsplit("/", 1)[-1][:-5].upper())
        alterados += _trocar_cve(con, n, [])
    with banco.transacao(con):
        banco.gravar_cursor(con, "redhat.desde", novo_desde)
    return {"modo": "incremental", "documentos": len(docs), "apagados": len(apagados), "alterados": alterados}


def _trocar_cve(con, n: int, linhas: Iterable[tuple]) -> int:
    linhas = sorted(set(linhas))
    with banco.transacao(con):
        antes = con.execute(f"SELECT {', '.join(COLUNAS)} FROM rh_estado WHERE cve=? ORDER BY 1,2,3,4,5,6",
                            (n,)).fetchall()
        if [tuple(x) for x in antes] == linhas:
            return 0
        con.execute("DELETE FROM rh_estado WHERE cve=?", (n,))
        con.executemany(f"INSERT OR REPLACE INTO rh_estado VALUES({','.join('?' * 6)})", linhas)
        con.execute("INSERT OR IGNORE INTO alterado(fonte, cve) VALUES('redhat', ?)", (n,))
    return 1


def atualizar(con, downloads: Path) -> dict:
    banco.preparar(con, ESQUEMA)
    desde = banco.ler_cursor(con, "redhat.desde")
    if desde and con.execute("SELECT 1 FROM rh_estado LIMIT 1").fetchone():
        r = _incremental(con, desde)
        if r is not None:
            return r
    return _carga_completa(con, downloads)
