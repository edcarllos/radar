"""Correção por versão de sistema: as linhas por pacote e o "pior caso" por (CVE, versão), com as regras da v1.

Linhas por pacote (tabela `distro` do serve.db), códigos em `distros.py`:
- Debian (índice completo da v1): corrigido com versão válida -> c; "unimportant" e "fixed_version 0" ficam de
  fora do índice (0 vira n, para a página do CVE); "undetermined" -> t; "nodsa" ou "end-of-life" -> d; resto -> a.
- Ubuntu: c, p e kernels (K) do OVAL; o "pode precisar de correção" do OVAL recebe o estado do VEX (a, d, t),
  e t quando o VEX não diz (como o UCT na v1); mais as versões dos 320 avisos USN mais recentes.
- RHEL: o estado consolidado do VEX; pacotes mingw* e *-doc ficam de fora (v1).
- Windows Server: o KB da atualização cumulativa e o build corrigido (o menor); sem build no guia, o build vem do
  histórico de atualizações; sem build conhecido, nada (v1).

Pior caso (tabela `cve_distro`, o "so" da exploradas.json da v1):
- Debian e Ubuntu: entre as linhas na ordem do índice da v1 (pacotes por pacote, estado e versão; depois os
  kernels), a primeira com o pior estado na ordem a < u < t < d < p < c.
- RHEL: a se algum pacote está afetado; senão d se algum não será corrigido; senão c com a maior versão.
- Windows: c com o build.
"""

import functools
import re
from collections.abc import Iterator

from . import distros, versoes

RE_VER = re.compile(r"^[0-9][0-9A-Za-z.+~:-]{0,80}$")
RE_BUILD = re.compile(r"^10\.0\.(\d{5})\.(\d{1,6})$")
ORDEM_V1 = {"a": 0, "u": 1, "t": 2, "d": 3, "p": 4, "c": 5}
USNS_RECENTES = 320  # a v1 lia 16 páginas de 20 avisos
CODINOME = {v["codinome"]: k for k, v in distros.VERSOES.items() if "codinome" in v}

ESQUEMA = """
CREATE TABLE distro(cve INTEGER NOT NULL, rel TEXT NOT NULL, tipo TEXT NOT NULL, pacote TEXT NOT NULL,
  estado TEXT NOT NULL, versao TEXT NOT NULL, aviso TEXT NOT NULL,
  PRIMARY KEY(cve, rel, tipo, pacote, estado, versao)) WITHOUT ROWID;
CREATE TABLE cve_distro(cve INTEGER NOT NULL, rel TEXT NOT NULL, estado TEXT NOT NULL, versao TEXT NOT NULL,
  pacote TEXT NOT NULL, PRIMARY KEY(cve, rel)) WITHOUT ROWID;
"""
INDICES = "CREATE INDEX cve_distro_rel ON cve_distro(rel, estado, cve);"


def _tem(src, tabela: str) -> bool:
    return src.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (tabela,)).fetchone() is not None


# ---------- Debian ----------
def codigo_debian(status: str, urgencia: str, versao: str, nodsa: str) -> str | None:
    if status == "resolved":
        if versao == "0":
            return "n"
        return "c" if versao and RE_VER.match(versao) else None
    if urgencia == "unimportant":
        return None
    if status == "undetermined":
        return "t"
    if nodsa or urgencia == "end-of-life":
        return "d"
    return "a"


def linhas_debian(src, rel: str) -> Iterator[tuple]:
    """(cve, tipo, pacote, estado, versão, aviso), já na ordem do índice da v1."""
    linhas = []
    for n, pkg, st, urg, ver, nodsa in src.execute(
            "SELECT cve, pacote, status, urgencia, versao, nodsa FROM deb_estado WHERE release=?", (rel,)):
        cod = codigo_debian(st, urg, ver, nodsa)
        if cod:
            linhas.append((n, "P", pkg, cod, ver if cod == "c" else "-", ""))
    linhas.sort(key=lambda x: (x[2], x[3], x[4]))
    yield from linhas


# ---------- Ubuntu ----------
def linhas_ubuntu(src, rel: str) -> Iterator[tuple]:
    vex = {}
    if _tem(src, "ubu_vex"):
        vex = {(n, p): e for n, p, e in src.execute("SELECT cve, pacote, estado FROM ubu_vex WHERE release=?", (rel,))}
    padrao = "t" if vex else "u"
    avisos: dict[tuple[str, str], str] = {}
    extras = []
    if _tem(src, "ubu_usn"):
        for usn, pkg, ver in src.execute(
                "SELECT usn, pacote, versao FROM ubu_usn WHERE release=? ORDER BY publicado, usn", (rel,)):
            avisos[(pkg, ver)] = usn
        recentes = [u for (u,) in src.execute(
            "SELECT usn FROM ubu_usn GROUP BY usn ORDER BY max(publicado) DESC, usn DESC LIMIT ?", (USNS_RECENTES,))]
        if recentes:
            marcas = ",".join("?" * len(recentes))
            for n, pkg, ver in src.execute(
                    f"SELECT DISTINCT cve, pacote, versao FROM ubu_usn WHERE release=? AND usn IN ({marcas})",
                    (rel, *recentes)):
                if RE_VER.match(ver):
                    extras.append((n, "P", pkg, "p" if "esm" in ver else "c", ver))
    pacotes, kernels = set(extras), set()
    if _tem(src, "ubu_oval"):
        for n, tipo, pkg, est, ver in src.execute(
                "SELECT cve, tipo, pacote, estado, versao FROM ubu_oval WHERE release=?", (rel,)):
            if tipo == "K":
                kernels.add((n, "K", pkg, "c", ver))
            elif est == "u":
                pacotes.add((n, "P", pkg, vex.get((n, pkg)) if vex.get((n, pkg)) in ("a", "d", "t") else padrao, "-"))
            else:
                pacotes.add((n, "P", pkg, est, ver))
    for grupo in (pacotes, kernels):
        for n, tipo, pkg, est, ver in sorted(grupo, key=lambda x: (x[2], x[3], x[4], x[0])):
            yield (n, tipo, pkg, est, ver, avisos.get((pkg, ver), "") if est in ("c", "p") else "")


# ---------- RHEL ----------
def _rh_ignorar(nome: str) -> bool:
    return nome.startswith("mingw") or nome.endswith("-doc")


def linhas_rhel(src, major: str) -> Iterator[tuple]:
    for n, pkg, est, ver, aviso in src.execute(
            "SELECT cve, pacote, estado, versao, aviso FROM rh_estado WHERE major=? ORDER BY cve, pacote, estado",
            (major,)):
        if not _rh_ignorar(pkg):
            yield (n, "P", pkg, est, ver or "-", aviso)


def pior_rhel(linhas: list[tuple]) -> tuple[str, str, str] | None:
    abertos = [x for x in linhas if x[3] == "a"]
    if abertos:
        return "a", "-", abertos[0][2]
    nao = [x for x in linhas if x[3] == "d"]
    if nao:
        return "d", "-", nao[0][2]
    fix = [x for x in linhas if x[3] == "c"]
    if fix:
        m = max(fix, key=functools.cmp_to_key(lambda a, b: versoes.cmp_evr(a[4], b[4])))
        return "c", m[4], m[2]
    return None


# ---------- Windows Server ----------
def _t(b: str) -> tuple[int, ...]:
    return tuple(int(x) for x in b.split("."))


def linhas_windows(src, versao: str, build_major: str) -> Iterator[tuple]:
    mapa = {}
    if _tem(src, "ms_build"):
        mapa = {kb: b for kb, b in src.execute("SELECT kb, build FROM ms_build WHERE major=?", (build_major,))}
    por_cve: dict[int, list[tuple[str, str, str]]] = {}
    for n, kb, build, sub in src.execute(
            "SELECT cve, kb, build, subtipo FROM ms_fix WHERE versao=? ORDER BY cve, produto, kb", (versao,)):
        por_cve.setdefault(n, []).append((kb, build, sub))
    for n, itens in por_cve.items():
        cumulativas = [x for x in itens if x[2] == "Security Update"] or itens
        validos = []
        for kb, build, _ in cumulativas:
            m = RE_BUILD.match(build)
            if m and m[1] == build_major:
                validos.append((kb, build))
        if not validos:
            for kb, _, _ in cumulativas:
                b = mapa.get(kb, "")
                m = RE_BUILD.match(b)
                if m and m[1] == build_major:
                    validos.append((kb, b))
        if validos:
            kb, build = min(validos, key=lambda x: _t(x[1]))
            yield (n, "P", "KB" + kb, "c", build, "KB" + kb)


# ---------- montagem ----------
def montar(src, con) -> dict:
    """Grava `distro` e `cve_distro` no serve.db (`con`), lendo as tabelas das fontes (`src`)."""
    con.executescript(ESQUEMA)
    contagem = {}
    for rel, info in distros.VERSOES.items():
        fam = info["familia"]
        if fam == "debian" and _tem(src, "deb_estado"):
            linhas = linhas_debian(src, rel)
        elif fam == "ubuntu" and _tem(src, "ubu_oval"):
            linhas = linhas_ubuntu(src, rel)
        elif fam == "rhel" and _tem(src, "rh_estado"):
            linhas = linhas_rhel(src, info["major"])
        elif fam == "windows" and _tem(src, "ms_fix"):
            linhas = linhas_windows(src, info["versao"], info["build"])
        else:
            continue
        pior: dict[int, tuple] = {}
        por_cve_rh: dict[int, list] = {}
        buf, n = [], 0
        for x in linhas:
            buf.append((x[0], rel, *x[1:]))
            n += 1
            if fam == "rhel":
                por_cve_rh.setdefault(x[0], []).append(x)
            elif x[3] in ORDEM_V1:
                atual = pior.get(x[0])
                if atual is None or ORDEM_V1[x[3]] < ORDEM_V1[atual[0]]:
                    pior[x[0]] = (x[3], x[4], x[2])
            if len(buf) >= 20_000:
                con.executemany("INSERT OR IGNORE INTO distro VALUES(?,?,?,?,?,?,?)", buf)
                buf.clear()
        con.executemany("INSERT OR IGNORE INTO distro VALUES(?,?,?,?,?,?,?)", buf)
        if fam == "rhel":
            for c, ls in por_cve_rh.items():
                p = pior_rhel(ls)
                if p:
                    pior[c] = p
        con.executemany("INSERT INTO cve_distro VALUES(?,?,?,?,?)",
                        ((c, rel, e, v, p) for c, (e, v, p) in pior.items()))
        contagem[rel] = {"linhas": n, "cves": len(pior)}
    return contagem
