"""Ubuntu: OVAL de CVEs da Canonical (versões corrigidas, como na v1) e VEX da Canonical (estados em aberto).

- OVAL (`com.ubuntu.<codinome>.cve.oval.xml.bz2`), lido em streaming com o parser da v1: dá, por pacote-fonte,
  a versão corrigida (c), a corrigida só no Ubuntu Pro (p), os kernels por variante (K) e o "pode precisar de
  correção" (u), sem distinguir sem correção, adiado e em triagem.
- VEX (`vex-all.tar.xz`, OpenVEX gerado do Ubuntu CVE Tracker): faz essa distinção, como o UCT fazia na v1.
  O clone do UCT pelo Launchpad falhou na fase 0 (503); o VEX traz os mesmos estados.
  Também traz os avisos USN, que a v1 juntava ao OVAL (o OVAL pode atrasar em relação aos avisos).
"""

import bz2
import contextlib
import json
import re
import tarfile
import xml.etree.ElementTree as ET  # noqa: S405 - arquivos oficiais da Canonical; o expat não resolve entidades externas
from collections.abc import Iterator
from pathlib import Path
from urllib.parse import unquote

from .. import banco, cve, rede

URL_OVAL = "https://security-metadata.canonical.com/oval/com.ubuntu.{codinome}.cve.oval.xml.bz2"
URL_VEX = "https://security-metadata.canonical.com/vex/vex-all.tar.xz"
RELEASES = {"focal": "u2004", "jammy": "u2204", "noble": "u2404", "resolute": "u2604"}
NS = "{http://oval.mitre.org/XMLSchema/oval-definitions-5}"
RE_PKG = re.compile(r"^[a-z0-9][a-z0-9+.-]{0,62}$")
RE_VER = re.compile(r"^[0-9][0-9A-Za-z.+~:-]{0,80}$")
RX_SRC = re.compile(
    r"^(\S+) source package in (esm-\w+/)?\w+, (is affected and has been fixed|might be affected and may need fixing)"
    r"(?:\s*\(note: '([^']*)'\))?"
)
RX_KER = re.compile(r"^'(\S+)' kernel in \w+ was vulnerable but has been fixed \(note: '([^']*)'\)")
RX_PURL = re.compile(r"^pkg:deb/ubuntu/([^@?]+)@([^?]+)\?(.*)$")

ESQUEMA = """
CREATE TABLE IF NOT EXISTS ubu_oval(
  cve INTEGER NOT NULL,
  release TEXT NOT NULL,
  tipo TEXT NOT NULL,       -- P pacote-fonte, K kernel por variante
  pacote TEXT NOT NULL,
  estado TEXT NOT NULL,     -- c corrigido, p só Ubuntu Pro, u pode precisar de correção
  versao TEXT NOT NULL,     -- '-' quando não há
  PRIMARY KEY(release, tipo, pacote, estado, versao, cve)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS ubu_prio(cve INTEGER NOT NULL, release TEXT NOT NULL, prioridade TEXT NOT NULL,
  nota TEXT NOT NULL, PRIMARY KEY(cve, release)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS ubu_vex(
  cve INTEGER NOT NULL,
  release TEXT NOT NULL,
  pacote TEXT NOT NULL,
  estado TEXT NOT NULL,     -- a sem correção, d adiado ou não será corrigido, t em triagem
  PRIMARY KEY(cve, release, pacote)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS ubu_usn(
  usn TEXT NOT NULL,
  publicado TEXT NOT NULL,
  release TEXT NOT NULL,
  pacote TEXT NOT NULL,
  versao TEXT NOT NULL,
  cve INTEGER NOT NULL,
  PRIMARY KEY(usn, release, pacote, versao, cve)
) WITHOUT ROWID;
"""


# ---------- OVAL ----------
def ler_oval(caminho: Path, release: str, prios: dict) -> Iterator[tuple]:
    with bz2.open(caminho) as f:
        for _, el in ET.iterparse(f, events=("end",)):  # noqa: S314
            if el.tag != NS + "definition":
                continue
            cves = []
            for c in el.iter(NS + "cve"):
                try:
                    n = cve.para_int((c.text or "").strip())
                except ValueError:
                    continue
                cves.append(n)
                if c.get("priority") or c.get("cvss_score"):
                    prios[n] = (c.get("priority") or "", c.get("cvss_score") or "")
            for cr in el.iter(NS + "criterion"):
                com = cr.get("comment", "")
                m = RX_SRC.match(com)
                if m:
                    if not RE_PKG.match(m[1]):
                        continue
                    if m[3].startswith("is affected and has been fixed"):
                        if not (m[4] and RE_VER.match(m[4])):
                            continue
                        estado, versao = ("p" if m[2] else "c"), m[4]
                    else:
                        estado, versao = "u", "-"
                    for n in cves:
                        yield (n, release, "P", m[1], estado, versao)
                    continue
                m = RX_KER.match(com)
                if m and RE_PKG.match(m[1]) and RE_VER.match(m[2]):
                    for n in cves:
                        yield (n, release, "K", m[1], "c", m[2])
            el.clear()


# ---------- VEX ----------
def _produto(pid: str) -> tuple[str, str, str] | None:
    """purl -> (release, pacote-fonte, versão) para fontes (arch=source) das versões acompanhadas.
    Devolve release com prefixo "esm:" quando a distro é esm-*/<codinome> (Ubuntu Pro)."""
    m = RX_PURL.match(pid)
    if not m:
        return None
    q = dict(p.split("=", 1) for p in m[3].split("&") if "=" in p)
    if q.get("arch") != "source":
        return None
    distro = unquote(q.get("distro", ""))
    pro = "/" in distro
    cod = distro.rsplit("/", 1)[-1]
    if cod not in RELEASES or (pro and not distro.split("/", 1)[0].startswith("esm-")):
        return None
    pacote, versao = unquote(m[1]), unquote(m[2])
    if not RE_PKG.match(pacote):
        return None
    return ("esm:" if pro else "") + RELEASES[cod], pacote, versao


def estado_vex(status: str, texto: str) -> str | None:
    """Estado em aberto do UCT a partir do texto do VEX (mesmos códigos da v1: needed/pending -> a,
    deferred/ignored -> d, needs-triage -> t)."""
    texto = texto.lower()
    if status == "not_affected":
        return "n"
    if status == "under_investigation":
        return "d" if "deferred" in texto else "t"
    if status == "affected":
        if "decided to not fix" in texto or "no longer supported" in texto or "deferred" in texto:
            return "d"
        return "a"
    return None


def ler_vex(caminho: Path, estat: dict, usns: list) -> Iterator[tuple]:
    """Lê o tar.xz inteiro uma vez, em streaming: gera os estados em aberto (a, d, t) e junta os avisos USN em
    `usns`. Não guarda "não afetado": a publicação não usa (como o UCT na v1)."""
    with tarfile.open(caminho, "r|xz") as tar:
        for m in tar:
            if not m.isfile() or not m.name.endswith(".json"):
                continue
            nome = m.name.rsplit("/", 1)[-1][:-5]
            tipo = "cve" if "/cve/" in m.name else "usn" if "/usn/" in m.name else None
            if tipo is None:
                continue
            f = tar.extractfile(m)
            try:
                doc = json.loads(f.read()) if f else {}
            except ValueError:
                estat["invalidos"] += 1
                continue
            estat[tipo] += 1
            if tipo == "cve":
                try:
                    n = cve.para_int(nome)
                except ValueError:
                    continue
                for s in doc.get("statements") or []:
                    est = estado_vex(s.get("status", ""), s.get("action_statement") or s.get("status_notes") or "")
                    if est not in ("a", "d", "t"):
                        continue
                    for p in s.get("products") or []:
                        r = _produto(p.get("@id", ""))
                        if r and not r[0].startswith("esm:"):  # como o UCT na v1: só a versão "comum"
                            yield (n, r[0], r[1], est)
            else:
                if not re.fullmatch(r"USN-\d{3,5}-\d{1,2}", nome):
                    continue
                for s in doc.get("statements") or []:
                    if s.get("status") != "fixed":
                        continue
                    cves = []
                    for a in (s.get("vulnerability") or {}).get("aliases") or []:
                        with contextlib.suppress(ValueError):
                            cves.append(cve.para_int(a))
                    quando = str(s.get("timestamp") or "")[:19]
                    for p in s.get("products") or []:
                        r = _produto(p.get("@id", ""))
                        if r and RE_VER.match(r[2]):
                            rel = r[0].removeprefix("esm:")
                            usns.extend((nome, quando, rel, r[1], r[2], c) for c in cves)
    if estat["cve"] < 1000:  # dentro da transação de quem consome: nada é gravado
        raise rede.ErroFonte(f"VEX da Canonical com só {estat['cve']} documentos de CVE")


def atualizar(con, downloads: Path) -> dict:
    banco.preparar(con, ESQUEMA)
    out: dict = {"oval": {}}
    for codinome, rel in RELEASES.items():
        arq = downloads / f"ubuntu-{codinome}.oval.xml.bz2"
        mudou = rede.baixar(URL_OVAL.format(codinome=codinome), arq)
        if not mudou and con.execute("SELECT 1 FROM ubu_oval WHERE release=? LIMIT 1", (rel,)).fetchone():
            continue
        prios: dict = {}
        cols = ("cve", "release", "tipo", "pacote", "estado", "versao")
        r = banco.substituir(con, "ubu_oval", cols, ler_oval(arq, rel, prios), "ubuntu", onde="release=?",
                             args=(rel,))
        banco.substituir(con, "ubu_prio", ("cve", "release", "prioridade", "nota"),
                         ((n, rel, p, s) for n, (p, s) in prios.items()), "ubuntu", onde="release=?", args=(rel,))
        out["oval"][rel] = r
    arq = downloads / "ubuntu-vex.tar.xz"
    mudou = rede.baixar(URL_VEX, arq, timeout=1800)
    if mudou or not con.execute("SELECT 1 FROM ubu_vex LIMIT 1").fetchone():
        estat = {"cve": 0, "usn": 0, "invalidos": 0}
        usns: list = []
        out["vex"] = banco.substituir(con, "ubu_vex", ("cve", "release", "pacote", "estado"),
                                      ler_vex(arq, estat, usns), "ubuntu")
        out["usn"] = banco.substituir(con, "ubu_usn", ("usn", "publicado", "release", "pacote", "versao", "cve"),
                                      usns, "ubuntu")
        out["documentos"] = estat
    return out
