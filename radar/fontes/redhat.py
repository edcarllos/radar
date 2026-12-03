"""Red Hat: arquivo VEX (CSAF 2.0) completo em .tar.zst, lido em streaming um documento por vez.

Fase 0: mede o arquivo (tamanho, documentos, maior documento, tempo e memória) e extrai o estado por
(CVE, RHEL 8/9/10, pacote) para estimar o tamanho da tabela. A extração completa (módulos, EUS, RHSA)
fica para a fase 2. Incremental: changes.csv e deletions.csv.
"""

import json
import re
import tarfile
from collections.abc import Iterator
from compression import zstd
from pathlib import Path

from .. import banco, cve, rede

BASE = "https://security.access.redhat.com/data/csaf/v2/vex/"
MAJORS = ("8", "9", "10")
LIMITE_DOC = 256 * 1024 * 1024  # documento maior que isso é pulado e contado (a fase 2 usa ijson)
RE_MAJOR = re.compile(
    r"^(?:red_hat_enterprise_linux_|(?:BaseOS|AppStream|CRB|SAP|SAPHANA|HighAvailability|ResilientStorage|NFV|RT|"
    r"Supplementary)-)(\d+)\b"
)
RE_PACOTE = re.compile(r"^(.+?)-(\d+):(.+)$")
STATUS = {"fixed": "corrigido", "known_affected": "afetado", "known_not_affected": "nao_afetado",
          "under_investigation": "em_analise"}

ESQUEMA = """
CREATE TABLE IF NOT EXISTS rh_estado(
  cve INTEGER NOT NULL,
  major TEXT NOT NULL,
  pacote TEXT NOT NULL,
  status TEXT NOT NULL,
  versao TEXT NOT NULL,
  aviso TEXT NOT NULL,
  PRIMARY KEY(cve, major, pacote, status)
) WITHOUT ROWID;
"""


def _produto(pid: str) -> tuple[str, str, str] | None:
    m = RE_MAJOR.match(pid)
    if not m or m[1] not in MAJORS or ":" not in pid:
        return None
    resto = pid.split(":", 1)[1]
    p = RE_PACOTE.match(resto)
    if p:
        return m[1], p[1].rsplit(":", 1)[-1], p[3]
    return m[1], resto.rsplit("/", 1)[-1], ""


def linhas_doc(doc: dict) -> Iterator[tuple]:
    for v in doc.get("vulnerabilities") or []:
        try:
            n = cve.para_int(v.get("cve", ""))
        except ValueError:
            continue
        avisos = {}
        for r in v.get("remediations") or []:
            if r.get("category") == "vendor_fix":
                m = re.search(r"RH[SBE]A-\d{4}:\d+", r.get("url", "") or "")
                for pid in r.get("product_ids") or []:
                    avisos[pid] = m[0] if m else ""
        for chave, status in STATUS.items():
            for pid in (v.get("product_status") or {}).get(chave) or []:
                p = _produto(pid)
                if p:
                    yield (n, p[0], p[1], status, p[2] if status == "corrigido" else "", avisos.get(pid, ""))


def documentos(arq: Path, estat: dict) -> Iterator[dict]:
    with open(arq, "rb") as bruto, zstd.ZstdFile(bruto) as z, tarfile.open(fileobj=z, mode="r|") as tar:
        for m in tar:
            if not m.isfile() or not m.name.endswith(".json"):
                continue
            estat["documentos"] += 1
            estat["bytes_descomprimidos"] += m.size
            estat["maior_doc_mb"] = max(estat["maior_doc_mb"], round(m.size / 2**20, 1))
            if m.size > LIMITE_DOC:
                estat["pulados"] += 1
                continue
            f = tar.extractfile(m)
            if f is None:
                continue
            try:
                yield json.loads(f.read())
            except ValueError:
                estat["invalidos"] += 1


def atualizar(con, downloads: Path) -> dict:
    banco.preparar(con, ESQUEMA)
    nome = rede.obter(BASE + "archive_latest.txt").decode().strip()
    if not re.fullmatch(r"csaf_vex_\d{4}-\d{2}-\d{2}\.tar\.zst", nome):
        raise rede.ErroFonte(f"nome de arquivo VEX inesperado: {nome!r}")
    arq = downloads / "redhat-vex.tar.zst"
    rede.baixar(BASE + nome, arq, timeout=3600)
    estat = {"arquivo": nome, "documentos": 0, "bytes_descomprimidos": 0, "maior_doc_mb": 0.0, "pulados": 0,
             "invalidos": 0}
    n = 0
    with banco.transacao(con):
        con.execute("DELETE FROM rh_estado")
        lote = []
        for doc in documentos(arq, estat):
            lote.extend(linhas_doc(doc))
            if len(lote) >= 20_000:
                con.executemany("INSERT OR REPLACE INTO rh_estado VALUES(?,?,?,?,?,?)", lote)
                n, lote = n + len(lote), []
        con.executemany("INSERT OR REPLACE INTO rh_estado VALUES(?,?,?,?,?,?)", lote)
        n += len(lote)
    estat["bytes_descomprimidos_gb"] = round(estat.pop("bytes_descomprimidos") / 2**30, 2)
    return {"linhas": n, **estat}
