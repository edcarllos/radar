"""Fase 0: mede uma fonte por execução e grava uma linha JSON em medicoes.jsonl.

Uso (dentro do container, com o limite de memória real):
    python -m radar.medir nvd|kev|epss|debian|ubuntu|redhat|msrc|uct|cvelist|nvd-cobertura

Mede tempo, pico de memória do processo (ru_maxrss), pico do cgroup (memory.peak, que inclui cache de
página) e o tamanho do banco depois de um checkpoint.
"""

import json
import os
import resource
import subprocess
import sys
import time
from collections import Counter
from compression import zstd
from datetime import UTC, datetime
from pathlib import Path

from . import banco, config, rede
from .fontes import debian, epss, kev, msrc, nvd, redhat, ubuntu


def _mb(n: float) -> float:
    return round(n / 2**20, 1)


def _pico_cgroup() -> float | None:
    try:
        return _mb(int(Path("/sys/fs/cgroup/memory.peak").read_text()))
    except (OSError, ValueError):
        return None


def _tamanho_banco(caminho: Path) -> float:
    return _mb(sum(p.stat().st_size for p in caminho.parent.glob(caminho.name + "*") if p.is_file()))


def uct(_con, downloads: Path) -> dict:
    pasta = downloads / "ubuntu-cve-tracker"
    if pasta.exists():
        subprocess.run(["git", "-C", str(pasta), "fetch", "--depth", "1", "-q", "origin"], check=True)  # noqa: S603,S607
        subprocess.run(["git", "-C", str(pasta), "reset", "--hard", "-q", "FETCH_HEAD"], check=True)  # noqa: S603,S607
    else:
        subprocess.run(  # noqa: S603
            ["git", "clone", "-q", "--depth", "1", "--single-branch", "https://git.launchpad.net/ubuntu-cve-tracker",  # noqa: S607
             str(pasta)],
            check=True,
        )
    tamanho = sum(p.stat().st_size for p in pasta.rglob("*") if p.is_file())
    ativos = sum(1 for _ in (pasta / "active").iterdir())
    return {"mb_no_disco": _mb(tamanho), "arquivos_active": ativos}


def cvelist(_con, downloads: Path) -> dict:
    arq = downloads / "cvelist-deltaLog.json"
    rede.baixar("https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/deltaLog.json", arq)
    d = json.loads(arq.read_bytes())
    return {"mb": _mb(arq.stat().st_size), "entradas": len(d) if isinstance(d, list) else None,
            "primeira": d[-1].get("fetchTime") if isinstance(d, list) and d else None}


def nvd_cobertura(con, _downloads: Path) -> dict:
    """Varre os registros da NVD: cobertura de SSVC, versões de CVSS, status e tamanho dos registros."""
    c = Counter()
    status = Counter()
    maior = 0
    bytes_json = bytes_zstd = 0
    for (blob,) in con.execute("SELECT dados FROM nvd_cve"):
        bruto = zstd.decompress(blob)
        bytes_zstd += len(blob)
        bytes_json += len(bruto)
        maior = max(maior, len(bruto))
        r = json.loads(bruto)
        m = r.get("metrics") or {}
        c["total"] += 1
        status[r.get("vulnStatus", "")] += 1
        for k in ("ssvcV203", "cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if m.get(k):
                c[k] += 1
        if not any(m.get(k) for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30")):
            c["sem_cvss3_ou_4"] += 1
        if r.get("configurations"):
            c["com_cpe"] += 1
        if r.get("cisaExploitAdd"):
            c["kev_na_nvd"] += 1
    kev_com_ssvc = None
    try:
        kev_ids = {x[0] for x in con.execute("SELECT cve FROM kev")}
        if kev_ids:
            kev_com_ssvc = 0
            for n, blob in con.execute("SELECT cve, dados FROM nvd_cve"):
                if n in kev_ids and b'"ssvcV203"' in zstd.decompress(blob):
                    kev_com_ssvc += 1
    except Exception:  # noqa: BLE001,S110 - tabela kev pode não existir neste banco
        kev_com_ssvc = None
    return {"contagens": dict(c), "status": dict(status), "maior_registro_kb": round(maior / 1024, 1),
            "json_gb": round(bytes_json / 2**30, 2), "zstd_gb": round(bytes_zstd / 2**30, 2),
            "kev_com_ssvc": kev_com_ssvc}


def serve(_con, _downloads: Path) -> dict:
    from . import publicar

    return publicar.reconstruir(config.DADOS / "serve.db", config.DADOS / "src" / "nvd.db",
                                config.DADOS / "src" / "sources.db")


def _nvd(con, _downloads: Path) -> dict:
    return nvd.incremental(con, nvd.Cliente(config.segredo("nvd_api_key")))


FONTES = {
    "nvd": _nvd,
    "kev": lambda con, d: kev.atualizar(con, d),
    "epss": lambda con, d: epss.atualizar(con, d),
    "debian": lambda con, d: debian.atualizar(con, d),
    "ubuntu": lambda con, d: ubuntu.atualizar(con, d),
    "redhat": lambda con, d: redhat.atualizar(con, d),
    "msrc": lambda con, d: msrc.atualizar(con, d),
    "uct": uct,
    "cvelist": cvelist,
    "nvd-cobertura": nvd_cobertura,
    "serve": serve,
}


def main(argv: list[str]) -> int:
    if len(argv) != 2 or argv[1] not in FONTES:
        print("uso: python -m radar.medir " + "|".join(FONTES), file=sys.stderr)
        return 2
    fonte = argv[1]
    con = banco.abrir(config.FONTES_DB)
    config.DOWNLOADS.mkdir(parents=True, exist_ok=True)
    inicio = datetime.now(UTC).isoformat(timespec="seconds")
    t0 = time.monotonic()
    erro = None
    try:
        r = FONTES[fonte](con, config.DOWNLOADS)
    except Exception as e:  # noqa: BLE001 - a medição registra a falha em vez de perder o resto
        r, erro = {}, f"{type(e).__name__}: {e}"
    segundos = round(time.monotonic() - t0, 1)
    con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    proprio = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024
    filhos = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss / 1024
    linha = {
        "fonte": fonte,
        "inicio": inicio,
        "segundos": segundos,
        "rss_max_mb": round(proprio, 1),
        "rss_filhos_mb": round(filhos, 1),
        "cgroup_pico_mb": _pico_cgroup(),
        "banco": str(config.FONTES_DB),
        "banco_mb": _tamanho_banco(config.FONTES_DB),
        "erro": erro,
        **r,
    }
    texto = json.dumps(linha, ensure_ascii=False, default=str)
    print(texto, flush=True)
    with open(config.MEDICOES, "a", encoding="utf-8") as f:
        f.write(texto + "\n")
    os.sync()
    return 1 if erro else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
