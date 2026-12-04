"""state.db: o que não dá para recriar a partir das fontes (coletas, eventos, histórico). Entra no backup."""

import json
import os
from pathlib import Path

from . import banco

ESQUEMA = """
-- itens curados: primeira vez que o Radar viu cada item, última mudança de conteúdo e a revisão (como na v1)
CREATE TABLE IF NOT EXISTS item_estado(
  id TEXT PRIMARY KEY,
  coletado_em TEXT NOT NULL,
  atualizado_em TEXT NOT NULL,
  revisao TEXT NOT NULL,
  cves TEXT NOT NULL            -- JSON
);
CREATE TABLE IF NOT EXISTS coleta(
  id INTEGER PRIMARY KEY,
  inicio TEXT NOT NULL,
  fim TEXT,
  motivo TEXT NOT NULL,          -- agenda | pedido | inicial
  fontes TEXT NOT NULL DEFAULT '{}',   -- resultado por fonte (JSON)
  publicada INTEGER NOT NULL DEFAULT 0,
  geracao INTEGER
);
CREATE TABLE IF NOT EXISTS evento(
  id INTEGER PRIMARY KEY,
  coleta INTEGER NOT NULL REFERENCES coleta(id),
  quando TEXT NOT NULL,
  fonte TEXT NOT NULL,
  tipo TEXT NOT NULL,
  cve INTEGER NOT NULL,
  detalhe TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS evento_quando ON evento(quando DESC);
CREATE INDEX IF NOT EXISTS evento_cve ON evento(cve);
CREATE TABLE IF NOT EXISTS fonte(
  nome TEXT PRIMARY KEY,
  ultima_tentativa TEXT,
  ultimo_ok TEXT,
  erro TEXT,
  info TEXT NOT NULL DEFAULT '{}'
);
"""


def abrir(caminho: Path):
    con = banco.abrir(caminho)
    con.executescript(ESQUEMA)
    return con


def copiar(con, destino: Path) -> None:
    """Cópia consistente (VACUUM INTO) para o backup do servidor; troca atômica, nunca fica pela metade."""
    destino.parent.mkdir(parents=True, exist_ok=True)
    tmp = destino.with_suffix(".tmp")
    tmp.unlink(missing_ok=True)
    con.execute("VACUUM INTO ?", (str(tmp),))
    os.replace(tmp, destino)


def iniciar_coleta(con, inicio: str, motivo: str) -> int:
    return con.execute("INSERT INTO coleta(inicio, motivo) VALUES(?, ?)", (inicio, motivo)).lastrowid


def registrar_fonte(con, nome: str, quando: str, erro: str | None, info: dict) -> None:
    con.execute(
        "INSERT INTO fonte(nome, ultima_tentativa, ultimo_ok, erro, info) VALUES(?, ?, ?, ?, ?) "
        "ON CONFLICT(nome) DO UPDATE SET ultima_tentativa=excluded.ultima_tentativa, "
        "ultimo_ok=coalesce(excluded.ultimo_ok, fonte.ultimo_ok), erro=excluded.erro, "
        "info=CASE WHEN excluded.erro IS NULL THEN excluded.info ELSE fonte.info END",
        (nome, quando, None if erro else quando, erro, json.dumps(info, ensure_ascii=False, default=str)),
    )


def fontes(con) -> list[dict]:
    cols = ("nome", "ultima_tentativa", "ultimo_ok", "erro", "info")
    return [dict(zip(cols, r, strict=True)) | {"info": json.loads(r[4])}
            for r in con.execute(f"SELECT {', '.join(cols)} FROM fonte ORDER BY nome")]


def itens_anteriores(con) -> dict:
    return {i: {"coletado_em": c, "atualizado_em": a, "revisao": r, "cves": json.loads(v)}
            for i, c, a, r, v in con.execute("SELECT id, coletado_em, atualizado_em, revisao, cves FROM item_estado")}


def gravar_itens(con, novo: dict) -> None:
    with banco.transacao(con):
        con.executemany("INSERT OR REPLACE INTO item_estado VALUES(?,?,?,?,?)",
                        [(i, x["coletado_em"], x["atualizado_em"], x["revisao"], json.dumps(x["cves"]))
                         for i, x in novo.items()])


def semear_itens(con, vulns: dict) -> int:
    """Primeira vista de cada item a partir do vulns.json da v1 (só ids ainda sem estado)."""
    n = 0
    with banco.transacao(con):
        for it in vulns.get("itens", []):
            if not it.get("id") or not it.get("coletado_em"):
                continue
            n += con.execute("INSERT OR IGNORE INTO item_estado VALUES(?,?,?,?,?)",
                             (it["id"], it["coletado_em"], it.get("atualizado_em") or it["coletado_em"],
                              it.get("revisao") or "", json.dumps(it.get("cves") or []))).rowcount
    return n


def gravar_relatorios(con, novos: dict) -> None:
    """Congela os meses fechados: um mês gravado aqui não é recalculado (URL permanente, mesmo conteúdo)."""
    from . import relatorio
    con.executescript(relatorio.ESQUEMA_ESTADO)
    with banco.transacao(con):
        con.executemany("INSERT OR IGNORE INTO relatorio VALUES(?,?,?)",
                        [(m, d["gerado_em"], json.dumps(d, ensure_ascii=False)) for m, d in novos.items()])
