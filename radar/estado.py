"""state.db: o que não dá para recriar a partir das fontes (coletas, eventos, histórico). Entra no backup."""

import json
from pathlib import Path

from . import banco

ESQUEMA = """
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
