"""Curadoria: `itens.json`, `criticidade.json` e `categorias-kev.json` da pasta `curadoria/` deste repositório
(até 14/12/2026 vinham do repositório da v1, aposentada na troca). Propostas de item entram por pull request nela.

Lidos por ETag e validados com as regras da v1 (`construir_dados.py`). Arquivo inválido não substitui a última
versão boa: a fonte falha, o erro aparece em "Fontes" e o site segue com a cópia anterior.
"""

import hashlib
import json
import re
from pathlib import Path

from .. import banco, distros, rede

BASE = "https://raw.githubusercontent.com/edcarllos/radar/main/curadoria/"
ARQUIVOS = ("itens.json", "criticidade.json", "categorias-kev.json")
TIPOS = ("pacote", "kernel", "app", "manual")
SITUACOES = ("explorado", "urgente", "atencao", "nao_afetado")
MISSOES = ("alta", "media", "baixa")

ESQUEMA = """
CREATE TABLE IF NOT EXISTS curadoria(
  nome TEXT PRIMARY KEY,
  conteudo TEXT NOT NULL,     -- JSON validado
  sha256 TEXT NOT NULL,
  obtido TEXT NOT NULL
) WITHOUT ROWID;
"""


def validar_itens(d: dict) -> list[str]:
    """Os mesmos erros que faziam a v1 parar (`construir_dados.py`, antes de montar os itens)."""
    if not isinstance(d, dict) or not isinstance(d.get("itens"), list) or not isinstance(d.get("tecnologias"), dict):
        return ["itens.json sem 'itens' (lista) e 'tecnologias' (objeto)"]
    erros, vistos = [], set()
    for it in d["itens"]:
        if not isinstance(it, dict):
            erros.append("item que não é objeto")
            continue
        i = it.get("id")
        if it.get("tecnologia") not in d["tecnologias"]:
            erros.append(f"{i}: tecnologia {it.get('tecnologia')!r} não existe em 'tecnologias'")
        if it.get("tipo") not in TIPOS:
            erros.append(f"{i}: tipo inválido {it.get('tipo')!r}")
        rx = (it.get("nvd") or {}).get("regex")
        if rx:
            try:
                re.compile(rx)
            except re.error as e:
                erros.append(f"{i}: regex inválida ({e})")
        if it.get("situacao") not in SITUACOES:
            erros.append(f"{i}: situacao inválida {it.get('situacao')!r}")
        if i in vistos:
            erros.append(f"id repetido: {i}")
        vistos.add(i)
        for r in it.get("fontes") or {}:
            if r not in distros.VERSOES:
                erros.append(f"{i}: versão de distro desconhecida em fontes: {r}")
    return erros


def validar(nome: str, d) -> list[str]:
    if nome == "itens.json":
        return validar_itens(d)
    if nome == "criticidade.json":
        ok = isinstance(d, dict) and isinstance(d.get("tecnologias", {}), dict) and isinstance(d.get("itens", {}), dict)
        return [] if ok else ["criticidade.json fora do formato (padrao, tecnologias, itens)"]
    ok = isinstance(d, dict) and isinstance(d.get("categorias", {}), dict) and isinstance(d.get("produtos", []), list)
    return [] if ok else ["categorias-kev.json fora do formato (categorias, produtos, fornecedores, padrao)"]


def ler(con, nome: str, padrao=None):
    """Conteúdo validado de um arquivo da curadoria (ou `padrao` se ainda não há)."""
    try:
        r = con.execute("SELECT conteudo FROM curadoria WHERE nome=?", (nome,)).fetchone()
    except Exception:  # noqa: BLE001 - banco sem a tabela
        return padrao
    return json.loads(r[0]) if r else padrao


def atualizar(con, downloads: Path, agora: str = "") -> dict:
    banco.preparar(con, ESQUEMA)
    out, erros = {}, []
    for nome in ARQUIVOS:
        arq = downloads / "curadoria" / nome
        rede.baixar(BASE + nome, arq, timeout=120)
        bruto = arq.read_bytes()
        sha = hashlib.sha256(bruto).hexdigest()
        atual = con.execute("SELECT sha256 FROM curadoria WHERE nome=?", (nome,)).fetchone()
        if atual and atual[0] == sha:
            out[nome] = "sem mudança"
            continue
        try:
            d = json.loads(bruto)
        except ValueError as e:
            erros.append(f"{nome}: JSON inválido ({e})")
            continue
        e = validar(nome, d)
        if e:
            erros.extend(e[:5])
            continue
        with banco.transacao(con):
            con.execute("INSERT OR REPLACE INTO curadoria VALUES(?,?,?,datetime('now'))",
                        (nome, json.dumps(d, ensure_ascii=False, separators=(",", ":")), sha))
            con.execute("INSERT OR IGNORE INTO alterado(fonte, cve) VALUES('curadoria', 0)")
        out[nome] = "atualizado"
    if erros:  # os arquivos bons já foram gravados; os ruins ficam na última versão boa
        raise rede.ErroFonte("curadoria inválida, mantendo a última versão boa: " + "; ".join(erros)[:400])
    return out
