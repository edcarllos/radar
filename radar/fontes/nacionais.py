"""Alertas nacionais: CTIR Gov (GSI) e CAIS/RNP, com os leitores da v1 (`ferramentas/nacionais.py`).

Guarda só o que identifica o alerta: fonte, número/assunto, data, CVEs e link. Nada do texto: o site do GSI não
permite obras derivadas e o do CAIS reserva os direitos (na v1, o modo público também tirava o resumo do CAIS).

- CTIR Gov: lista do ano corrente (20 por página, até 10 páginas) e cada alerta ainda não lido; os 20 primeiros da
  lista são relidos uma vez por dia (o CTIR atualiza alertas). 1 pedido por segundo; 3 falhas seguidas param.
- CAIS/RNP: páginas 1 e 2 da lista e cada alerta novo (o link muda a cada versão). A assinatura PGP é conferida com
  `gpgv` e a chave pública do CAIS guardada no repositório (`radar/dados/cais-pgp.gpg`), com a impressão digital
  fixada abaixo: "ok", "falha" ou "sem-gpg".
"""

import datetime as dt
import html
import json
import re
import shutil
import subprocess  # noqa: S404 - só gpgv, com argumentos fixos
import tempfile
import time
from pathlib import Path
from urllib.parse import unquote, urlparse

from .. import banco, cve, rede

CTIR_LISTA = "https://www.gov.br/gsi/pt-br/assuntos/ctir/alertas/{ano}?b_start:int={off}"
CAIS_PAGINAS = ("https://www.rnp.br/servicos/cais/", "https://www.rnp.br/servicos/cais/page/2/")
CAIS_CHAVE = Path(__file__).resolve().parent.parent / "dados" / "cais-pgp.gpg"
CAIS_IMPRESSAO = "E8A1B0C9FE035C0799B0CCFAE33A75075B08030A"  # chave de 11/06/2026, válida até 10/06/2031
RE_LINK = re.compile(r'https://plataforma\.rnp\.br/arquivos/documents/CAIS-Alerta[^"\'<>\s]+')
RE_CVE = re.compile(r"CVE-\d{4}-\d{4,7}")
RE_CTIR = re.compile(r"https://www\.gov\.br/gsi/pt-br/assuntos/ctir/alertas/(\d{4})/alerta-(\d{1,4})-(\d{4})")
RELER = dt.timedelta(hours=23)

ESQUEMA = """
CREATE TABLE IF NOT EXISTS alerta(
  url TEXT PRIMARY KEY,
  fonte TEXT NOT NULL,         -- CTIR Gov | CAIS/RNP
  data TEXT,                   -- AAAA-MM-DD (CTIR: última atualização)
  titulo TEXT NOT NULL,
  cves TEXT NOT NULL,          -- JSON
  assinatura TEXT NOT NULL,    -- ok | falha | sem-gpg | n/a
  obtido TEXT NOT NULL,
  falhou TEXT                  -- último erro de leitura (o alerta é tentado de novo no dia seguinte)
) WITHOUT ROWID;
"""


def _limpar(s: str, n: int) -> str:
    return re.sub(r"\s+", " ", re.sub(r"[\x00-\x1f\x7f]", " ", s)).strip()[:n]


# ---------- CAIS ----------
def links_cais(pagina_html: str) -> list[str]:
    vistos, out = set(), []
    for u in RE_LINK.findall(pagina_html):
        u = html.unescape(u)
        p = urlparse(u)
        if p.scheme != "https" or p.netloc != "plataforma.rnp.br" or not p.path.endswith(".txt"):
            continue
        if u not in vistos:
            vistos.add(u)
            out.append(u)
    return out


def _data(texto: str) -> str | None:
    m = re.search(r"(\d{2})[/_-](\d{2})[/_-](\d{4})", texto)
    if not m:
        return None
    try:
        return dt.date(int(m[3]), int(m[2]), int(m[1])).isoformat()
    except ValueError:
        return None


def ler_cais(texto: str, url: str = "") -> dict:
    """Data, título e CVEs de um alerta do CAIS (texto assinado em PGP). O resumo não é guardado."""
    linhas = [x.rstrip() for x in texto.replace("\r", "").split("\n")]
    corpo, dentro = [], False
    for x in linhas:
        if x.startswith("-----BEGIN PGP SIGNATURE"):
            break
        if x.startswith("Hash:"):
            dentro = True
            continue
        if dentro or not x.startswith("-----BEGIN PGP SIGNED"):
            corpo.append(x)
    titulo_l = next((x for x in corpo if x.startswith("CAIS-Alerta")), "")
    titulo = re.sub(r"^CAIS-Alerta\s*[\d/_-]+\s*[:\-–]?\s*", "", titulo_l).strip()
    nome_arq = unquote(urlparse(url).path.rsplit("/", 1)[-1]) if url else ""
    return {"fonte": "CAIS/RNP", "data": _data(titulo_l) or _data(nome_arq),
            "titulo": _limpar(titulo or nome_arq, 200), "cves": sorted(set(RE_CVE.findall("\n".join(corpo)))),
            "url": url}


def verificar_cais(dados: bytes) -> str:
    gpgv = shutil.which("gpgv")
    if not gpgv or not CAIS_CHAVE.exists():
        return "sem-gpg"
    with tempfile.NamedTemporaryFile(suffix=".txt") as f:
        f.write(dados)
        f.flush()
        try:
            r = subprocess.run([gpgv, "--status-fd", "1", "--keyring", str(CAIS_CHAVE), f.name],  # noqa: S603
                               capture_output=True, timeout=30, check=False,
                               env={"GNUPGHOME": tempfile.gettempdir(), "LANG": "C"})
        except (OSError, subprocess.TimeoutExpired):
            return "sem-gpg"
    for linha in r.stdout.decode("utf-8", "replace").splitlines():
        p = linha.split()
        if len(p) >= 3 and p[:2] == ["[GNUPG:]", "VALIDSIG"]:
            primaria = p[-1] if len(p) >= 12 else p[2]  # com subchave, o último campo é a chave primária
            return "ok" if primaria.upper() == CAIS_IMPRESSAO and r.returncode == 0 else "falha"
    return "falha"


# ---------- CTIR Gov ----------
def links_ctir(pagina_html: str) -> list[str]:
    vistos, out = set(), []
    for m in RE_CTIR.finditer(pagina_html):
        if m[0] not in vistos:
            vistos.add(m[0])
            out.append(m[0])
    return out


def ler_ctir(pagina_html: str, url: str = "") -> dict:
    """Número, assunto, data (última atualização), CVEs e link. Nada do texto do alerta."""
    m = re.search(r'class="documentFirstHeading"[^>]*>([^<]{1,80})<', pagina_html)
    numero = html.unescape(m[1]).strip() if m else ""
    m = re.search(r'class="documentDescription"[^>]*>([^<]{1,200})<', pagina_html)
    assunto = re.sub(r"\s+", " ", html.unescape(m[1])).strip() if m else ""
    data = None
    for chave in ("dateModified", "datePublished"):
        m = re.search(r'"%s":\s*"(\d{4}-\d{2}-\d{2})' % chave, pagina_html)  # noqa: UP031
        if m:
            data = m[1]
            break
    corpo = pagina_html
    i, j = pagina_html.find('id="content"'), pagina_html.find('id="viewlet-below-content')
    if i >= 0 and j > i:
        corpo = pagina_html[i:j]
    if not RE_CTIR.fullmatch(url or ""):
        url = ""
    titulo = (numero + (": " + assunto if assunto else "")) or "Alerta do CTIR Gov"
    return {"fonte": "CTIR Gov", "data": data, "titulo": titulo[:200], "cves": sorted(set(RE_CVE.findall(corpo))),
            "url": url}


# ---------- coleta ----------
def _gravar(con, a: dict, assinatura: str, agora: str) -> bool:
    antes = con.execute("SELECT data, titulo, cves, assinatura FROM alerta WHERE url=?", (a["url"],)).fetchone()
    novo = (a["data"], a["titulo"], json.dumps(a["cves"]), assinatura)
    con.execute("INSERT OR REPLACE INTO alerta VALUES(?,?,?,?,?,?,?,NULL)", (a["url"], a["fonte"], *novo, agora))
    if antes is None or tuple(antes) != novo:
        con.executemany("INSERT OR IGNORE INTO alterado(fonte, cve) VALUES('nacionais', ?)",
                        [(cve.para_int(c),) for c in a["cves"]] or [(0,)])
        return True
    return False


def _falhou(con, url: str, fonte: str, agora: str, erro: str) -> None:
    con.execute("INSERT INTO alerta(url, fonte, data, titulo, cves, assinatura, obtido, falhou) "
                "VALUES(?,?,NULL,'','[]','n/a',?,?) ON CONFLICT(url) DO UPDATE SET falhou=excluded.falhou",
                (url, fonte, agora, f"{agora} {erro}"[:300]))


def _pode_tentar(con, url: str, agora: dt.datetime) -> bool:
    r = con.execute("SELECT falhou, titulo FROM alerta WHERE url=?", (url,)).fetchone()
    if not r or not r[0]:
        return True
    return agora - dt.datetime.fromisoformat(r[0].split()[0]) >= RELER


def _ctir(con, agora: dt.datetime, pausa: float) -> dict:
    ano = agora.astimezone().year
    links: list[str] = []
    for off in range(0, 200, 20):
        pag = rede.obter(CTIR_LISTA.format(ano=ano, off=off), tentativas=3, timeout=60).decode("utf-8", "replace")
        novos = [u for u in links_ctir(pag) if u not in links]
        if not novos:
            break
        links += novos
        time.sleep(pausa)
    if not links:
        raise rede.ErroFonte("lista do CTIR Gov sem nenhum alerta")
    iso = agora.isoformat(timespec="seconds")
    lidos = mudaram = falhas = 0
    for i, u in enumerate(links):
        r = con.execute("SELECT obtido, titulo FROM alerta WHERE url=?", (u,)).fetchone()
        tem = bool(r and r[1])
        vencido = tem and i < 20 and agora - dt.datetime.fromisoformat(r[0]) >= RELER
        if (tem and not vencido) or not _pode_tentar(con, u, agora):
            continue
        try:
            pag = rede.obter(u, tentativas=2, timeout=60).decode("utf-8", "replace")
            falhas = 0
        except rede.ErroFonte as e:
            with banco.transacao(con):
                _falhou(con, u, "CTIR Gov", iso, str(e))
            falhas += 1
            if falhas >= 3:
                break
            continue
        a = ler_ctir(pag, u)
        lidos += 1
        if a["url"] and a["data"]:
            with banco.transacao(con):
                mudaram += _gravar(con, a, "n/a", iso)
        time.sleep(pausa)
    return {"links": len(links), "lidos": lidos, "mudaram": mudaram, "parou_por_falhas": falhas >= 3}


def _cais(con, agora: dt.datetime, pausa: float) -> dict:
    links: list[str] = []
    for i, p in enumerate(CAIS_PAGINAS):
        try:
            links += [u for u in links_cais(rede.obter(p, tentativas=3, timeout=60).decode("utf-8", "replace"))
                      if u not in links]
        except rede.ErroFonte:
            if i == 0:
                raise
    if not links:
        raise rede.ErroFonte("página do CAIS sem nenhum alerta")
    iso = agora.isoformat(timespec="seconds")
    lidos = mudaram = 0
    assinaturas: dict[str, int] = {}
    for u in links:
        r = con.execute("SELECT titulo FROM alerta WHERE url=?", (u,)).fetchone()
        if (r and r[0]) or not _pode_tentar(con, u, agora):
            continue
        try:
            dados = rede.obter(u, tentativas=2, timeout=60)
        except rede.ErroFonte as e:
            with banco.transacao(con):
                _falhou(con, u, "CAIS/RNP", iso, str(e))
            continue
        a = ler_cais(dados.decode("utf-8", "replace"), u)
        ass = verificar_cais(dados)
        assinaturas[ass] = assinaturas.get(ass, 0) + 1
        lidos += 1
        if a["data"]:
            with banco.transacao(con):
                mudaram += _gravar(con, a, ass, iso)
        time.sleep(pausa)
    return {"links": len(links), "lidos": lidos, "mudaram": mudaram, "assinaturas": assinaturas}


def atualizar(con, _downloads: Path, pausa: float = 1.0) -> dict:
    banco.preparar(con, ESQUEMA)
    agora = dt.datetime.now(dt.UTC)
    out, erros = {}, []
    for nome, fn in (("ctir", _ctir), ("cais", _cais)):
        try:
            out[nome] = fn(con, agora, pausa)
        except rede.ErroFonte as e:
            erros.append(f"{nome}: {e}")
    if erros:
        raise rede.ErroFonte("; ".join(erros) + f" (lido: {json.dumps(out)})"[:400])
    return out


def alertas(con, data: str) -> tuple[list[dict], list[dict]]:
    """(alertas para os itens, todos do CTIR) como na v1: CAIS dos últimos 120 dias e CTIR do ano corrente
    lidos; para os itens, o CTIR também só dos últimos 120 dias. Mais novos primeiro."""
    try:
        linhas = con.execute("SELECT fonte, data, titulo, cves, url, assinatura FROM alerta WHERE titulo != '' "
                             "AND data IS NOT NULL").fetchall()
    except Exception:  # noqa: BLE001 - sem a tabela ainda
        return [], []
    lim = (dt.date.fromisoformat(data) - dt.timedelta(days=120)).isoformat()
    todos = [{"fonte": f, "data": d, "titulo": t, "cves": json.loads(c), "url": u, "assinatura": a}
             for f, d, t, c, u, a in linhas]
    cais = [a for a in todos if a["fonte"] == "CAIS/RNP" and a["data"] >= lim]
    ctir = sorted((a for a in todos if a["fonte"] == "CTIR Gov"), key=lambda a: a["data"], reverse=True)
    itens = sorted(cais + [a for a in ctir if a["data"] >= lim], key=lambda a: a["data"], reverse=True)
    return itens, ctir
