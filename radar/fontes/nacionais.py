"""Alertas nacionais: CTIR Gov (GSI) e CAIS/RNP, com os leitores da v1 (`ferramentas/nacionais.py`).

Guarda só o que identifica o alerta: fonte, número/assunto, data, CVEs e link. Nada do texto: o site do GSI não
permite obras derivadas e o do CAIS reserva os direitos (na v1, o modo público também tirava o resumo do CAIS).

- CTIR Gov: lista do ano corrente (20 por página, até 10 páginas) e cada alerta ainda não lido; os 20 primeiros da
  lista são relidos uma vez por dia (o CTIR atualiza alertas). 1 pedido por segundo; 3 falhas seguidas param.
- CAIS/RNP: páginas 1 e 2 da lista e cada alerta novo (o link muda a cada versão). A assinatura PGP é conferida com
  `gpgv` e a chave pública do CAIS guardada no repositório (`radar/dados/cais-pgp.gpg`), com a impressão digital
  fixada abaixo: "ok", "falha" ou "sem-gpg". Quando o arquivo publicado traz só a assinatura, sem o texto
  (aconteceu em 26/11/2026), fica "sem-texto": título e CVEs vêm da própria lista do CAIS e nada do arquivo é lido.
  Esse alerta é relido uma vez por dia, como os de assinatura que não conferiu, e some quando o CAIS publica o mesmo
  arquivo com texto.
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
  assinatura TEXT NOT NULL,    -- ok | falha | sem-gpg | sem-texto | n/a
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


def titulos_cais(pagina_html: str) -> dict[str, str]:
    """Título que a lista do CAIS mostra para cada link, lido do mesmo bloco `artigoslist` do link."""
    out = {}
    for bloco in re.split(r'<div class="artigoslist', pagina_html)[1:]:
        t = re.search(r'id="artigostitulo"[^>]*>(.*?)</p>', bloco, re.S)
        u = RE_LINK.search(bloco)
        if t and u:
            out.setdefault(html.unescape(u.group(0)), _limpar(html.unescape(re.sub(r"<[^>]+>", "", t.group(1))), 300))
    return out


def so_assinatura(dados: bytes) -> bool:
    """Arquivo com a assinatura e sem o texto assinado: pacote de assinatura OpenPGP binário (formato antigo 0x88-0x8a
    ou novo 0xc2) ou bloco "BEGIN PGP SIGNATURE" sozinho."""
    inicio = dados.lstrip(b"\xef\xbb\xbf \t\r\n")[:40]
    return bool(inicio) and (inicio[0] in (0x88, 0x89, 0x8A, 0xC2) or inicio.startswith(b"-----BEGIN PGP SIGNATURE"))


def _sem_prefixo(s: str) -> str:
    return re.sub(r"^CAIS-Alerta\s*[\d/_-]+\s*[:\-–]?\s*", "", s).strip()


def _data(texto: str) -> str | None:
    m = re.search(r"(\d{2})[/_-](\d{2})[/_-](\d{4})", texto)
    if not m:
        return None
    try:
        return dt.date(int(m[3]), int(m[2]), int(m[1])).isoformat()
    except ValueError:
        return None


def ler_cais(texto: str, url: str = "", titulo_lista: str | None = None) -> dict:
    """Data, título e CVEs de um alerta do CAIS (texto assinado em PGP). O resumo não é guardado.
    Sem linha de título no texto (ou sem texto), o título vem da lista do CAIS quando a data dela bate com a do nome
    do arquivo; senão, do nome do arquivo sem prefixo, data, ".txt" e sufixo "_N"."""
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
    titulo = _sem_prefixo(titulo_l)
    nome_arq = unquote(urlparse(url).path.rsplit("/", 1)[-1]) if url else ""
    data = _data(titulo_l) or _data(nome_arq)
    cves = set(RE_CVE.findall("\n".join(corpo)))
    if not titulo:
        lista = titulo_lista if titulo_lista and (not _data(nome_arq) or _data(titulo_lista) == _data(nome_arq)) else ""
        titulo = _sem_prefixo(lista) or re.sub(r"(_\d+)?\.txt$", "", _sem_prefixo(nome_arq), flags=re.I).strip()
        data = data or _data(lista)
        if not cves:
            cves = set(RE_CVE.findall(titulo))
    return {"fonte": "CAIS/RNP", "data": data, "titulo": _limpar(titulo, 200), "cves": sorted(cves), "url": url}


def ler_arquivo_cais(dados: bytes, url: str, titulo_lista: str | None = None) -> tuple[dict, str]:
    """(alerta, assinatura) de um arquivo baixado do CAIS. Se o arquivo traz só a assinatura, nada dele é lido."""
    if so_assinatura(dados):
        return ler_cais("", url, titulo_lista), "sem-texto"
    return ler_cais(dados.decode("utf-8", "replace"), url, titulo_lista), verificar_cais(dados)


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


def _reler_cais(assinatura: str, obtido: str, agora: dt.datetime, titulo: str = "") -> bool:
    """Alerta do CAIS já lido que vale ler de novo, uma vez por dia: assinatura que não conferiu (pode ter sido falha
    passageira) ou arquivo sem o texto (o título da lista pode mudar). Título que ainda é o nome do arquivo foi gravado
    pela leitura antiga (antes do "sem-texto") e é relido na hora; a leitura atual nunca grava título com ".txt"."""
    if assinatura not in ("falha", "sem-texto"):
        return False
    if re.search(r"\.txt$", titulo or "", re.I):
        return True
    try:
        return agora - dt.datetime.fromisoformat(obtido) >= RELER
    except (TypeError, ValueError):
        return False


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
    titulos: dict[str, str] = {}
    for i, p in enumerate(CAIS_PAGINAS):
        try:
            pagina = rede.obter(p, tentativas=3, timeout=60).decode("utf-8", "replace")
            links += [u for u in links_cais(pagina) if u not in links]
            titulos = titulos_cais(pagina) | titulos
        except rede.ErroFonte:
            if i == 0:
                raise
    if not links:
        raise rede.ErroFonte("página do CAIS sem nenhum alerta")
    iso = agora.isoformat(timespec="seconds")
    lidos = mudaram = 0
    assinaturas: dict[str, int] = {}
    for u in links:
        r = con.execute("SELECT titulo, assinatura, obtido FROM alerta WHERE url=?", (u,)).fetchone()
        if (r and r[0] and not _reler_cais(r[1], r[2], agora, r[0])) or not _pode_tentar(con, u, agora):
            continue
        try:
            dados = rede.obter(u, tentativas=2, timeout=60)
        except rede.ErroFonte as e:
            with banco.transacao(con):
                _falhou(con, u, "CAIS/RNP", iso, str(e))
            continue
        a, ass = ler_arquivo_cais(dados, u, titulos.get(u))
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


def _arquivo_cais(url: str) -> str:
    """Nome do arquivo do alerta sem a versão (`?VersionId=`) e sem o sufixo "_N" antes de ".txt"."""
    return re.sub(r"(_\d+)?\.txt$", ".txt", unquote(urlparse(url).path), flags=re.I)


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
    # Arquivo sem o texto sai quando o CAIS publica o mesmo arquivo (outra versão, ou com sufixo "_N") com texto.
    com_texto = {_arquivo_cais(a["url"]) for a in todos if a["fonte"] == "CAIS/RNP" and a["assinatura"] != "sem-texto"}
    todos = [a for a in todos if a["assinatura"] != "sem-texto" or _arquivo_cais(a["url"]) not in com_texto]
    cais = [a for a in todos if a["fonte"] == "CAIS/RNP" and a["data"] >= lim]
    ctir = sorted((a for a in todos if a["fonte"] == "CTIR Gov"), key=lambda a: a["data"], reverse=True)
    itens = sorted(cais + [a for a in ctir if a["data"] >= lim], key=lambda a: a["data"], reverse=True)
    return itens, ctir
