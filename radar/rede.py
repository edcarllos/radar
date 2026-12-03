"""HTTP educado com a biblioteca padrão.

- User-Agent próprio, que identifica o projeto e não identifica ninguém.
- Novas tentativas com espera crescente só nos códigos que a fonte usa para "tente depois".
- Download em streaming para arquivo, com GET condicional (ETag/Last-Modified guardados ao lado do arquivo).
  O arquivo final só aparece completo, por rename atômico.
"""

import gzip
import http.client
import json
import os
import shutil
import time
import urllib.error
import urllib.request
from datetime import UTC, datetime
from pathlib import Path

from . import config

TENTAVEIS = (429, 500, 502, 503, 504)
CONECTAR_S = 10.0  # por endereço; o `timeout` de cada chamada vale para a leitura


class _Conexao(http.client.HTTPSConnection):
    """Conecta com limite curto por endereço: um IP morto no DNS (ex.: um dos três do ubuntu.com) não segura a
    coleta pelo tempo de leitura inteiro antes de tentar o próximo."""

    def connect(self):
        leitura = self.timeout
        self.timeout = CONECTAR_S
        try:
            super().connect()
        finally:
            self.timeout = leitura
        self.sock.settimeout(leitura)


class _Https(urllib.request.HTTPSHandler):
    def https_open(self, req):
        return self.do_open(_Conexao, req, context=self._context)


_abridor = urllib.request.build_opener(_Https())


class ErroFonte(Exception):
    """A fonte falhou de um jeito que a coleta deve registrar (e manter os dados anteriores)."""


def _pedido(url: str, cabecalhos: dict[str, str]) -> urllib.request.Request:
    return urllib.request.Request(url, headers={"User-Agent": config.AGENTE, **cabecalhos})


def _espera(tentativa: int, base: float, retry_after: str | None) -> float:
    if retry_after and retry_after.isdigit():
        return min(float(retry_after), 600.0)
    return min(base * 2**tentativa, 300.0)


def obter(
    url: str,
    *,
    cabecalhos: dict[str, str] | None = None,
    tentativas: int = 6,
    espera: float = 6.0,
    tentaveis: tuple[int, ...] = TENTAVEIS,
    timeout: float = 180.0,
) -> bytes:
    """GET com a resposta em memória (para respostas médias, como uma página da API da NVD)."""
    cab = {"Accept-Encoding": "gzip", **(cabecalhos or {})}
    ultimo: Exception | None = None
    for n in range(tentativas):
        retry_after = None
        try:
            with _abridor.open(_pedido(url, cab), timeout=timeout) as r:
                dados = r.read()
                if r.headers.get("Content-Encoding") == "gzip":
                    dados = gzip.decompress(dados)
                return dados
        except urllib.error.HTTPError as e:
            if e.code not in tentaveis:
                raise ErroFonte(f"HTTP {e.code} em {url}") from e
            ultimo, retry_after = e, e.headers.get("Retry-After")
        except (urllib.error.URLError, TimeoutError, ConnectionError, http.client.HTTPException, EOFError) as e:
            ultimo = e
        if n + 1 < tentativas:
            time.sleep(_espera(n, espera, retry_after))
    raise ErroFonte(f"{url} falhou {tentativas} vezes: {ultimo}")


def obter_json(url: str, **kw) -> object:
    return json.loads(obter(url, **kw))


def _meta(destino: Path) -> Path:
    return destino.with_name(destino.name + ".meta.json")


def baixar(
    url: str,
    destino: Path,
    *,
    cabecalhos: dict[str, str] | None = None,
    tentativas: int = 5,
    espera: float = 10.0,
    timeout: float = 600.0,
    condicional: bool = True,
) -> bool:
    """Baixa `url` para `destino`. Devolve True se o arquivo mudou e False se a fonte respondeu 304."""
    destino.parent.mkdir(parents=True, exist_ok=True)
    meta_p = _meta(destino)
    meta = {}
    if condicional and destino.exists() and meta_p.exists():
        try:
            meta = json.loads(meta_p.read_text(encoding="utf-8"))
        except ValueError:
            meta = {}
    cab = dict(cabecalhos or {})
    if meta.get("etag"):
        cab["If-None-Match"] = meta["etag"]
    if meta.get("modificado"):
        cab["If-Modified-Since"] = meta["modificado"]
    parcial = destino.with_name(destino.name + ".parcial")
    ultimo: Exception | None = None
    for n in range(tentativas):
        retry_after = None
        try:
            with _abridor.open(_pedido(url, cab), timeout=timeout) as r, open(parcial, "wb") as f:
                shutil.copyfileobj(r, f, 1 << 20)
                novo = {
                    "url": url,
                    "etag": r.headers.get("ETag"),
                    "modificado": r.headers.get("Last-Modified"),
                    "bytes": f.tell(),
                    "baixado_em": datetime.now(UTC).isoformat(timespec="seconds"),
                }
            os.replace(parcial, destino)
            meta_p.write_text(json.dumps(novo), encoding="utf-8")
            return True
        except urllib.error.HTTPError as e:
            if e.code == 304:
                return False
            if e.code not in TENTAVEIS:
                raise ErroFonte(f"HTTP {e.code} em {url}") from e
            ultimo, retry_after = e, e.headers.get("Retry-After")
        except (urllib.error.URLError, TimeoutError, ConnectionError, http.client.HTTPException) as e:
            ultimo = e
        finally:
            parcial.unlink(missing_ok=True)
        if n + 1 < tentativas:
            time.sleep(_espera(n, espera, retry_after))
    raise ErroFonte(f"{url} falhou {tentativas} vezes: {ultimo}")


def info_download(destino: Path) -> dict:
    try:
        return json.loads(_meta(destino).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
