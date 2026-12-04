"""Teste num navegador de verdade (Chrome, via Playwright): acessibilidade com axe-core (WCAG 2.2 AA) nos dois
temas e nas duas línguas, nenhuma requisição a terceiros, nenhum cookie, nenhum erro de CSP e o "Atualizar agora".

Roda só com RADAR_NAVEGADOR=1 e RADAR_AXE=<caminho do axe.min.js conferido pelo sha256> (job "navegador" da CI).
"""

import os
import threading
from datetime import date
from pathlib import Path
from wsgiref.simple_server import WSGIRequestHandler, make_server

import pytest

from radar import config
from radar.web import app as webapp
from tests.test_web import preparar_dados

pytestmark = pytest.mark.skipif(os.environ.get("RADAR_NAVEGADOR") != "1", reason="só no job do navegador")

PAGINAS = ["/pt/", "/en/", "/pt/cves", "/pt/cves?kev=1", "/pt/cve/CVE-2024-0001", "/en/cve/CVE-2024-0001",
           "/pt/itens", "/pt/item/openssl-2026-01", "/en/item/openssl-2026-01", "/pt/alertas", "/pt/fontes",
           "/pt/exploradas", "/pt/relatorio", f"/pt/relatorio/{date.today():%Y-%m}", "/pt/sobre", "/en/sobre",
           "/pt/privacidade", "/pt/api", "/pt/conformidade", "/pt/nao-existe"]
TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]


class _Quieto(WSGIRequestHandler):
    def log_message(self, *a):
        pass


@pytest.fixture(scope="module")
def site(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("nav")
    preparar_dados(tmp)
    antes = (config.SERVE, config.CTL, config.PEDIDOS)
    config.SERVE, config.CTL, config.PEDIDOS = tmp / "serve", tmp / "ctl", tmp / "pedidos"
    srv = make_server("127.0.0.1", 0, webapp.App(), handler_class=_Quieto)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}"
    srv.shutdown()
    config.SERVE, config.CTL, config.PEDIDOS = antes


@pytest.fixture(scope="module")
def navegador():
    from playwright.sync_api import sync_playwright
    with sync_playwright() as p:
        b = p.chromium.launch(channel=os.environ.get("RADAR_CHROME", "chrome"))
        yield b
        b.close()


def test_acessibilidade_axe(site, navegador):
    axe = Path(os.environ["RADAR_AXE"]).read_text(encoding="utf-8")
    falhas = []
    for esquema in ("light", "dark"):
        ctx = navegador.new_context(color_scheme=esquema, bypass_csp=True)  # só para injetar o axe
        pg = ctx.new_page()
        for caminho in PAGINAS:
            pg.goto(site + caminho)
            pg.evaluate(axe)
            r = pg.evaluate("tags => axe.run(document, {runOnly: {type: 'tag', values: tags}})", TAGS)
            assert len(r["passes"]) >= 10, caminho  # o axe rodou de fato
            assert any(x["id"] == "color-contrast" for x in r["passes"] + r["violations"]), caminho
            for v in r["violations"]:
                alvos = [n["target"] for n in v["nodes"][:3]]
                falhas.append(f"{esquema} {caminho}: {v['id']} ({v['impact']}) {alvos}")
        ctx.close()
    assert not falhas, "\n".join(falhas)


def test_sem_terceiros_sem_cookie_sem_erro_de_csp(site, navegador):
    ctx = navegador.new_context()
    pg = ctx.new_page()
    fora, cookies, erros = [], [], []
    pg.on("request", lambda r: None if r.url.startswith(site) else fora.append(r.url))
    pg.on("response", lambda r: cookies.append(r.url) if "set-cookie" in r.headers else None)
    pg.on("console", lambda m: erros.append(m.text) if m.type == "error" and "404" not in m.text else None)
    for caminho in PAGINAS:
        pg.goto(site + caminho)
        pg.wait_for_load_state("networkidle")
    assert fora == [] and cookies == [] and erros == []
    assert ctx.cookies() == []
    ctx.close()


def test_tema_e_atualizar_agora(site, navegador):
    ctx = navegador.new_context(color_scheme="light")
    pg = ctx.new_page()
    pg.goto(site + "/pt/")
    tema = pg.locator("[data-tema]")
    assert tema.is_visible()
    tema.click()  # automático -> claro -> escuro
    tema.click()
    assert pg.evaluate("document.documentElement.dataset.theme") == "dark"
    pg.reload()
    assert pg.evaluate("document.documentElement.dataset.theme") == "dark"  # persiste no aparelho
    botao = pg.get_by_role("button", name="Atualizar agora")
    assert botao.is_visible()
    botao.click()
    # a coleta do fixture acabou agora: dentro da janela de 30 min
    from playwright.sync_api import expect
    expect(pg.locator("[data-aviso]")).to_contain_text("Novo pedido possível")
    ctx.close()
    # sem JavaScript: o site funciona e o botão não aparece
    ctx = navegador.new_context(java_script_enabled=False)
    pg = ctx.new_page()
    pg.goto(site + "/pt/item/openssl-2026-01")
    assert pg.get_by_role("heading", level=1).inner_text() == "OpenSSL: execução remota"
    assert not pg.get_by_role("button", name="Atualizar agora").is_visible()
    ctx.close()
