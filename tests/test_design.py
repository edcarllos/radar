"""Sistema de design (docs/design.md): contraste WCAG 2.2 dos tokens de cor nos dois temas e coerência do CSS.

Os testes de navegador (axe) só rodam na CI e veem as cores que a página de teste usa. Este teste lê os tokens direto
do radar.css e confere todos os pares que os componentes combinam, inclusive os que o fixture não mostra.
"""

import re
from pathlib import Path

import pytest

CSS = (Path(__file__).parent.parent / "radar" / "web" / "static" / "radar.css").read_text(encoding="utf-8")

# texto: 4,5:1 (1.4.3); borda de campo, foco e limite de botão: 3:1 (1.4.11)
TEXTO = [
    ("c-texto", "c-fundo"), ("c-texto", "c-superficie"), ("c-texto", "c-superficie-2"),
    ("c-texto-2", "c-fundo"), ("c-texto-2", "c-superficie"), ("c-texto-2", "c-superficie-2"),
    ("c-link", "c-fundo"), ("c-link", "c-superficie"), ("c-link", "c-superficie-2"),
    ("c-marca-texto", "c-marca"), ("c-marca-texto", "c-marca-hover"), ("c-marca-texto", "c-marca-ativo"),
    ("c-marca-suave-texto", "c-marca-suave"), ("c-marca-suave-texto", "c-borda"),
    ("c-superficie", "t-kev"),  # selo sólido de exploração
    *[(f"t-{t}", f"t-{t}-f") for t in ("critico", "alto", "medio", "ok", "neutro", "kev", "info")],
    *[(f"t-{t}", "c-superficie") for t in ("critico", "alto", "medio", "ok", "neutro", "kev", "info")],
]
NAO_TEXTO = [
    ("c-foco", "c-fundo"), ("c-foco", "c-superficie"),
    ("c-borda-forte", "c-fundo"), ("c-borda-forte", "c-superficie"),
    ("c-marca", "c-fundo"), ("c-marca", "c-superficie"),
]


def _bloco(seletor_regex: str) -> str:
    m = re.search(seletor_regex + r"\s*\{(.*?)\n\s*\}", CSS, re.S | re.M)
    assert m, seletor_regex
    return m.group(1)


def _tokens(bloco: str) -> dict[str, str]:
    return {k: v.lower() for k, v in re.findall(r"--([\w-]+):\s*(#[0-9a-fA-F]{6})\b", bloco)}


CLARO = _tokens(_bloco(r"^:root"))
ESCURO_SISTEMA = _bloco(r':root:not\(\[data-theme="light"\]\)')
ESCURO_MANUAL = _bloco(r':root\[data-theme="dark"\]')
ESCURO = {**CLARO, **_tokens(ESCURO_SISTEMA)}


def _luminancia(hexa: str) -> float:
    def canal(c: int) -> float:
        c = c / 255
        return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4
    r, g, b = (int(hexa[i:i + 2], 16) for i in (1, 3, 5))
    return 0.2126 * canal(r) + 0.7152 * canal(g) + 0.0722 * canal(b)


def contraste(a: str, b: str) -> float:
    la, lb = sorted((_luminancia(a), _luminancia(b)), reverse=True)
    return (la + 0.05) / (lb + 0.05)


def test_contraste_conhecido():
    assert round(contraste("#000000", "#ffffff"), 1) == 21.0
    assert round(contraste("#767676", "#ffffff"), 2) == 4.54


def test_os_dois_blocos_do_tema_escuro_sao_iguais():
    normal = [" ".join(b.split()) for b in (ESCURO_SISTEMA, ESCURO_MANUAL)]
    assert normal[0] == normal[1]


def test_tema_escuro_so_redefine_tokens_que_existem():
    assert set(_tokens(ESCURO_SISTEMA)) <= set(CLARO)


@pytest.mark.parametrize("tema", ["claro", "escuro"])
def test_contraste_dos_pares_de_tokens(tema):
    cores = CLARO if tema == "claro" else ESCURO
    falhas = []
    for minimo, pares in ((4.5, TEXTO), (3.0, NAO_TEXTO)):
        for fg, bg in pares:
            r = contraste(cores[fg], cores[bg])
            if r < minimo:
                falhas.append(f"{tema}: --{fg} {cores[fg]} sobre --{bg} {cores[bg]} = {r:.2f} (mínimo {minimo})")
    assert not falhas, "\n".join(falhas)


def test_cores_literais_so_nos_tokens_e_na_impressao():
    corpo = CSS
    for bloco in (_bloco(r"^:root"), ESCURO_SISTEMA, ESCURO_MANUAL):
        corpo = corpo.replace(bloco, "")
    corpo = corpo.split("@media print", 1)[0]
    assert re.findall(r"#[0-9a-fA-F]{3,8}\b", corpo) == []


def test_escala_tipografica_fechada():
    tamanhos = set(re.findall(r"font-size:\s*([^;}]+)", CSS))
    soltos = {t.strip() for t in tamanhos if not t.strip().startswith("var(--fs-") and t.strip() not in ("inherit", ".88em")}
    assert soltos == set()


def test_epss_alto_nao_vira_100():
    from radar.web.textos import pct
    assert pct(0.99999) == "99,99%" and pct(0.9995, "en") == "99.95%" and pct(0.99) == "99%"
    assert pct(1.0) == "100%" and pct(0.5) == "50%" and pct(0.0123) == "1,2%"


def test_dias_do_prazo():
    from radar.web.textos import dias_desde
    assert dias_desde("2026-11-26", "2026-12-04") == 8  # vencido
    assert dias_desde("2026-12-04", "2026-12-04T02:07:00Z") == 0  # vence hoje
    assert dias_desde("2026-12-10", "2026-12-04") == -6  # ainda no prazo
    assert dias_desde(None, "2026-12-04") is None and dias_desde("x", "2026-12-04") is None


def test_hoje_e_a_data_de_brasilia():
    from radar.web.textos import hoje_brasilia
    assert hoje_brasilia("2026-12-04T02:07:00Z") == "2026-12-03"  # 23:07 de 03/12 em Brasília
    assert hoje_brasilia("2026-12-04T03:00:00Z") == "2026-12-04"
    assert hoje_brasilia("2026-12-04T15:00:00") == "2026-12-04"  # sem fuso: trata como UTC
    assert len(hoje_brasilia(None)) == 10 and len(hoje_brasilia("lixo")) == 10


def test_horario_de_brasilia():
    from radar.web.textos import data_hora, hora
    assert data_hora("2026-12-04T02:07:00Z") == "03/12/2026 23:07" and data_hora("2026-12-04T02:07:00Z", "en") == "2026-12-03 23:07"
    assert hora("2026-12-04T15:30:00Z") == "12:30" and data_hora(None) == "–" and hora("lixo") == "–"


def test_chaves_dinamicas_existem_nas_duas_linguas():
    import json
    raiz = Path(__file__).parent.parent / "radar" / "web" / "i18n"
    dinamicas = [f"sev.{s}" for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE")] + [f"mes.{m}" for m in range(1, 13)]
    for lingua in ("pt", "en"):
        textos = json.loads((raiz / f"{lingua}.json").read_text(encoding="utf-8"))
        assert [k for k in dinamicas if k not in textos] == [], lingua


def test_toda_chave_literal_dos_templates_existe_nas_duas_linguas():
    import json
    raiz = Path(__file__).parent.parent / "radar" / "web"
    usadas = set()
    for arq in (raiz / "templates").glob("*.html"):
        usadas |= set(re.findall(r"""\bt\(\s*['"]([\w.]+)['"](?!\s*~)""", arq.read_text(encoding="utf-8")))
    for lingua in ("pt", "en"):
        textos = json.loads((raiz / "i18n" / f"{lingua}.json").read_text(encoding="utf-8"))
        assert sorted(usadas - set(textos)) == [], lingua


@pytest.mark.parametrize("lingua", ["pt", "en"])
def test_prazo_nos_tres_casos(lingua):
    from radar.web.app import App
    from radar.web.textos import Textos
    macro = App().jinja.get_template("_macros.html").module.prazo
    t = Textos(lingua)
    vencido = str(macro("2026-11-26", "2026-12-04", t, lingua))
    hoje = str(macro("2026-12-04", "2026-12-04", t, lingua))
    futuro = str(macro("2026-12-10", "2026-12-04", t, lingua))
    um_dia = str(macro("2026-12-03", "2026-12-04", t, lingua))
    for html in (vencido, hoje, futuro, um_dia):
        assert t("prazo.rotulo") in html and "prazo." not in html  # rótulo presente, nenhuma chave crua
    assert t("prazo.vencido_n", n=8) in vencido and "tom-critico" in vencido
    assert t("prazo.vencido_1") in um_dia
    assert t("prazo.hoje") in hoje and "tom-critico" not in hoje
    assert "tom-critico" not in futuro and ("10/12/2026" if lingua == "pt" else "2026-12-10") in futuro
    assert str(macro(None, "2026-12-04", t, lingua)).strip() == ""
    ilegivel = str(macro("2026-13-40", "2026-12-04", t, lingua))
    assert t("prazo.rotulo") in ilegivel and t("prazo.hoje") not in ilegivel and "tom-critico" not in ilegivel


def test_selo_da_assinatura_do_cais():
    from jinja2 import Environment, FileSystemLoader

    from radar.web.textos import Textos
    env = Environment(loader=FileSystemLoader(Path(__file__).parent.parent / "radar" / "web" / "templates"),
                      autoescape=True)
    tpl = env.from_string('{% from "_macros.html" import selo_assinatura %}{{ selo_assinatura(a, t) }}')
    pt = Textos("pt")
    assert "tom-ok" in tpl.render(a="ok", t=pt) and "tom-critico" in tpl.render(a="falha", t=pt)
    assert tpl.render(a="sem-texto", t=pt) == '<span class="selo tom-info">arquivo sem o texto</span>'
    assert "file has no text" in tpl.render(a="sem-texto", t=Textos("en"))
    assert tpl.render(a="n/a", t=pt).strip() == "" and tpl.render(a="sem-gpg", t=pt).strip() == ""
