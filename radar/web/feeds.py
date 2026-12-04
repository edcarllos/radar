"""Feeds Atom: itens curados, entradas no KEV e alertas nacionais. Links absolutos a partir de `config.SITE`
(nunca do cabeçalho Host: as respostas ficam em cache na Cloudflare)."""

import json
from xml.sax.saxutils import escape, quoteattr

from .. import cve

LIMITE = 50
FEEDS = ("itens", "kev", "alertas")


def _data(v: str | None) -> str:
    v = (v or "1970-01-01")[:19]
    return (v + "T00:00:00Z") if len(v) == 10 else (v.replace(" ", "T") + ("" if v.endswith("Z") else "Z"))


def _entrada(id_: str, titulo: str, link: str, quando: str, resumo: str, lingua_texto: str | None = None) -> str:
    lang = f" xml:lang={quoteattr(lingua_texto)}" if lingua_texto else ""
    return (f"<entry><id>{escape(id_)}</id><title{lang}>{escape(titulo)}</title>"
            f"<link rel=\"alternate\" href={quoteattr(link)}/><updated>{_data(quando)}</updated>"
            f"<summary{lang}>{escape(resumo)}</summary></entry>")


def gerar(nome: str, db, t, lingua: str, site: str) -> bytes:
    base = f"{site}/{lingua}"
    entradas = []
    if nome == "itens":
        linhas = db.consultar("SELECT id, situacao, decisao, vence_em, titulo, dados FROM item") \
            if "item" in db.tabelas else []
        itens = [(r, json.loads(r["dados"])) for r in linhas]
        itens.sort(key=lambda x: (x[1].get("atualizado_em") or "", x[0]["id"]), reverse=True)
        for r, d in itens[:LIMITE]:
            resumo = f"{t('item.situacao.' + r['situacao'])}"
            if r["decisao"] != "nao_se_aplica":
                resumo += f" · {t('decisao.' + r['decisao'])} · {t('item.vence', data=r['vence_em'] or '–')}"
            resumo += f" ({t('decisao.sugestao')}). {d.get('resumo') or ''}"
            entradas.append(_entrada(f"{site}/item/{r['id']}#{d.get('atualizado_em')}", r["titulo"],
                                     f"{base}/item/{r['id']}", d.get("atualizado_em"), resumo, "pt-BR"))
        titulo = t("nav.itens")
    elif nome == "kev":
        for r in db.consultar("SELECT c.cve, c.kev_data, c.ransomware, k.fornecedor, k.produto, k.nome FROM cve c "
                              "JOIN kev k USING(cve) WHERE c.kev = 1 ORDER BY c.kev_data DESC, c.cve DESC LIMIT ?",
                              (LIMITE,)):
            i = cve.para_id(r["cve"])
            resumo = f"{r['fornecedor']} {r['produto']}: {r['nome']}" + (" · ransomware" if r["ransomware"] else "")
            entradas.append(_entrada(f"{site}/cve/{i}#kev", f"{i} · {r['fornecedor']} {r['produto']}",
                                     f"{base}/cve/{i}", r["kev_data"], resumo, "en"))
        titulo = t("inicio.kev")
    else:
        linhas = db.consultar("SELECT url, fonte, data, titulo, cves FROM alerta ORDER BY data DESC, url LIMIT ?",
                              (LIMITE,)) if "alerta" in db.tabelas else []
        for r in linhas:
            cves = json.loads(r["cves"])
            entradas.append(_entrada(r["url"], f"{r['fonte']}: {r['titulo']}", r["url"], r["data"],
                                     ", ".join(cves[:20]) or r["fonte"], "pt-BR"))
        titulo = t("alertas.titulo")
    atualizado = _data(db.meta.get("gerado_em"))
    eu = f"{base}/feeds/{nome}.atom"
    xml = ("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n"
           f"<feed xmlns=\"http://www.w3.org/2005/Atom\" xml:lang={quoteattr('pt-BR' if lingua == 'pt' else 'en')}>"
           f"<id>{escape(eu)}</id><title>{escape(t('site.nome') + ' · ' + titulo)}</title>"
           f"<link rel=\"self\" href={quoteattr(eu)}/><link rel=\"alternate\" href={quoteattr(base + '/')}/>"
           f"<updated>{atualizado}</updated><author><name>{escape(t('site.nome'))}</name></author>"
           f"<rights>CC BY 4.0 (texto do Radar); NVD, CISA KEV CC0, CTIR Gov, CAIS/RNP</rights>"
           + "".join(entradas) + "</feed>\n")
    return xml.encode()
