"""Filtros da lista de CVEs: lista fechada de parâmetros, URL canônica, SQL parametrizado e paginação por cursor."""

import re
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urlencode

from .. import cve, distros
from ..publicar import DECISOES

POR_PAGINA = 50
MAX_API = 200
LIMITE_CONTAGEM = 10_000
RE_DATA = re.compile(r"^\d{4}-\d{2}-\d{2}$")
RE_PRODUTO = re.compile(r"^[a-z0-9_.\-+!~*()\\]{1,80}:[a-z0-9_.\-+!~*()\\]{1,80}$")
RE_CWE = re.compile(r"^CWE-\d{1,5}$")
RE_TERMO = re.compile(r"[\w.\-]+\*?", re.UNICODE)

# ordem -> (coluna, condição do índice parcial, tipo do cursor, índice da ordem)
ORDENS = {
    "prioridade": ("c.prio", None, int, "cve_prio"),
    "recentes": ("c.publicado", None, str, "cve_pub"),
    "epss": ("c.epss", "c.epss IS NOT NULL", float, "cve_epss"),
    "cvss": ("c.cvss", "c.cvss IS NOT NULL", float, "cve_cvss"),
    "kev": ("c.kev_data", "c.kev = 1", str, "cve_kev"),
}
# Filtros de conjunto viram "c.cve IN (subconsulta)". Com muitos resultados, percorrer o índice da ordem e
# conferir quem pertence ao conjunto é 3 a 4 vezes mais rápido do que buscar cada linha e ordenar depois;
# com poucos, é o contrário (medido em docs/desempenho.md). VARRER_MIN é o ponto de troca.
CONJUNTOS = frozenset({"q", "produto", "cwe", "distro", "situacao"})
SEM_EFEITO_NO_PLANO = frozenset({"ordem", "depois", "limite", "rejeitados"})
VARRER_MIN = 5_000
# Junto de uma coluna com poucas linhas e índice próprio (KEV, ransomware, decisão que não é "acompanhar"), o
# melhor é partir desse índice e conferir o conjunto; o SQLite estima a lista do IN como pequena e parte dela.
# O "+" em "+c.cve IN" tira o conjunto da escolha do ponto de partida, sem mudar o resultado.
DECISOES_POUCAS = frozenset({"agir_agora", "agir_em_breve", "acompanhar_de_perto"})
PADROES = {"ordem": "prioridade"}
SITUACOES = {"corrigido": ("c",), "pro": ("p",), "sem_correcao": ("a", "u"), "adiado": ("d",), "em_triagem": ("t",)}
COLUNAS = ("c.cve, c.publicado, c.status, c.descricao, c.cvss, c.cvss_versao, c.severidade, c.epss, c.epss_pct, "
           "c.kev, c.kev_data, c.ransomware, c.decisao")


class ParametroInvalido(ValueError):
    pass


def _float(v: str, minimo: float, maximo: float) -> str:
    try:
        x = float(v)
    except ValueError:
        raise ParametroInvalido(v) from None
    if not minimo <= x <= maximo:
        raise ParametroInvalido(v)
    return f"{x:g}"


def _validar(chave: str, v: str, api: bool) -> str:
    match chave:
        case "q":
            if len(v) > 200:
                raise ParametroInvalido(chave)
            return " ".join(v.split())
        case "kev" | "ransomware" | "rejeitados":
            if v != "1":
                raise ParametroInvalido(chave)
            return v
        case "epss":
            return _float(v, 0, 1)
        case "cvss":
            return _float(v, 0, 10)
        case "desde" | "ate":
            if not RE_DATA.match(v):
                raise ParametroInvalido(chave)
            return v
        case "produto":
            if not RE_PRODUTO.match(v):
                raise ParametroInvalido(chave)
            return v
        case "cwe":
            v = v.upper()
            if not RE_CWE.match(v):
                raise ParametroInvalido(chave)
            return v
        case "decisao":
            if v not in DECISOES:
                raise ParametroInvalido(chave)
            return v
        case "distro":
            if v not in distros.VERSOES:
                raise ParametroInvalido(chave)
            return v
        case "situacao":
            if v not in SITUACOES:
                raise ParametroInvalido(chave)
            return v
        case "ordem":
            if v not in ORDENS:
                raise ParametroInvalido(chave)
            return v
        case "depois":
            if len(v) > 60 or "~" not in v:
                raise ParametroInvalido(chave)
            return v
        case "limite" if api:
            if not v.isdigit() or not 1 <= int(v) <= MAX_API:
                raise ParametroInvalido(chave)
            return str(int(v))
    raise ParametroInvalido(chave)


@dataclass
class Filtro:
    p: dict[str, str] = field(default_factory=dict)
    canonica: str = ""

    def get(self, chave: str, padrao: str = "") -> str:
        return self.p.get(chave, PADROES.get(chave, padrao))

    def sem(self, *chaves: str, **novos: str) -> str:
        """Query string canônica sem algumas chaves (para links de remover filtro, mudar ordem, próxima página)."""
        d = {k: v for k, v in self.p.items() if k not in chaves and k != "depois"}
        d.update({k: v for k, v in novos.items() if v})
        return _canonica(d)


def _canonica(d: dict[str, str]) -> str:
    return urlencode(sorted((k, v) for k, v in d.items() if v and PADROES.get(k) != v))


def ler(query_string: str, api: bool = False) -> Filtro:
    """Valida a query string. Levanta ParametroInvalido; a canônica diz se é preciso redirecionar."""
    pares = parse_qsl(query_string, keep_blank_values=True, max_num_fields=20)
    vistos: dict[str, str] = {}
    for k, v in pares:
        if k in vistos:
            raise ParametroInvalido(k)
        v = v.strip()
        vistos[k] = _validar(k, v, api) if v else ""
    p = {k: v for k, v in vistos.items() if v and PADROES.get(k) != v}
    return Filtro(p, _canonica(p))


def expressao_fts(q: str) -> str | None:
    termos = RE_TERMO.findall(q)[:8]
    partes = []
    for t in termos:
        prefixo = t.endswith("*")
        t = t.rstrip("*").replace('"', "")
        if t:
            partes.append(f'"{t}"' + ("*" if prefixo and len(t) >= 2 else ""))
    return " ".join(partes) or None


def id_cve(q: str) -> str | None:
    q = q.strip().upper()
    return q if cve.valido(q) else None


def _where(f: Filtro, varrer: bool = False, indices: frozenset | None = None) -> tuple[list[str], list]:
    where, args, _ = _condicoes(f, varrer, indices)
    return where, args


def _condicoes(f: Filtro, varrer: bool = False, indices: frozenset | None = None
               ) -> tuple[list[str], list, list[tuple[str, list]]]:
    """Condições do WHERE, argumentos e as subconsultas de conjunto (cada uma também está no WHERE).
    Com `varrer`, o conjunto também leva o "+": senão o SQLite usa o índice forçado num skip-scan por
    `cve` (medido: CWE-79 por CVSS ficava mais lento), em vez de percorrê-lo na ordem.
    `indices`: os índices da geração aberta (None = todos). Numa geração anterior a cve_decisao e
    cve_ransomware, partir da coluna seria varrer a tabela (medido: 105 → 405 ms), então o conjunto continua
    sendo o ponto de partida."""
    where, args, conjuntos = [], [], []

    def tem(indice: str) -> bool:
        return indices is None or indice in indices

    desviar = bool(varrer or f.get("kev") or f.get("ordem") == "kev"
                   or (f.get("ransomware") and tem("cve_ransomware"))
                   or (f.get("decisao") in DECISOES_POUCAS and tem("cve_decisao")))

    def conjunto(sub: str, a: list) -> None:
        where.append(f"{'+' if desviar else ''}c.cve IN ({sub})")
        args.extend(a)
        conjuntos.append((sub, a))

    ordem_col, ordem_cond, _, _ = ORDENS[f.get("ordem")]
    if ordem_cond:
        where.append(ordem_cond)
    if not f.get("rejeitados"):
        where.append("c.status != 'Rejected'")
    if f.get("q"):
        expr = expressao_fts(f.get("q"))
        if expr:
            conjunto("SELECT rowid FROM cve_fts WHERE cve_fts MATCH ?", [expr])
    if f.get("kev"):
        where.append("c.kev = 1")
    if f.get("ransomware"):
        where.append("c.ransomware = 1")
    if f.get("epss"):
        where.append("c.epss >= ?")
        args.append(float(f.get("epss")))
    if f.get("cvss"):
        where.append("c.cvss >= ?")
        args.append(float(f.get("cvss")))
    if f.get("desde"):
        where.append("c.publicado >= ?")
        args.append(f.get("desde"))
    if f.get("ate"):
        where.append("c.publicado <= ?")
        args.append(f.get("ate"))
    if f.get("decisao"):
        where.append("c.decisao = ?")
        args.append(f.get("decisao"))
    if f.get("produto"):
        forn, nome = f.get("produto").split(":", 1)
        conjunto("SELECT cve FROM cve_produto WHERE produto = "
                 "(SELECT id FROM produto WHERE fornecedor = ? AND nome = ?)", [forn, nome])
    if f.get("cwe"):
        conjunto("SELECT cve FROM cve_cwe WHERE cwe = ?", [f.get("cwe")])
    if f.get("distro") or f.get("situacao"):
        cond, a = [], []
        if f.get("distro"):
            cond.append("rel = ?")
            a.append(f.get("distro"))
        if f.get("situacao"):
            est = SITUACOES[f.get("situacao")]
            cond.append(f"estado IN ({','.join('?' * len(est))})")
            a += est
        conjunto(f"SELECT cve FROM cve_distro WHERE {' AND '.join(cond)}", a)
    return where, args, conjuntos


def so_conjuntos(f: Filtro) -> bool:
    """Só filtros de conjunto (busca, produto, CWE, distro): o caso em que vale percorrer o índice da ordem.
    Com um filtro de coluna junto (KEV, decisão, nota, data), o planejador escolhe sozinho."""
    chaves = f.p.keys() - SEM_EFEITO_NO_PLANO
    return bool(chaves) and chaves <= CONJUNTOS


def sql_lista(f: Filtro, limite: int, varrer: bool = False, indices: frozenset | None = None) -> tuple[str, list]:
    """`varrer`: percorre o índice da ordem (só os que existem desde a primeira geração: nunca um índice novo,
    porque a API nova pode abrir uma geração antiga até a próxima publicação)."""
    where, args = _where(f, varrer, indices)
    col, _, tipo, indice = ORDENS[f.get("ordem")]
    if f.get("depois"):
        valor, num = f.get("depois").rsplit("~", 1)
        try:
            valor_t, num_t = tipo(valor), int(num)
        except ValueError:
            raise ParametroInvalido("depois") from None
        where.append(f"({col}, c.cve) < (?, ?)")
        args += [valor_t, num_t]
    de = f"cve c INDEXED BY {indice}" if varrer else "cve c"
    sql = (f"SELECT {COLUNAS}, {col} AS chave FROM {de}" + (" WHERE " + " AND ".join(where) if where else "")
           + f" ORDER BY {col} DESC, c.cve DESC LIMIT ?")
    return sql, args + [limite + 1]


def sql_estimativa(f: Filtro, rejeitados: int) -> tuple[str, list, int] | None:
    """Atalho da contagem com um só filtro de conjunto (busca, produto ou CWE) e nada mais: se o conjunto tem mais de
    LIMITE_CONTAGEM + (CVEs rejeitados) membros, pelo menos LIMITE_CONTAGEM + 1 não são rejeitados e o total é
    "10.000+" sem buscar linha nenhuma. Devolve (sql, args, teto) ou None quando o atalho não vale."""
    _, _, conjuntos = _condicoes(f)
    _, cond, _, _ = ORDENS[f.get("ordem")]
    # distro fica de fora: cve_distro tem CVEs que não estão na NVD (centenas por versão), e o conjunto
    # contaria membros que a lista nunca mostra. Busca, produto e CWE saem da própria tabela de CVEs.
    if len(conjuntos) != 1 or cond or not so_conjuntos(f) or f.get("distro") or f.get("situacao"):
        return None
    sub, args = conjuntos[0]
    teto = LIMITE_CONTAGEM + 1 + (0 if f.get("rejeitados") else rejeitados)
    return f"SELECT count(*) FROM ({sub} LIMIT {teto})", list(args), teto


def sql_contagem(f: Filtro, indices: frozenset | None = None) -> tuple[str, list]:
    where, args = _where(f, indices=indices)
    sql = ("SELECT count(*) FROM (SELECT 1 FROM cve c" + (" WHERE " + " AND ".join(where) if where else "")
           + f" LIMIT {LIMITE_CONTAGEM + 1})")
    return sql, args


def cursor_de(linha) -> str:
    return f"{linha['chave']}~{linha['cve']}"
