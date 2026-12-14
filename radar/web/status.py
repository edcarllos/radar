"""Situação de operação para o vigia do servidor (`STATUS=` no app.conf): só avisos, nada além do que a página
"Fontes" já mostra. O vigia notifica cada aviso pelo Telegram de operação (nunca pelo canal público).

Avisos:
- fonte atrasada: último sucesso há mais de 30 h (diárias) ou 6 h (as outras; a agenda é de 2 em 2 h);
- NVD sem registros novos: o cursor `nvd.modificado` (`info.cursor` da fonte, fim da última janela que trouxe
  registros) parado há mais de 10 h. A coleta segue dando certo, mas a NVD responde vazio; quieta de verdade ela
  fica até ~7 h numa noite de fim de semana (12 a 13/12). Com a fonte já atrasada, só sai o aviso de atraso (o
  cursor envelhece junto);
- coleta presa: em andamento há mais de 3 h (a carga inicial fica de fora);
- coletor sem pulso: `estado.json` sem regravação há mais de 10 min;
- convivência com a v1 (fase 5, só se ligada): o último dia comparável tem diferença não explicada, ou nenhuma
  comparação há mais de 36 h.
"""

from datetime import UTC, datetime, timedelta

from .. import config

ATRASO_DIARIA = timedelta(hours=30)
ATRASO = timedelta(hours=6)
NVD_PARADA = timedelta(hours=10)
COLETA_PRESA = timedelta(hours=3)
SEM_PULSO = timedelta(minutes=10)
CONVIVENCIA_PARADA = timedelta(hours=36)


def _quando(v) -> datetime | None:
    try:
        d = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    return d if d.tzinfo else d.replace(tzinfo=UTC)


def _horas(d: timedelta) -> str:
    return f"{d.total_seconds() / 3600:.0f} h"


def avisos(estado: dict, agora: datetime | None = None) -> list[dict]:
    agora = agora or datetime.now(UTC)
    out = []
    if not estado:
        return [{"chave": "sem-estado", "texto": "coletor sem estado.json"}]
    pulso = _quando(estado.get("pulso"))
    if pulso and agora - pulso > SEM_PULSO:
        minutos = int((agora - pulso).total_seconds() // 60)
        out.append({"chave": "sem-pulso", "texto": f"coletor sem pulso há {minutos} min"})
    c = estado.get("coletando") or {}
    inicio = _quando(c.get("inicio"))
    if inicio and c.get("motivo") != "inicial" and agora - inicio > COLETA_PRESA:
        out.append({"chave": f"presa-{c.get('id')}",
                    "texto": f"coleta {c.get('id')} em andamento há {_horas(agora - inicio)} (fonte {c.get('fonte')})"})
    out += _convivencia(estado.get("convivencia"), agora)
    for f in estado.get("fontes") or []:
        nome = f.get("nome")
        limite = ATRASO_DIARIA if nome in config.DIARIAS else ATRASO
        ok = _quando(f.get("ultimo_ok"))
        if ok is None or agora - ok > limite:
            idade = f"último sucesso há {_horas(agora - ok)}" if ok else "nunca coletada com sucesso"
            erro = f"; erro: {f['erro'][:200]}" if f.get("erro") else ""
            out.append({"chave": f"atraso-{nome}", "texto": f"fonte {nome} atrasada: {idade}{erro}"})
        elif nome == "nvd":
            cursor = _quando((f.get("info") or {}).get("cursor"))
            if cursor and agora - cursor > NVD_PARADA:
                out.append({"chave": "parada-nvd",
                            "texto": f"fonte nvd sem registros novos há {_horas(agora - cursor)}"})
    return out


def _convivencia(c: dict | None, agora: datetime) -> list[dict]:
    ultimos = (c or {}).get("ultimos") or []
    if not ultimos:  # antes da primeira comparação não há o que cobrar
        return []
    feito = _quando(ultimos[-1]["feito_em"])
    if feito is None or agora - feito > CONVIVENCIA_PARADA:
        quando = f"há {_horas(agora - feito)}" if feito else "sem data"
        return [{"chave": "convivencia-parada", "texto": f"convivência v1 × v2: última comparação {quando}"}]
    comparaveis = [s for s in ultimos if s.get("comparavel")]
    if comparaveis and comparaveis[-1].get("nao_explicadas"):
        s = comparaveis[-1]
        return [{"chave": f"convivencia-{s['dia']}",
                 "texto": f"convivência v1 × v2 em {s['dia']}: {s['nao_explicadas']} diferença(s) não explicada(s) "
                          f"de {s['diferencas']}"}]
    return []
