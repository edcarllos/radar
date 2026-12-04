"""Coletor contínuo: um processo só, que roda as fontes na agenda ou a pedido e publica uma geração nova.

- Agenda: incremental a cada 2 h. Na primeira vez (sem nada publicado), coleta logo ao subir.
- A pedido: o botão "Atualizar agora" do site cria `pedidos/atualizar.pedido`; o coletor vê em até 30 s e roda só as
  fontes incrementais (sem as diárias, o USN e o Ubuntu por CVE).
- Uma coleta por vez (flock em `ctl/coleta.trava`).
- Pulso: `ctl/estado.json` é regravado a cada 30 s por uma thread, inclusive durante uma carga longa.
  O healthcheck do container (`python -m radar.coletor --saude`) falha se o pulso passar de 10 min.
- Se uma fonte falha, as outras seguem; os dados anteriores dela continuam valendo e o erro aparece
  em "Fontes". Um SIGTERM ou SIGKILL no meio não estraga nada: cada fonte grava em transações, e a
  carga da NVD retoma do cursor.
"""

import fcntl
import json
import os
import sys
import threading
import time
import traceback
from datetime import UTC, datetime, timedelta
from pathlib import Path

from . import banco, config, estado, publicar
from .fontes import curadoria, debian, dsa, epss, kev, msrc, nacionais, nvd, redhat, ubuntu, ubuntu_cve, usn

INTERVALO = timedelta(hours=2)
CICLO_S = 30
PULSO_MAX = timedelta(minutes=10)


def _agora() -> datetime:
    return datetime.now(UTC)


def _iso(t: datetime | None) -> str | None:
    return t.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ") if t else None


def log(msg: str) -> None:
    print(f"{_iso(_agora())} {msg}", flush=True)


def _nvd(con, _downloads: Path) -> dict:
    return nvd.incremental(con, nvd.Cliente(config.segredo("nvd_api_key")), log=log)


FONTES = {  # em ordem: ubuntu_cve usa a curadoria, os avisos (dsa, usn) e a NVD
    "nvd": _nvd,
    "kev": kev.atualizar,
    "epss": epss.atualizar,
    "curadoria": curadoria.atualizar,
    "dsa": dsa.atualizar,
    "debian": debian.atualizar,
    "ubuntu": ubuntu.atualizar,
    "usn": usn.atualizar,
    "ubuntu_cve": ubuntu_cve.atualizar,
    "redhat": redhat.atualizar,
    "msrc": msrc.atualizar,
    "nacionais": nacionais.atualizar,
}
# Fontes pesadas (arquivos grandes, minutos de CPU): uma vez por dia, e nunca no "Atualizar agora".
DIARIAS = {"debian", "ubuntu", "redhat", "msrc"}
LENTAS = {"usn", "ubuntu_cve"}  # fora do "Atualizar agora": dependem da ubuntu.com, que às vezes leva minutos
INTERVALO_DIARIA = timedelta(hours=20)
REPETIR_FALHA = timedelta(hours=4)


class Painel:
    """Estado vivo do coletor, gravado em ctl/estado.json (o site lê para "Fontes" e "Atualizar agora")."""

    def __init__(self, ctl: Path):
        self.arquivo = ctl / "estado.json"
        self._trava = threading.Lock()
        self.dados: dict = {"coletando": None, "ultima_coleta": None, "proxima": None, "fontes": []}

    def atualizar(self, **campos) -> None:
        with self._trava:
            self.dados.update(campos)
            self.dados["pulso"] = _iso(_agora())
            tmp = self.arquivo.with_name(self.arquivo.name + ".tmp")
            tmp.write_text(json.dumps(self.dados, ensure_ascii=False, default=str), encoding="utf-8")
            os.replace(tmp, self.arquivo)

    def bater(self, parar: threading.Event) -> None:
        while not parar.wait(CICLO_S):
            self.atualizar()


class Coletor:
    def __init__(self, dados: Path | None = None, fontes: dict | None = None):
        base = dados or config.DADOS
        self.fontes_db = base / "src" / "sources.db" if dados else config.FONTES_DB
        self.estado_db = base / "state" / "state.db"
        self.serve = base / "serve"
        self.ctl = base / "ctl"
        self.downloads = base / "downloads"
        self.backup = base / "backup" / "state.db"  # cópia consistente para o restic do servidor
        for p in (self.fontes_db.parent, self.estado_db.parent, self.serve, self.ctl, self.downloads, base / "tmp"):
            p.mkdir(parents=True, exist_ok=True)
        self.fontes = fontes if fontes is not None else FONTES
        self.diarias = DIARIAS & set(self.fontes)
        self.painel = Painel(self.ctl)
        self.pedidos = base / "pedidos"  # a única pasta em que a API escreve
        self.pedidos.mkdir(exist_ok=True)
        self.pedido = self.pedidos / "atualizar.pedido"

    # ---------- agenda ----------
    def ultima_inicio(self) -> datetime | None:
        con = estado.abrir(self.estado_db)
        r = con.execute("SELECT max(inicio) FROM coleta WHERE fim IS NOT NULL").fetchone()[0]
        con.close()
        return datetime.fromisoformat(r) if r else None

    def motivo(self) -> str | None:
        if self.pedido.exists():
            return "pedido"
        if not (self.serve / "atual").exists():
            return "inicial"
        ultima = self.ultima_inicio()
        if ultima is None or _agora() - ultima >= INTERVALO:
            return "agenda"
        return None

    def proxima(self) -> datetime:
        ultima = self.ultima_inicio()
        return (ultima + INTERVALO) if ultima else _agora()

    def _diaria_vence(self, motivo: str, f: dict | None, agora: datetime) -> bool:
        if motivo == "pedido":
            return False
        if not f or not f.get("ultimo_ok"):
            tentou = f and f.get("ultima_tentativa")
            return not tentou or agora - datetime.fromisoformat(tentou) >= REPETIR_FALHA
        if agora - datetime.fromisoformat(f["ultimo_ok"]) < INTERVALO_DIARIA:
            return False
        tentou = f.get("ultima_tentativa")
        return not tentou or agora - datetime.fromisoformat(tentou) >= REPETIR_FALHA

    # ---------- coleta ----------
    def coletar(self, motivo: str) -> dict | None:
        trava = open(self.ctl / "coleta.trava", "w")  # noqa: SIM115 - fica aberta durante a coleta
        try:
            fcntl.flock(trava, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            trava.close()
            return None
        try:
            return self._coletar(motivo)
        finally:
            fcntl.flock(trava, fcntl.LOCK_UN)
            trava.close()

    def _coletar(self, motivo: str) -> dict:
        inicio = _agora()
        est = estado.abrir(self.estado_db)
        coleta = estado.iniciar_coleta(est, _iso(inicio), motivo)
        # o painel diz "coletando" antes de o pedido sumir: o site nunca vê "parado e sem pedido" no meio
        self.painel.atualizar(coletando={"id": coleta, "inicio": _iso(inicio), "motivo": motivo, "fonte": None})
        if motivo == "pedido":
            self.pedido.unlink(missing_ok=True)
        log(f"coleta {coleta} ({motivo}) começou")
        src = banco.abrir(self.fontes_db)
        banco.preparar(src)
        resultado = {}
        tempos = {f["nome"]: f for f in estado.fontes(est)}
        for nome, fn in self.fontes.items():
            if nome in self.diarias and not self._diaria_vence(motivo, tempos.get(nome), inicio):
                continue
            if motivo == "pedido" and nome in LENTAS:
                continue
            self.painel.atualizar(coletando={"id": coleta, "inicio": _iso(inicio), "motivo": motivo, "fonte": nome})
            t0 = time.monotonic()
            erro, info = None, {}
            try:
                info = fn(src, self.downloads) or {}
            except Exception as e:  # noqa: BLE001 - uma fonte com problema não derruba a coleta
                erro = f"{type(e).__name__}: {e}"[:500]
                log(f"fonte {nome} falhou: {erro}")
                traceback.print_exc()
            info["segundos"] = round(time.monotonic() - t0, 1)
            resultado[nome] = {"erro": erro, **info}
            estado.registrar_fonte(est, nome, _iso(_agora()), erro, info)
            log(f"fonte {nome}: {'erro' if erro else 'ok'} em {info['segundos']} s")

        # eventos pendentes -> state.db (com o número da coleta); depois saem das fontes
        pendentes = src.execute(
            "SELECT id, quando, fonte, tipo, cve, detalhe FROM evento_pendente ORDER BY id"
        ).fetchall()
        if pendentes:
            with banco.transacao(est):
                est.executemany("INSERT INTO evento(coleta, quando, fonte, tipo, cve, detalhe) VALUES(?,?,?,?,?,?)",
                                [(coleta, q, f, t, c, d) for _, q, f, t, c, d in pendentes])
            with banco.transacao(src):
                src.execute("DELETE FROM evento_pendente WHERE id <= ?", (pendentes[-1][0],))

        mudou = src.execute("SELECT 1 FROM alterado LIMIT 1").fetchone() is not None
        publicada = None
        if mudou or pendentes or not (self.serve / "atual").exists():
            try:
                publicada = publicar.publicar(self.serve, self.fontes_db, self.estado_db, coleta, log=log)
                with banco.transacao(src):
                    src.execute("DELETE FROM alterado")  # nada mais grava nas fontes durante a coleta (trava)
                estado.gravar_itens(est, publicada.pop("itens_estado", {}))
                estado.gravar_relatorios(est, publicada.pop("relatorios_novos", {}))
                log(f"geração {publicada['geracao']} publicada em {publicada['segundos_total']} s")
            except Exception as e:  # noqa: BLE001 - mantém a geração anterior no ar
                resultado["publicacao"] = {"erro": f"{type(e).__name__}: {e}"[:500]}
                log(f"publicação falhou: {e}")
                traceback.print_exc()
        src.close()
        fim = _agora()
        est.execute("UPDATE coleta SET fim=?, fontes=?, publicada=?, geracao=? WHERE id=?",
                    (_iso(fim), json.dumps(resultado, ensure_ascii=False, default=str), int(bool(publicada)),
                     publicada["geracao"] if publicada else None, coleta))
        ultima = {"id": coleta, "inicio": _iso(inicio), "fim": _iso(fim), "motivo": motivo,
                  "publicada": bool(publicada), "segundos": round((fim - inicio).total_seconds())}
        self.painel.atualizar(coletando=None, ultima_coleta=ultima, fontes=estado.fontes(est),
                              proxima=_iso(fim + INTERVALO))
        try:
            estado.copiar(est, self.backup)
        except Exception as e:  # noqa: BLE001 - backup não derruba a coleta
            log(f"cópia do state.db falhou: {e}")
        est.close()
        log(f"coleta {coleta} terminou em {ultima['segundos']} s")
        return {"coleta": coleta, "publicada": publicada, "fontes": resultado}

    # ---------- laço ----------
    def rodar(self) -> None:
        est = estado.abrir(self.estado_db)
        with banco.transacao(est):  # coleta que não terminou (kill -9, queda): fica marcada no histórico
            est.execute("UPDATE coleta SET motivo = motivo || ' (interrompida)' WHERE fim IS NULL "
                        "AND motivo NOT LIKE '%(interrompida)'")
        self.painel.atualizar(fontes=estado.fontes(est), proxima=_iso(self.proxima()))
        est.close()
        parar = threading.Event()
        threading.Thread(target=self.painel.bater, args=(parar,), daemon=True).start()
        log("coletor no ar")
        while True:
            m = self.motivo()
            if m:
                self.coletar(m)
            time.sleep(CICLO_S)


def saude(ctl: Path) -> bool:
    try:
        d = json.loads((ctl / "estado.json").read_text(encoding="utf-8"))
        return _agora() - datetime.fromisoformat(d["pulso"]) < PULSO_MAX
    except (OSError, ValueError, KeyError, TypeError):
        return False


def main(argv: list[str]) -> int:
    if "--saude" in argv:
        return 0 if saude(config.CTL) else 1
    os.nice(10)
    Coletor().rodar()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
