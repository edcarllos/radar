"""Recua o cursor `nvd.modificado` para uma data: a próxima coleta pede de novo à NVD tudo o que mudou desde ela
(menos 1 h de sobreposição) e regrava os registros mais novos que os guardados.

Uso em produção, na pasta do app (a imagem só tem `radar/`; o script entra pela entrada padrão e roda no coletor,
com o mesmo usuário, o mesmo Python e a mesma trava):
    sudo docker compose exec -T coletor python - 2026-12-09T02:00:00Z < ferramentas/recuar_nvd.py
Fora do container, na raiz do repositório: RADAR_DADOS=/caminho/dos/dados python - <data> < ferramentas/recuar_nvd.py

- Pega a trava da coleta (`ctl/coleta.trava`) antes de ler o cursor e só solta depois de gravar. Com uma coleta em
  andamento, não espera: sai com código 1 e nada muda. Enquanto a trava está aqui, o coletor só adia a coleta.
- A data precisa de fuso (`Z` ou `+00:00`).
- Só recua: data igual ou depois do cursor atual é recusada.
- Recusa durante a carga completa (`nvd.carga`) ou sem cursor: aí a próxima coleta já faz a carga do zero.
"""

import fcntl
import sys
from datetime import datetime
from pathlib import Path

from radar import banco, config
from radar.fontes import nvd


def recuar(fontes_db: Path, ctl: Path, data: str) -> int:
    try:
        alvo = datetime.fromisoformat(data)
    except ValueError:
        print(f"data inválida: {data!r} (use, por exemplo, 2026-12-09T02:00:00Z)")
        return 2
    if alvo.tzinfo is None:
        print(f"a data precisa de fuso: {data!r} (use, por exemplo, 2026-12-09T02:00:00Z)")
        return 2
    if not fontes_db.is_file() or not ctl.is_dir():
        print(f"não achei {fontes_db} e {ctl}: confira RADAR_DADOS")
        return 2
    with open(ctl / "coleta.trava", "w") as trava:
        try:
            fcntl.flock(trava, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print("coleta em andamento: nada mudou; rode de novo quando ela terminar")
            return 1
        con = banco.abrir(fontes_db)
        try:
            atual = banco.ler_cursor(con, "nvd.modificado")
            if banco.ler_cursor(con, "nvd.carga") or not atual:
                print("a NVD está sem cursor ou no meio da carga completa: não há o que recuar")
                return 1
            if alvo >= datetime.fromisoformat(atual):
                print(f"nvd.modificado está em {atual}; {nvd._fmt(alvo)} não é anterior a isso: nada mudou")
                return 1
            with banco.transacao(con):
                banco.gravar_cursor(con, "nvd.modificado", nvd._fmt(alvo))
            print(f"nvd.modificado: {atual} -> {banco.ler_cursor(con, 'nvd.modificado')}")
            print("vale na próxima coleta (agenda de 2 em 2 h, ou \"Atualizar agora\" no site)")
            return 0
        finally:
            con.close()
            fcntl.flock(trava, fcntl.LOCK_UN)


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__)
        return 2
    return recuar(config.FONTES_DB, config.CTL, argv[1])


if __name__ == "__main__":
    sys.exit(main(sys.argv))
