"""A curadoria fica em `curadoria/` deste repositório e o coletor a lê do GitHub: um arquivo inválido no main
faria a fonte falhar em produção. O CI barra antes do merge, com as mesmas regras do coletor."""

import json
from pathlib import Path

import pytest

from radar.fontes import curadoria

PASTA = Path(__file__).resolve().parents[1] / "curadoria"


@pytest.mark.parametrize("nome", curadoria.ARQUIVOS)
def test_arquivo_da_curadoria_valido(nome):
    d = json.loads((PASTA / nome).read_text(encoding="utf-8"))
    assert curadoria.validar(nome, d) == []


def test_endereco_da_curadoria_e_este_repositorio():
    assert curadoria.BASE == "https://raw.githubusercontent.com/edcarllos/radar/main/curadoria/"
