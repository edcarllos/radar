# Curadoria

Os arquivos que o Radar lê do GitHub a cada coleta (`radar/fontes/curadoria.py`):

- `itens.json`: os itens curados, com gravidade, versões afetadas, correção por distro, mitigação e referências.
- `criticidade.json`: a importância de cada tecnologia e, quando difere, de cada item.
- `categorias-kev.json`: as categorias dos produtos do catálogo KEV.

Uma mudança aqui entra no site na coleta seguinte ao merge, sem implantar nada. Se o arquivo vier inválido, o coletor mantém a última versão boa e marca a fonte com erro em "Fontes". O CI valida os três arquivos com as mesmas regras (`tests/test_curadoria_repo.py`).

Propostas de item entram por pull request nesta pasta. Até 14/12/2026 estes arquivos ficavam no [repositório da v1](https://github.com/edcarllos/radar-vulnerabilidades), de onde foram copiados sem mudança.

Os textos dos itens (resumos, mitigações e orientações) estão sob [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/deed.pt_BR).
