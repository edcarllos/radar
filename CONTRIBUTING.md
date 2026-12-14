# Como contribuir

## Regras do projeto

- **Privacidade:** nenhuma funcionalidade pode exigir que a instituição informe os sistemas que usa. Issues e pull requests não devem conter servidores, versões instaladas ou IPs de ninguém.
- **Citações:** as normas (PPSI, Decreto 10.748, ANPD) são citadas só com o que foi conferido no texto oficial, com link. Os prazos de 1, 7, 30 e 90 dias são sempre rotulados como sugestão do Radar.
- **Alertas nacionais:** do CTIR Gov e do CAIS entram só título, data, CVEs e link, sem derivar o conteúdo.
- **Fontes:** só oficiais e públicas, com atribuição em [NOTICE.md](NOTICE.md).

## Curadoria

Os itens curados (`itens.json`), a importância de cada tecnologia (`criticidade.json`) e as categorias do KEV (`categorias-kev.json`) ficam em [`curadoria/`](curadoria/). Propostas de item entram por pull request nessa pasta, e o site as mostra na coleta seguinte ao merge.

## Código

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
pytest
ruff check .
```

- Python 3.14, só a biblioteca padrão sempre que possível.
- Cada fonte tem um parser em `radar/fontes/`, com testes sobre amostras fixas em `tests/amostras/`.
- Os textos da interface ficam em `radar/web/i18n/pt.json` e `en.json`, e os dois precisam ter as mesmas chaves.
