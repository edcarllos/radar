# Radar de Vulnerabilidades (v2)

Site público e gratuito com **todos os CVEs da NVD**. Para cada um, o Radar junta o catálogo KEV da CISA, o EPSS, a decisão SSVC e a situação da correção no Debian, na Ubuntu, no RHEL e no Windows Server. A ordem de prioridade pensa na TI de instituições públicas de ensino e pesquisa.

> **Estado:** no ar em https://radar.esantos.info desde 14/12/2026, quando substituiu a v1. O endereço antigo (https://edcarllos.github.io/radar-vulnerabilidades/) leva para cá.

*English: public site covering every CVE in the NVD, enriched with CISA KEV, EPSS, SSVC and per-distro fix status (Debian, Ubuntu, RHEL, Windows Server). The interface will be available in Portuguese and English.*

## O que muda em relação à v1

- **Cobertura:** a v1 só via até 500 resultados da NVD por produto; a v2 cobre a NVD inteira e atualiza só o que mudou.
- **Uma página por CVE**, com link permanente: CVSS com a fonte de cada nota, EPSS, KEV, decisão, correção por distro, referências e alertas nacionais.
- **Página inicial** com o que está explorado ou é urgente; o restante se encontra pela busca e pelos filtros.
- **Português e inglês**, tema claro ou escuro, e o site funciona sem JavaScript.
- **Coleta contínua** num servidor próprio, com botão "Atualizar agora".

Os scripts de verificação, correção e rollback da v1 deixaram de ser publicados na troca. O código deles continua no [repositório da v1](https://github.com/edcarllos/radar-vulnerabilidades).

## Privacidade (LGPD) e PPSI

- O Radar **não pede** que a instituição informe os sistemas que usa e não coleta inventário, IPs ou resultados de verificação.
- O site não usa cookies, contas, formulários, analytics nem scripts, fontes ou imagens de terceiros.
- Os registros de acesso guardam só hora, caminho, status e duração. Não guardam IP nem navegador.
- **Prazos:** 1, 7, 30 e 90 dias são sugestão do Radar (método SSVC). As referências oficiais são o PPSI (controle 7.7: correção no ciclo mensal ou menor) e, para órgãos federais, o Decreto 10.748/2021 (art. 12, IX). O prazo da CISA aparece como referência dos EUA.

## Arquitetura

- **Linguagem e banco:** Python 3.14 e SQLite (FTS5), sem framework e sem etapa de build.
- **Coletor:** baixa cada fonte de forma condicional, lê em streaming e aplica só as diferenças. Roda com limite de memória.
- **Site:** HTML gerado no servidor, com o banco aberto só para leitura, e a API JSON.
- **Hospedagem:** Docker Compose numa VM, publicado pelo Cloudflare Tunnel.

## Licença

- **Código:** licença MIT (veja [LICENSE](LICENSE)).
- **Textos dos itens curados** (`curadoria/itens.json`): resumos, mitigações e orientações, sob [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/deed.pt_BR).
- **Dados das fontes:** seguem os termos de cada fonte (veja [NOTICE.md](NOTICE.md)).

This product uses the NVD API but is not endorsed or certified by the NVD.
