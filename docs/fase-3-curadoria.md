# Fase 3: curadoria, alertas nacionais e Hoje (03/12/2026)

Os itens curados da v1 (título e resumo em português, decisão SSVC, prazo sugerido e estado de correção por versão de sistema), os alertas nacionais do CTIR Gov e do CAIS, a página "Hoje" e a saúde das fontes.

## Páginas e API

| Endereço | O que mostra |
|---|---|
| `/pt/` (Hoje) | itens curados explorados ou urgentes, do prazo mais curto ao mais longo; entradas novas no KEV; eventos (entrou no KEV, EPSS cruzou faixa); alertas nacionais recentes; aviso quando alguma fonte está atrasada |
| `/pt/itens` | todos os itens, com filtro por situação e tecnologia (lista fechada; parâmetro desconhecido dá 400) |
| `/pt/item/<id>` | resumo, exploração, versões afetadas, decisão com referência e prazo, SSVC, importância, CVSS/EPSS/KEV, versões mínimas (apps), mitigação, "como verificar" (só o texto), estado por sistema com pacote, versão e aviso, CVEs, alertas nacionais e referências |
| `/pt/alertas` | alertas do CTIR Gov e do CAIS: data, fonte, título, CVEs e link; selo quando a assinatura PGP do CAIS confere |
| `/pt/fontes` | cada fonte com a última coleta boa, idade, limite de atraso, licença ou termos |
| `/pt/cve/<id>` | ganhou a seção "Contexto": itens curados que contêm o CVE e alertas nacionais que o citam |
| `/api/v1/itens`, `/api/v1/item/<id>`, `/api/v1/alertas` | o mesmo em JSON |

Prazos aparecem sempre como "sugestão do Radar". Para CVE fora da curadoria, a importância do produto vem do `padrao` de `criticidade.json` (hoje "media"), como na v1.

## Fontes novas

| Fonte | O que vem | Frequência |
|---|---|---|
| Curadoria (`itens.json`, `criticidade.json`, `categorias-kev.json` da pasta `curadoria/`; até 14/12/2026, do repo da v1) | itens, importância por item e tecnologia, categorias do KEV | toda coleta; se vier inválida, fica a última versão boa e a fonte é marcada com erro |
| Listas DSA e DLA do Debian (salsa) | aviso → CVEs e aviso → pacote e versão por versão do Debian (o `cves_de` dos itens e o "piso" dos avisos) | toda coleta (GET condicional) |
| Avisos USN (`notices.json`, 16 páginas) | agora também aviso → CVEs | toda coleta |
| Ubuntu por CVE (`ubuntu.com/security/cves/<id>.json`) | só para os CVEs dos itens curados: estado por pacote com "não afetado" e "não existe nesta versão", nota CVSS 3 e prioridade | renova cópias com mais de 1 dia, 4 pedidos em paralelo, até 10 min por coleta |
| CTIR Gov (páginas do GSI) | título, data, CVEs e link | toda coleta, 1 pedido/s |
| CAIS/RNP (plataforma da RNP) | título, data, CVEs, link e resultado da assinatura PGP | toda coleta, 1 pedido/s |

Do CAIS e do CTIR o Radar guarda só título, data, CVEs e link, sem o texto (o site do CAIS reserva os direitos).

### Assinatura do CAIS

A chave pública do CAIS fica no repositório (`radar/dados/cais-pgp.gpg`), com a impressão digital fixada no código:

```
E8A1 B0C9 FE03 5C07 99B0  CCFA E33A 7507 5B08 030A   (criada em 11/06/2026, vence em 10/06/2031)
```

**Confirme essa impressão digital por um canal do próprio CAIS antes da publicação.** A conferência usa `gpgv` (na imagem) e aceita só assinatura válida dessa chave. Um dos alertas (Chrome, 26/11) publica só o pacote de assinatura, sem o texto assinado. A v1 o marca como falha e usa o nome do arquivo como título. A v2 separa esse caso: estado `sem-texto`, selo neutro "arquivo sem o texto", título e CVEs da própria lista do CAIS (só quando a data da lista bate com a do arquivo) e nada lido do arquivo. O alerta é relido uma vez por dia e sai da lista quando o CAIS publica o mesmo arquivo com texto.

## Regras (iguais à v1)

- **CVEs do item:** os da curadoria, mais os da NVD por produto (itens `nvd`), mais os dos avisos DSA, DLA e USN citados em `cves_de`, menos `cves_excluir`.
- **Marco** (`2026-11-01`): antes dele só entra item curado com exploração.
- **Itens `nvd`:** a v2 consulta a NVD inteira local, não a primeira página de 500 resultados; mesmo filtro de falsos positivos (regex, exclusões e CPE de outro produto), janela de 90 dias e nota mínima.
- **Situação:** CVE no KEV leva a "explorado"; nos itens `nvd`, "urgente" com nota 7,0 ou mais e "atenção" abaixo disso.
- **Decisão:** SSVC por CVE (CISA quando há; senão derivado do CVSS, com o vetor da Ubuntu quando a NVD não tem), importância por item, tecnologia ou padrão.
- **Prazo:** contado da data mais recente entre a última entrada no KEV, o `kev` da curadoria, a publicação e a primeira vez que o Radar viu o item.
- **Primeira vista:** semeada do `vulns.json` publicado pela v1, para que os prazos não recomecem na troca.
- **Alertas no item:** CAIS e CTIR dos últimos 120 dias.

## Fora desta fase

- Avisos USN citados em `cves_de` fora da janela dos 320 mais novos: 5 (USN-8952-1, USN-9064-1 e USN-8999-1 no `python-tornado-pillow`; USN-8895-2 e USN-9151-1 no `sistema-base-2026-11`). A v1 também não os resolve; ficam como estão.

- Inventário, scripts de correção e rollback (`correcao_app`, `rollback_app`) e o ajuste de exposição do inventário: fora do escopo, por decisão sua.
- Avisos do TrueNAS e a lista de `candidatos` da v1: ficam para depois.

## Paridade com a v1

### 1. Mesma entrada (resultado bruto)

A v1 (commit 5a763f1) baixou tudo com `coletar.sh --so-baixar` e gerou o `vulns.json` com `construir_dados.py --cache CACHE --data 2026-12-03` (`RADAR_PUBLICO=1`). A v2 leu os mesmos arquivos com os leitores dela e montou os itens com `radar.itens`, com o mesmo `vulns.json` anterior. O RHEL veio do VEX da v2 (na v1 vem da API Hydra, fonte diferente, como na fase 2). Comando: `python -m radar.paridade_itens`.

| Campo | Iguais | Diferentes |
|---|---|---|
| Itens publicados | 87 = 87 (nenhum só de um lado) | 0 |
| Situação | 87 | 0 |
| CVEs | 87 | 0 |
| Decisão (código, importância, exploração, automatizável, impacto) | 87 | 0 |
| Prazo (referência e vencimento) | 87 | 0 |
| KEV (data, prazo da CISA, ransomware, CVEs) | 87 | 0 |
| Pontuação (nota, versão, fonte, EPSS, prioridade Ubuntu) | 87 | 0 |
| Linhas Debian e Ubuntu (pacote, estado, versão, aviso) | 87 | 0 |
| Linhas RHEL | 82 | 5 |
| Alertas nacionais | 87 | 0 |
| Textos (título, resumo, afetadas, publicação, exploração) | 87 | 0 |
| Apps (versões mínimas, projeto original, componentes) | 87 | 0 |

Também iguais: os 6 itens fora do marco e os 10 itens `nvd` sem CVE na janela.

**As 5 diferenças no RHEL** (VEX × Hydra, mesma família de diferença da fase 2):

- `kernel-fragnesia`, RHEL 8: o VEX lista também os `kpatch-patch-*` corrigidos (RHSA-2026:23470).
- `libzstd-124851`, RHEL 9 e 10: o Hydra lista mais pacotes sem correção (`python-zstandard`, `python-zstd`, `rust-coreos-installer`, `trustee`, `libkrun`, `keylime-agent-rust`), o VEX não.
- `openjdk-2026-11`, RHEL 8: o Hydra dá `java-1.8.0-ibm` corrigido (RHSA-2026:102247); o VEX desses CVEs não traz essa correção e lista o pacote e os subpacotes como afetados. O pior estado no RHEL 8 passa de "parcial" para "sem correção".
- `python-tornado-pillow` e `tomcat-2026-11`, RHEL 8: o VEX lista mais componentes afetados sem correção (`python-docs`, `scipy`, `log4j*` e outros). No `tomcat-2026-11`, o pior estado no RHEL 8 passa de "parcial" para "sem correção".

### 2. Itens `nvd`: NVD inteira contra as 500 primeiras respostas

Os 20 itens `nvd` publicados na produção da v2 (NVD inteira local) têm exatamente os mesmos CVEs da v1: nenhum a menos e nenhum a mais, com a mesma situação e decisão. Não há CVE extra para explicar hoje.

### 3. Produção da v2 (fontes próprias, mesma data)

Comparando os itens publicados pela v2 (coleta 16, 03/12 23:43 UTC) com o `vulns.json` da v1 acima:

| Campo | Iguais | Diferentes |
|---|---|---|
| Situação, CVEs, decisão, prazo, KEV, alertas, textos, apps | 87 | 0 |
| Pontuação | 81 | 6 (só a prioridade da Ubuntu) |
| Linhas Debian e Ubuntu | 71 | 16 |
| Linhas RHEL | 82 | 5 (as mesmas da seção 1) |

As diferenças de pontuação e de linhas Ubuntu vêm da cobertura do "Ubuntu por CVE": a v1 baixa no máximo 10 minutos por coleta e o cache dela tinha 365 dos 835 CVEs curados; a v2 tem 808 (todos os 365 da v1 incluídos). Onde a v1 não tinha o arquivo, a linha fica "não verificado" ou sem prioridade; na v2 aparece o estado da Canonical. Com a mesma entrada (seção 1), as regras dão 100%.

## Medições na VM

| Fonte | Tempo |
|---|---|
| Curadoria | 0,6 s |
| DSA/DLA | 5,3 s (11.461 avisos, 69.639 pares aviso–CVE) |
| USN (16 páginas) | 119 s |
| Ubuntu por CVE | 797 s na primeira carga (200 CVEs): a ubuntu.com leva 6 a 16 s para gerar cada JSON. Completa em poucas coletas; o prazo de 10 min agora é conferido a cada 8 CVEs |
| CTIR Gov e CAIS | 267 s (110 alertas do CTIR, 18 do CAIS, 1 pedido por segundo; 17 assinaturas ok, 1 falha) |
| Páginas (uma requisição na VM, sem cache) | Hoje 56 ms, itens 36 ms, item 65 ms, alertas 35 ms, fontes 9 ms |

A primeira vista dos itens foi semeada dos 84 itens do `vulns.json` publicado pela v1 (03/12 09:36).
