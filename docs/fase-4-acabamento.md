# Fase 4: acabamento e publicação (04/12/2026)

## O que entrou

| Recurso | Onde |
|---|---|
| Inglês | `/en/...` em todas as páginas; `en.json` com as mesmas chaves do `pt.json` (teste na CI). O texto da curadoria fica em português, marcado com `lang="pt-BR"` e o aviso "Curated text is in Portuguese only". Troca de idioma na mesma página e `hreflang`. |
| Tema | claro, escuro ou automático; a escolha fica no `localStorage` do aparelho (fase 1, agora testado no navegador). |
| "Atualizar agora" | botão em todas as páginas (só com JavaScript); `POST /api/v1/refresh`. Detalhes abaixo. |
| Exploradas | `/pt/exploradas`: as 1.811 entradas do KEV × 13 versões de sistema, 100 por página, filtro por família. Planilha completa em `/downloads/kev-distros.csv`. |
| Relatório mensal | `/pt/relatorio` e `/pt/relatorio/AAAA-MM` (e `/api/v1/relatorio/AAAA-MM`), com versão para imprimir. Detalhes abaixo. |
| Conformidade | `/pt/conformidade`: PPSI (controle 7, ciclo mensal ou menor), Decreto 10.748/2021 art. 12, IX (sanar com urgência, em especial o que os alertas do CTIR Gov apontam), Resolução CD/ANPD 15/2024 (3 dias úteis), prazo da CISA como referência. Só citações conferidas na fonte, com link e paráfrase. |
| Privacidade | `/pt/privacidade`: sem cookies, sem analytics, sem terceiros; registros sem IP; tema no aparelho; Cloudflare como operadora. |
| API e dados abertos | `/pt/api`: documentação da API JSON, feeds Atom (`/pt/feeds/itens.atom`, `kev.atom`, `alertas.atom`) e arquivos completos (`/downloads/`). |
| Arquivos completos | `cves.csv.gz`, `kev-distros.csv`, `itens.json`, `alertas.json` e `NOTICE.txt`, gerados a cada publicação ao lado do `serve.db` e servidos em pedaços (a API tem 512 MB). Só campos de resumo. |
| `security.txt` | `/.well-known/security.txt`, apontando para o relato privado do GitHub. |

## "Atualizar agora"

- Exige o cabeçalho `X-Radar-Atualizar: 1` e mesma origem (Origin igual ao site ou ao próprio Host; `Sec-Fetch-Site` "same-origin"). Sem isso, 403.
- Uma trava de arquivo (`flock`) serializa os pedidos entre os 2 workers e as 8 threads do gunicorn. Coleta em andamento ou pedido na fila: 202, sem criar nada. Menos de 30 min desde o último pedido aceito ou do fim da última coleta: 429 com `Retry-After`. Senão grava a hora em `pedidos/ultimo` e cria `pedidos/atualizar.pedido` com `O_EXCL`.
- O coletor marca "coletando" antes de apagar o pedido, para o site nunca ver "parado e sem pedido" no meio.
- A API escreve só em `pedidos/` (montada à parte; o resto de `/data` segue só leitura). O coletor cria a pasta com uid 10001 e a API só sobe depois do coletor saudável.
- O pedido roda só as fontes incrementais: NVD, KEV, EPSS, curadoria, DSA/DLA e alertas nacionais. Ficam de fora as diárias (Debian, Ubuntu, Red Hat, Microsoft) e as que dependem da ubuntu.com (USN e Ubuntu por CVE): na noite de 03/12 o USN levou 585 s e falhou com só 282 avisos. Sem elas, o pedido leva cerca de 20 s de fontes mais 113 s de publicação.
- Nada identifica quem clicou; todos recebem a mesma resposta.

**Teste na VM, contra o gunicorn real:** 100 POSTs simultâneos receberam 202, deixaram um único arquivo de pedido e uma única hora em `pedidos/ultimo`, e geraram 1 coleta. Sem o cabeçalho ou com outra origem: 403.

## Relatório mensal e indicadores PPSI

- A partir de novembro de 2026. O mês corrente é parcial e recalculado a cada publicação; um mês fechado é calculado uma vez, na primeira publicação depois do fim do mês, e congelado no `state.db` (mesmo conteúdo na URL permanente).
- Por mês: entradas no KEV (total, ransomware, categoria pela `categorias-kev.json`), EPSS atual delas por faixa, CVEs publicados na NVD por severidade, alertas nacionais e itens curados novos.
- **Indicadores de ecossistema** (sem nenhum dado de instituição): das entradas no KEV do mês que cada versão de sistema lista como afetadas, quantas têm correção hoje; no Debian e no Ubuntu, quantas tiveram o primeiro aviso de correção que cita o CVE naquela versão (DSA/DLA pelas listas do salsa, USN) em até 7 e 30 dias da entrada no KEV, e a mediana em dias. Aviso anterior à entrada no KEV conta como 0 dia.
- **Limites:** o RHEL e o Windows não trazem a data do aviso nas fontes da v2, então só aparece "correção hoje". Correção sem aviso datado conta à parte ("sem aviso datado"). Não há preenchimento retroativo: a v2 só tem histórico próprio desde 03/12/2026; novembro usa as datas dos próprios avisos e do KEV.

## Acessibilidade e "sem terceiros"

Job `navegador` na CI (Chrome do runner, Playwright 1.65.2 com hashes, axe-core 4.10.2 conferido pelo sha256):

- axe com as regras WCAG 2.0, 2.1 e 2.2 A/AA em 20 páginas, nos temas claro e escuro, em português e inglês: **0 violações** (o teste confere que o axe avaliou as regras, inclusive contraste).
- Nenhuma requisição fora do site, nenhum `Set-Cookie`, nenhum cookie no navegador e nenhum erro no console (a CSP sem `unsafe-eval` bloqueou até o `wait_for_function` do próprio teste).
- O tema troca e persiste; o "Atualizar agora" mostra a espera dentro da janela; sem JavaScript o site funciona e o botão não aparece.

## Publicação (04/12/2026)

Portão liberado por você: impressão digital do CAIS (`E8A1 B0C9 FE03 5C07 99B0 CCFA E33A 7507 5B08 030A`) confirmada; relato privado de vulnerabilidades ligado no repositório.

**App do `srv`** (`~/apps/radar-v2`, clone do repositório):

- `app.conf`: compose, porta 8097, SAUDE `/healthz`, HOST `radar.esantos.info` (túnel central), ATUALIZAR `ferramentas/implantar.sh` (git pull, imagem `radar:<sha>`, compose up; voltar a versão é trocar `RADAR_BUILD` no `.env`), BACKUP `dados/backup/state.db`, STATUS `/api/v1/status`.
- Dados em `~/apps/radar-v2/dados` (fora do git e do contexto de build, pelo `.dockerignore`). O `~/dev/radar` fica só para testes: o `.env` antigo virou `radar-v2.env.desativado`, porque o mesmo nome de projeto compose substituiria a produção.
- Backup: ao fim de cada coleta o coletor grava `backup/state.db` com `VACUUM INTO` e troca atômica; o restic leva essa cópia (nunca o arquivo vivo). Primeiro backup da app: 4 arquivos, 0,1 MB.
- Vigia compartilhado (`~/infra`, commit `vigia: STATUS= por app e pico de memória dos containers`):
  - `STATUS=` opcional no `app.conf`: o vigia lê `{"ok", "avisos": [{"chave", "texto"}]}` e manda cada aviso ao Telegram de operação (um por chave a cada 6 h). O Radar avisa fonte atrasada (mais de 30 h nas diárias, 6 h nas outras), coleta presa há mais de 3 h e coletor sem pulso.
  - Pico de memória (`memory.peak` do cgroup) de qualquer container acima de 70% do limite, lido pelo host, sem expor nada no site.

**Cloudflare** (zona `esantos.info`, plano grátis):

| Item | Antes | Agora |
|---|---|---|
| Bot Fight Mode | desligado | sem mudança (o Mobilog não é afetado) |
| Web Analytics / RUM | "Enable, excluding EU" (injetava o script para o Brasil; 0 visitas em 24 h) | desligado na zona |
| Email Obfuscation | ligado na zona | desligado só em `radar.esantos.info` (regra de configuração, que também desliga RUM, Zaraz, Fonts e Rocket Loader no host) |
| Rocket Loader, Fonts, Speed Brain | desligados | sem mudança |
| Cache | — | regra de cache só no host: elegível, TTL da borda e do navegador pelo `Cache-Control` da origem (sem isso a zona trocava o `max-age=60` por 4 h) |
| Limite de taxa | — | 100 requisições a cada 10 s por IP no host; bloqueio de 10 s (a única regra do plano grátis) |

**Conferência pelo endereço público:**

- CSP presente; nenhum `Set-Cookie` em 11 rotas (páginas, feed, API, downloads, `security.txt`, 404); nenhum script injetado (`cloudflareinsights`, `email-decode`, `rocket-loader`, `cdn-cgi`).
- No navegador: `document.cookie` vazio, todos os recursos de `radar.esantos.info`, nenhum erro no console.
- Cache: `/pt/` MISS e depois HIT; `/api/v1/estado` BYPASS (`no-store`); navegador recebe `max-age=60`.
- "Atualizar agora" pela borda: sem cabeçalho ou com outra origem, 403; mesma origem, 202 e a coleta 19 rodou em 127 s.
- Limite de taxa: 160 requisições em rajada, 94 com 200 e 66 com 429; 12 s depois, 200.
- Busca por `CVE-2024-3094` redireciona para a página do CVE.
