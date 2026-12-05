# Desempenho: medições e otimizações (dezembro de 2026)

Toda mudança de desempenho entra com uma medição de antes e depois. As duas medições rodam na mesma bancada, sobre os mesmos dados, e a versão nova precisa dar o mesmo resultado que a antiga.

## Bancada (reproduzível)

A bancada roda no oci-arm (Ampere, 2 núcleos), fora da produção. Os dados são cópias da geração publicada e das fontes. A versão nova do código é montada por cima da imagem que está no ar (`-v código:/app/radar:ro`), então as dependências são as mesmas. Os limites são os da API (512 MB) com **1 CPU fixa** (`--cpus 1`), para que a outra CPU da VM não entre na conta.

```bash
# 1. dados: cópia da geração publicada (o mesmo arquivo para as duas versões; a nova ganha os índices dela)
cp ~/apps/radar-v2/dados/serve/atual/serve.db ~/dev/bench/serve.db

# 2. consultas pelo caminho da API (lista com contagem, detalhe, itens), 15 repetições
sudo docker run --rm --cpus 1 --memory 512m --memory-swap 512m --read-only --user 10001 \
  -e PYTHONPATH=/app -v $PWD/radar:/app/radar:ro -v ~/dev/bench:/b:ro -w /app radar:<sha> \
  python -m radar.bench /b/serve.db 15 [--planos]

# 3. API inteira (gunicorn, HTML e JSON): API num container de bancada na porta 18097, cliente fora dele
python3 ferramentas/bench_http.py 18097 10 8 30   # 10 repetições sequenciais; 8 clientes por 30 s
```

**Cuidados:**

- Nunca meça a produção: a carga divide a CPU com o site no ar, e o resultado não se repete.
- Rode fora do horário de coleta (`proxima` em `/api/v1/estado`).
- Rode cada versão duas vezes, alternando. Nas medições abaixo, a diferença entre rodadas da mesma versão ficou abaixo de 3%.

## 1. Consultas da lista de CVEs (PR "desempenho-consultas")

### O que a medição mostrou

| Problema | Causa | Exemplo |
|---|---|---|
| Contagem de filtro raro varria as 438.796 linhas | `decisao` e `ransomware` sem índice | `decisao=agir_agora`: 164 ms; `ransomware=1`: 150 ms |
| Filtro de conjunto grande buscava cada linha e só depois ordenava | busca, produto, CWE e distro viram `c.cve IN (…)`, e o SQLite parte da lista | CWE-79 (50.922 CVEs): 110 ms; Ubuntu 24.04 (31.434): 78 ms |
| Conjunto junto de uma coluna com poucas linhas começava pelo conjunto | o SQLite estima a lista do `IN` como pequena | CWE-79 com KEV: 148 ms; Ubuntu 24.04 com `agir_agora`: 96 ms |
| Contagem "nota ≥ X desde Y" buscava a linha | o índice não tinha as colunas da condição | CVSS ≥ 9 desde 2026: 65 ms |
| Com 8 acessos simultâneos e 1 CPU: 503 nas consultas acima de 800 ms | os casos acima, somados | 41 respostas 503 em 30 s; p99 de 1,4 s |

### O que mudou

1. **Índices `cve_decisao(decisao, prio, cve)` e `cve_ransomware` (parcial).**
2. **Plano adaptativo para filtros de conjunto** (`consultas.so_conjuntos`, `VARRER_MIN = 5.000`):
   - A contagem roda antes da lista.
   - Com 5.000 resultados ou mais e só filtros de conjunto, a lista percorre o índice da ordem (`INDEXED BY cve_prio` etc.) e confere quem está no conjunto. Isso é 3 a 4 vezes mais rápido.
   - Com poucos resultados acontece o contrário: um produto com 2 CVEs levaria 40 ms percorrendo o índice, contra 0,02 ms pelo plano normal. Por isso a troca depende da contagem.
   - Ao forçar o índice, o conjunto vai como `+c.cve IN (…)`. Sem o `+`, o SQLite usava o índice num *skip-scan* por `cve`, e CWE-79 por CVSS ficava mais lento: de 116 para 133 ms.
   - Só os índices de ordem que existem desde a primeira geração são forçados pelo nome.
3. **Atalho da contagem** (`consultas.sql_estimativa`), só para busca, produto ou CWE sozinhos:
   - Se o conjunto tem mais de 10.000 + (número de CVEs rejeitados) membros, pelo menos 10.001 não são rejeitados, e o total é "10.000+" sem buscar linha nenhuma.
   - Distro fica de fora: `cve_distro` tem CVEs que não estão na NVD (até 458 por versão), e o atalho poderia errar.
4. **Conjunto junto de KEV, ransomware ou uma decisão que não é "acompanhar":**
   - O SQL usa `+c.cve IN (…)` e o SQLite parte do índice da coluna, que tem poucas linhas.
   - O `Banco` lê os índices da geração aberta. Numa geração anterior a `cve_decisao` e `cve_ransomware`, a regra não vale, porque partir da coluna seria varrer a tabela (de 105 para 405 ms). Isso cobre as até 2 horas entre o deploy e a primeira publicação nova.
5. **`cve_pub` e `cve_cvss` com `status` e a outra coluna de faixa no fim.** A contagem "nota ≥ X desde Y" passa a ser coberta pelo índice. Os nomes continuam os mesmos.

Os índices novos ocupam ~30 MB num banco de 1,4 GB (+2,1%) e só chegam com a primeira publicação depois do deploy.

### Resultado (1 CPU, 512 MB; os dois bancos montados das mesmas fontes, cada um pela sua versão; média de 2 rodadas)

**Consultas** (`python -m radar.bench`, p50 em ms):

| Consulta | Antes | Depois |
|---|---:|---:|
| `ransomware=1` | 158,9 | 0,8 |
| `decisao=agir_agora` | 171,8 | 1,1 |
| `decisao=acompanhar` | 130,8 | 10,9 |
| `cvss=9&desde=2026-01-01` | 69,0 | 8,5 |
| `q=remote code execution` | 50,2 | 33,1 |
| `q=sql injection` | 53,4 | 25,7 |
| `q=windows&kev=1` | 47,5 | 12,1 |
| `cwe=CWE-79` | 112,8 | 25,6 |
| `cwe=CWE-79&kev=1` | 154,7 | 46,0 |
| `cwe=CWE-79&ordem=cvss` | 115,5 | 59,8 |
| `cwe=CWE-79`, 40ª página | 113,8 | 24,8 |
| `produto=linux:linux_kernel` | 31,6 | 15,6 |
| `ordem=recentes&produto=linux:linux_kernel` | 58,5 | 28,2 |
| `distro=u2404` | 80,6 | 41,0 |
| `distro=u2404&decisao=agir_agora` | 101,9 | 26,8 |
| `distro=u2404&ordem=cvss` | 83,7 | 41,8 |
| `distro=deb12&ordem=cvss&q=linux` | 143,1 | 95,9 |
| Conjunto minúsculo (`cwe=CWE-1333`, `produto=apache:http_server`, `distro=ws2025`) | 2,2 / 1,5 / 6,1 | 2,2 / 1,6 / 6,1 |
| Sem filtro, detalhe, itens, alertas, exploradas | iguais | iguais |
| **Soma dos p50 (44 consultas)** | **2.467** | **855 (−65%)** |

**API inteira** (`ferramentas/bench_http.py`, 36 URLs; duas rodadas):

| Medida | Antes | Depois |
|---|---:|---:|
| Soma dos p50 sequenciais | 1.219 / 1.220 ms | 425 / 430 ms (−65%) |
| 8 clientes por 30 s: pedidos por segundo | 26,3 / 27,2 | 75,2 / 74,8 (2,8×) |
| p95 | 1.039 / 995 ms | 337 / 360 ms |
| p99 | 1.434 / 1.397 ms | 488 / 475 ms |
| Respostas 503 (passou de 800 ms) | 50 / 40 | 0 / 0 |
| Memória da API | 208–213 MB | 212–214 MB |

**Corretude:**

- **Dados reais:** `ferramentas/conferir_consultas.py` despeja o total e os ids das 3 primeiras páginas de 37 filtros. Saiu igual entre:
  - código antigo no banco antigo;
  - código novo no banco novo;
  - código novo na geração antiga.
- **Testes:** `test_plano_adaptativo_nao_muda_o_resultado` compara os dois planos e o atalho em 19 filtros, sobre dados variados.
- **Geração antiga:** com o código novo e o banco de antes, nenhuma das 44 consultas fica mais lenta (soma 2.467 → 1.444 ms).

**Cache frio (achado):** numa primeira execução depois de as publicações da bancada encherem a memória, a contagem de `decisao=acompanhar` passou de 800 ms. São 10 mil buscas de linha em disco, num volume de rede. Repetida com o cache quente, levou 12 ms. Na produção, a geração nova é escrita pelo próprio coletor e fica no cache. Mesmo assim, consultas que buscam milhares de linhas são as primeiras a sofrer se faltar memória na VM.

### O que ficou de fora

- **Dois filtros de conjunto juntos** (`distro=deb12&ordem=cvss&q=linux`: 96 ms). É raro e fica dentro do limite. Não compensa um terceiro plano.
- **Índice "magro" com as colunas de filtro e ordem:** ganhou só 15–35% nos conjuntos, custava dezenas de MB e exigia `INDEXED BY` num índice novo.

## 2. Publicação (PR "desempenho-publicacao")

A publicação refaz o `serve.db` inteiro a cada coleta com mudança, ou seja, a cada 2 horas. Ela roda no container do coletor (2 GB) e divide a CPU com o site.

```bash
# mesmas fontes para as duas versões; PYTHONHASHSEED fixo (ver "Ordem dos produtos" abaixo)
sudo docker run --rm --cpus 1 --memory 2g --memory-swap 2g -e PYTHONHASHSEED=0 -e PYTHONPATH=/app \
  -e SQLITE_TMPDIR=/b/tmp -v ~/dev/bench:/b -v $PWD/radar:/app/radar:ro -w /app radar:<sha> \
  python /b/ferramentas/bench_publicar.py /b/pub_nova /b/dados/src/sources.db /b/dados/state/state.db 2026-12-05
python3 ferramentas/conferir_publicacao.py ~/dev/bench/pub_antiga ~/dev/bench/pub_nova   # precisa dar "idênticas"
```

### O que a medição mostrou (perfil com cProfile, 1 CPU)

| Etapa | Tempo | Observação |
|---|---:|---|
| CVEs da NVD (descomprimir e ler 438.796 JSONs, gravar) | ~65 s | custo de refazer tudo; ver "O que ficou de fora" |
| Correção por distro | ~17 s | `linhas_ubuntu`: 751 mil linhas, sem trabalho repetido |
| **Itens curados** | **~18–22 s** | `resultados_nvd`: para cada item e cada consulta, recalculava descrição e CPEs de todos os ~54 mil CVEs da janela de 90 dias (2,85 milhões de `_desc` e 1,35 milhão de `_criterios`) |
| Índices, FTS e ANALYZE | ~12–17 s | |
| **Pico de memória do processo** | **1.196 MB** | a janela guardava os ~54 mil registros decodificados (+660 MB só na etapa de itens) |

O mesmo `resultados_nvd` roda em toda coleta, em `cves_curados` (fonte `ubuntu_cve`).

### O que mudou

- **A janela da NVD calcula uma vez,** por CVE, o id, a descrição em minúsculas e os critérios CPE já separados (`_CamposNvd`).
- **A janela guarda o blob comprimido.** Só os CVEs que casam são decodificados de novo.
- **A ordem de iteração, o descarte por produto e o `d._nvd[cid]` continuam iguais.**

### Resultado (1 CPU, 2 GB, mesmas fontes, 2 rodadas alternadas)

| Medida | Antes | Depois |
|---|---:|---:|
| Etapa de itens curados | 18,2 / 17,7 s | 6,9 / 6,7 s (−62%) |
| Publicação completa (com downloads) | 111,1 / 109,0 s | 96,9 / 95,9 s (−12%) |
| Pico de memória do processo | 1.196 MB | 538 MB (−55%) |
| `cves_curados` (coleta `ubuntu_cve`), mediana de 5 | 7,5 s | 5,0 s (−33%) |
| Pico de memória em `cves_curados` | 986 MB | 319 MB (−68%) |

Com os dois PRs juntos, pelo `montar` real e com os índices do PR 1, a publicação levou 99,3 s, o `serve.db` ficou com 1.415 MB e o pico de memória em 538 MB. A conferência com a publicação antiga deu **idênticas**.

**Corretude:**

- `ferramentas/conferir_publicacao.py` comparou as duas publicações, todas as tabelas (inclusive as internas do FTS) e os 5 downloads: **idênticas**.
- `test_campos_da_janela_casam_como_antes` compara a nova comparação de CPE com a antiga.

**Ruído:** numa primeira série, a mesma versão variou de 100 a 130 s entre rodadas, porque havia outra carga na VM. A série acima foi repetida depois, com a VM quieta, e cada versão variou menos de 2%.

### Testado e descartado

- **`PRAGMA analysis_limit=1000` antes do ANALYZE:**
  - Corta o ANALYZE de 3,6–14,6 s para 0,4–1,5 s.
  - Com os índices do PR 1, porém, um plano mudou: CWE-79 em ordem de data passou a usar *skip-scan* em `cve_pub`.
  - Alguns segundos numa tarefa de fundo não valem um plano instável.

### Ordem dos produtos (achado, sem mudança)

- Os ids da tabela `produto` e a ordem dos produtos no texto do FTS saem da ordem de um `set` de tuplas de texto. Essa ordem muda a cada processo (`PYTHONHASHSEED`), então duas publicações das mesmas fontes diferem nessas tabelas.
- Não afeta o site: a URL usa `fornecedor:nome` e a busca não depende da ordem dos termos.
- A conferência roda com `PYTHONHASHSEED=0`.

## O que ficou de fora (achados para depois)

- **Coleta:** o tempo é quase todo espera de rede, não CPU.
  - `ubuntu_cve` leva 420–750 s quando há CVEs a renovar: pedidos à API da Canonical em lotes, com teto de tempo.
  - `usn` leva 78–127 s em toda coleta, mesmo sem mudança: 16 páginas de `notices.json`, com 1 s entre elas; pela conta, o servidor da Ubuntu leva de 4 a 7 s por página.
  - Encurtar isso significa pedir mais coisas e mais rápido a terceiros. Isso precisa de uma decisão sua e de conferir os termos de uso, não de uma otimização local.
- **Publicação incremental:** o maior custo restante (~65 s) é refazer os 438.796 CVEs a cada 2 horas. Recalcular só os alterados exige mudar a geração inteira e a paridade, o que é arriscado durante a convivência (fase 5). Fica para depois da troca.
