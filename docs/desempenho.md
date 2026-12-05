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

1. **Índices `cve_decisao(decisao, prio, cve)` e `cve_ransomware` (parcial).** São 7,8 MB num banco de 1,4 GB.
2. **Plano adaptativo para filtros de conjunto** (`consultas.so_conjuntos`, `VARRER_MIN = 5.000`):
   - A contagem roda antes da lista.
   - Com 5.000 resultados ou mais e só filtros de conjunto, a lista percorre o índice da ordem (`INDEXED BY cve_prio` etc.) e confere quem está no conjunto. Isso é 3 a 4 vezes mais rápido.
   - Com poucos resultados acontece o contrário: um produto com 2 CVEs levaria 40 ms percorrendo o índice, contra 0,02 ms pelo plano normal. Por isso a troca depende da contagem.
   - Só os índices de ordem que existem desde a primeira geração são forçados pelo nome. A API nova pode abrir uma geração antiga até a próxima publicação.
3. **Atalho da contagem** (`consultas.sql_estimativa`):
   - Vale com um único filtro de conjunto e nenhum outro filtro.
   - Se o conjunto tem mais de 10.000 + (número de CVEs rejeitados) membros, pelo menos 10.001 não são rejeitados. O total é então "10.000+" sem buscar linha nenhuma.
4. **Conjunto junto de KEV, ransomware ou uma decisão que não é "acompanhar":**
   - O SQL usa `+c.cve IN (…)`. O `+` não muda o resultado, mas tira o conjunto da escolha do ponto de partida, e o SQLite parte do índice da coluna, que tem poucas linhas.
   - Com "acompanhar" (374 mil linhas) seria pior, então fica de fora.
5. **`cve_pub` e `cve_cvss` com `status` e a outra coluna de faixa no fim.** A contagem "nota ≥ X desde Y" passa a ser coberta pelo índice. Os nomes continuam os mesmos, então as gerações antigas seguem compatíveis.

### Resultado (1 CPU, 512 MB, mesmo `serve.db`)

**Consultas** (`python -m radar.bench`, p50 em ms):

| Consulta | Antes | Depois |
|---|---:|---:|
| `ransomware=1` | 149,5 | 0,8 |
| `decisao=agir_agora` | 164,1 | 1,1 |
| `decisao=acompanhar` | 126,9 | 11,3 |
| `cvss=9&desde=2026-01-01` | 65,2 | 8,7 |
| `q=remote code execution` | 47,2 | 32,2 |
| `q=sql injection` | 50,7 | 25,5 |
| `q=windows&kev=1` | 45,2 | 12,0 |
| `cwe=CWE-79` | 109,7 | 25,8 |
| `cwe=CWE-79&kev=1` | 148,3 | 46,1 |
| `produto=linux:linux_kernel` | 30,5 | 16,2 |
| `distro=u2404` | 77,9 | 16,0 |
| `distro=u2404&decisao=agir_agora` | 96,4 | 27,1 |
| `cwe=CWE-79`, 40ª página | ~110 | 24,2 |
| Conjunto minúsculo (`cwe=CWE-1333`, `produto=apache:http_server`) | 2,2 / 1,5 | 2,3 / 1,5 |
| **Soma dos p50 (33 consultas)** | **1.634** | **468 (−71%)** |
| Pior p95 | 166 | 123 |

**API inteira** (`ferramentas/bench_http.py`, 36 URLs):

| Medida | Antes | Depois |
|---|---:|---:|
| Soma dos p50 sequenciais | 1.160 ms | 400 ms (−65%) |
| 8 clientes por 30 s: pedidos por segundo | 26,1 | 79,2 (3×) |
| p50 / p95 / p99 | 97 / 965 / 1.400 ms | 71 / 305 / 416 ms |
| Respostas 503 (passou de 800 ms) | 41 | 0 |
| Memória da API | 196–208 MB | 210–212 MB |

As páginas que não usam filtro ficaram iguais, dentro do ruído: início, detalhe do CVE, itens, alertas, feeds e API sem filtro.

**Corretude:**

- `test_plano_adaptativo_nao_muda_o_resultado` percorre todas as páginas de 18 filtros nos dois planos e confere que as páginas e o total saem idênticos, inclusive com o atalho da contagem.
- Os experimentos no banco real conferiram resultados iguais linha a linha antes de cada mudança.

### O que ficou de fora

- **Dois filtros de conjunto juntos** (`distro=deb12&ordem=cvss&q=linux`: 119 ms). É raro e fica dentro do limite. Não compensa um terceiro plano.
- **Índice "magro" com as colunas de filtro e ordem:** ganhou só 15–35% nos conjuntos, custava dezenas de MB e exigia `INDEXED BY` num índice novo.
