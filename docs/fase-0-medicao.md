# Fase 0: medição (03/12/2026)

Medido no oci-arm (ARM, 2 OCPU, 12 GB). Cada fonte rodou num container com o limite do coletor: 2 GB de memória, sem swap, sistema de arquivos só leitura, usuário 10001. A consulta das páginas rodou com o limite da API: 512 MB e 1 CPU.

Sobre a memória:
- **RSS** é o pico do próprio processo.
- **cgroup** é o `memory.peak` do container. Ele inclui o cache de disco, que o kernel libera quando falta memória.

## Fontes

| Fonte | Linhas | Tempo | RSS | cgroup | Observação |
|---|---|---|---|---|---|
| NVD, carga completa | 437.844 CVEs | ~11 min | 237 MB | 845 MB | 151 pedidos de 2.000; banco com 916 MB |
| NVD, incremental logo depois | 436 vistos, 0 gravados | 0,9 s | 39 MB | 26 MB | sem mudança na fonte, nada é regravado |
| KEV | 1.810 | 0,1 s | 37 MB | 28 MB | |
| EPSS | 418.178 | 4 s | 50 MB | 104 MB | modelo v2026.06.15 |
| Debian (11, 12, 13) | 147.888 | 3 s | 175 MB | 259 MB | JSON de 96 MB lido com ijson (backend C em ARM) |
| Ubuntu OVAL (20.04, 22.04, 24.04, 26.04) | 754.298 | 222 s | 78 MB | 173 MB | |
| Red Hat VEX (arquivo completo) | 9.673.412 | 251 s | 537 MB | 1.170 MB | 78.366 documentos, 23,9 GB descomprimidos; maior documento com 159 MB |
| Microsoft CVRF (217 meses válidos) | 54.480 | 361 s | 350 MB | 656 MB | 324 MB baixados; só 13.512 linhas (25%) trazem o build corrigido |
| cvelistV5 deltaLog | | 0,4 s | 104 MB | 116 MB | 25 MB |
| Ubuntu CVE Tracker (git) | | | | | **falhou**: o Launchpad respondeu 503 ao clone; ver "Pendências" |

**Retomada:** a carga da NVD foi morta com SIGKILL no índice 136.000 e, ao subir de novo, retomou de lá sem perder registros.

## NVD

| | Quantidade |
|---|---|
| Total | 437.844 |
| Com SSVC da CISA (`ssvcV203`) | 230.780 (53%) |
| Com CVSS 4.0 / 3.1 / 3.0 / 2.0 | 51.204 / 286.772 / 55.014 / 197.949 |
| Sem CVSS 3 nem 4 | 97.781 |
| Com produtos (CPE) | 328.406 |
| Status | Modified 245.846, Analyzed 82.416, Deferred 67.048, Rejected 19.440, Awaiting 12.849, Received 9.126, Undergoing 1.119 |
| JSON completo | 1,88 GB (0,63 GB com zstd); maior registro com 1,2 MB |

## Banco do site (`serve.db`)

| | |
|---|---|
| Montagem completa | 85 s (RSS 311 MB, cgroup 1.677 MB) |
| Tamanho | 1.369 MB, com o registro completo de cada CVE |
| Produtos distintos | 121.798 |

### 20 consultas típicas (512 MB, 1 CPU, 20 repetições)

| Consulta | p50 | p95 |
|---|---|---|
| KEV recentes, lista por prioridade, EPSS, CVSS, recentes | ≤ 0,1 ms | ≤ 0,5 ms |
| Página profunda (cursor) | 0,3 ms | 0,5 ms |
| Busca "openssl" / prefixo "moodl" | 0,6 / 0,4 ms | 2,9 / 1,1 ms |
| Busca da frase "remote code execution" | 24 ms | 30 ms |
| Busca + KEV | 4,8 ms | 8,2 ms |
| Contagem limitada a 10.001 | 1,3 ms | 3,3 ms |
| Produto Apache httpd / kernel Linux | 0,3 / 16,5 ms | 1,0 / 17,4 ms |
| CWE-79 mais recentes | 56 ms | 57 ms |
| Detalhe do CVE | 0,0 ms | 0,2 ms |
| Debian 12 sem correção / KEV no Ubuntu 24.04 | 3,0 / 0,1 ms | 7,7 / 0,5 ms |

"Fria" (primeira execução) ficou igual ao p95, mas o cache de disco do host já estava quente. Depois de um reboot, a primeira consulta de cada tipo será mais lenta.

## Aceite

| Critério | Meta | Medido | |
|---|---|---|---|
| Pico por fonte | ≤ 1,4 GB | maior RSS 537 MB; maior cgroup 1,17 GB (Red Hat) | ok |
| Carga inicial | ≤ 8 h | ~11 min a NVD; ~25 min todas as fontes | ok |
| Incremental | ≤ 15 min | 0,9 s (NVD) | ok |
| p95 sem cache | ≤ 300 ms | pior 57 ms | ok |

## Decisões que saem daqui

- **NVD direto:** a NVD já traz o SSVC da CISA em 53% dos CVEs. O vulnrichment fica como complemento, só se a fase 3 mostrar lacunas nos CVEs curados.
- **Red Hat:** a extração é grande (9,7 milhões de linhas, porque cada pacote corrigido aparece por variante EUS/AUS/E4S). A fase 2 guarda só o estado consolidado por (CVE, RHEL major, pacote).
- **Builds do Windows:** o CVRF só traz o build corrigido em 25% das linhas. O mapa de KB para build da v1 (páginas de histórico de atualizações) continua necessário na fase 2.
- **Montagem do `serve.db`:** passa de 1,6 GB no cgroup, mas o processo fica em 311 MB; o resto é cache de disco. A publicação incremental da fase 1 recalcula só os CVEs alterados.
- **CWE-79 mais recentes:** é a consulta mais lenta (57 ms). Vale um índice `cve_cwe(cwe, publicado)` na fase 1.

## Pendências

- **Ubuntu CVE Tracker:** o clone por git do Launchpad falhou com 503. A Canonical publica o mesmo estado em VEX (`security-metadata.canonical.com/vex/vex-all.tar.xz`, 84 MB), que é o caminho previsto para a fase 2.
- **SSVC nos CVEs do KEV:** a imagem usada rodou antes da correção da contagem. Ela será medida na fase 3, com a curadoria.
