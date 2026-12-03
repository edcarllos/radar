# Fase 1: núcleo (03/12/2026)

NVD inteira, KEV e EPSS, coletados por um processo contínuo e publicados como banco imutável; site em português e API JSON. Tudo rodando no oci-arm em `radar-v2` (compose), por enquanto só em `127.0.0.1:8097`.

## Como funciona

- **Coletor** (`python -m radar.coletor`, 2 GB, `cpu_shares 256`, `nice 10`): incremental a cada 2 h, na primeira subida ou a pedido (`ctl/atualizar.pedido`). Uma coleta por vez (`flock`). Pulso em `ctl/estado.json` a cada 30 s; o healthcheck falha se passar de 10 min.
- **Publicação:** se algo mudou nas fontes, monta um `serve.db` completo numa pasta `gen-N` nova (cerca de 75 s) e troca o link `serve/atual` de forma atômica. Ficam só a geração no ar e a anterior; sobras de uma publicação interrompida são apagadas na próxima.
- **API** (gunicorn, 2 × 4 threads, 512 MB): abre a geração como imutável e só leitura, 800 ms por consulta, parâmetros de uma lista fechada (desconhecido → 400, fora de ordem → 301 para a URL canônica), paginação por cursor e contagem limitada a 10.000.
- **Privacidade:** sem cookie, sem script ou fonte de terceiros (CSP `default-src 'self'`), log sem IP, sem user agent e sem query string. O tema fica no `localStorage` do aparelho.

## Rotas

| Rota | O que é |
|---|---|
| `/pt/` | início: entradas recentes no KEV, mudanças, maior EPSS fora do KEV |
| `/pt/cves` | busca e filtros (texto, KEV, ransomware, decisão, CVSS, EPSS, datas, produto, CWE, ordem) |
| `/pt/cve/CVE-…` | página do CVE: CVSS por fonte, EPSS, KEV, SSVC, decisão sugerida, produtos e faixas, CWE, referências agrupadas, histórico |
| `/pt/sobre` | fontes, prazos e privacidade |
| `/api/v1/cves`, `/api/v1/cve/CVE-…` | o mesmo em JSON (até 200 por página) |
| `/api/v1/estado` | estado do coletor e geração publicada (sem cache) |
| `/healthz` | só "a API responde" |

## Aceite

Medido no oci-arm em 03/12/2026, com a imagem desta branch.

| Critério | Resultado |
|---|---|
| `kill -9` no meio da carga da NVD | morto em ~100 mil registros; ao subir de novo, **retomou no índice 108.000** e terminou a carga (437.865 CVEs em ~10 min, mais 85 s de publicação) |
| `kill -9` no meio da publicação | o site seguiu na geração anterior (200 OK); a coleta ficou marcada "interrompida"; a seguinte **republicou** (as mudanças pendentes continuavam marcadas) e **apagou a `gen-N` incompleta** |
| Repetir sem mudança na fonte gera 0 eventos | 8 coletas, **0 eventos** (KEV e EPSS sem mudança). Todas republicaram, porque a NVD de fato mudou registros entre elas (até 129 de uma vez). O caso "nada mudou, nada publica" está coberto por teste de unidade, não foi visto na VM |
| 50 acessos simultâneos por 10 min | 39.861 pedidos (66/s): 33.445 × 200, 6.412 × 404 (IDs aleatórios de propósito), **4 × 503** (consulta passou de 800 ms). p50 0,73 s, p95 1,68 s. **Sem OOM e sem reinício** nos dois containers. Pico de memória da API: 344 MB de 512 MB. Uma coleta com publicação rodou no meio (194 s, contra 75 s sem carga) |

O gerador de carga rodou na própria VM e dividiu as 2 CPUs com a API, então os tempos sob carga são pessimistas. Sem carga, as páginas mais pesadas respondem em 40 a 130 ms no servidor.

O `memory.peak` do coletor chegou a 2 GiB (o limite) durante a publicação sob carga, sem OOM: é cache de disco, que o kernel devolve. O processo ficou em ~300 MB.

## Diferenças em relação ao plano

- **Publicação completa em vez de incremental.** Montar o `serve.db` inteiro leva cerca de 75 s e evita uma classe inteira de erros de atualização parcial. Como a NVD muda quase sempre, cada coleta agendada republica: são 12 montagens de ~1,4 GB por dia. Se o disco ou o tempo pesarem, a fase 2 volta ao incremental.
- **Sem o limite de 6 consultas simultâneas.** Só o limite de 800 ms por consulta está implementado; o gunicorn tem 8 threads no total.
- **A API monta a pasta de dados inteira como só leitura** (inclui `sources.db` e `state.db`). Montar só `serve` e `ctl` fazia o Docker criar essas pastas como root antes do coletor.
- **Memória do coletor:** o `memory.peak` do cgroup chega a ~1,7 GB durante a publicação, quase todo cache de disco (o processo fica em ~300 MB). O alerta de 70% planejado para o vigia precisa olhar o RSS, não o `memory.peak`.

## Pendências para as próximas fases

- Distros (Debian, Ubuntu, Red Hat, Microsoft) e curadoria: fases 2 e 3.
- Inglês, "Atualizar agora" público, RSS, relatórios e publicação em `radar.esantos.info`: fase 4.
