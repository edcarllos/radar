# Fase 2: distros (03/12/2026)

Estado de correção por versão de sistema, com as regras da v1, para Debian 12 e 13, Ubuntu 20.04, 22.04, 24.04 e 26.04, RHEL 8, 9 e 10 e Windows Server 2016, 2019, 2022 e 2025. Aparece na página de cada CVE (uma seção por versão, com pacote, estado, versão corrigida e aviso), nos filtros "Sistema" e "Situação" da busca e na API (`distros` no detalhe; `distro` e `situacao` na lista).

## Fontes

| Fonte | O que vem | Frequência | Tempo na VM |
|---|---|---|---|
| Debian Security Tracker (JSON, ~96 MB) | estado por pacote em bookworm e trixie | diária | 3 s (sem mudança) |
| OVAL da Canonical (4 versões) | corrigido, só Ubuntu Pro, kernels por variante e "pode precisar de correção" | diária | ~22 min com o VEX |
| VEX da Canonical (`vex-all.tar.xz`, 84 MB) | sem correção, adiado e em triagem (o que o UCT dava na v1); avisos USN | diária | (junto) |
| `notices.json` da Ubuntu (16 páginas) | os 320 avisos USN mais novos, como na v1 | toda coleta, inclusive no "Atualizar agora" | 98 s (medido; 16 pedidos com 1 s de intervalo) |
| VEX da Red Hat (CSAF) | carga completa pelo `.tar.zst` (~450 MB, apagado depois); depois só `changes.csv` e `deletions.csv` | diária | 211 s completa |
| CVRF da Microsoft (217 meses) | KB e build corrigido por produto; histórico de atualizações para os KBs sem build | diária, só meses alterados | 358 s completa |

As fontes diárias rodam no máximo a cada 20 h, repetem falha depois de 4 h e nunca rodam no "Atualizar agora".

## Regras (iguais à v1)

- **Códigos:** c corrigido, p só Ubuntu Pro, a sem correção, d adiado ou não será corrigido, t em triagem, u sem dado para distinguir, n não afetado.
- **Pior caso por CVE e versão** (o "so" da `exploradas.json`): Debian e Ubuntu pegam a primeira linha do índice da v1 com o pior estado na ordem a < u < t < d < p < c. No RHEL vale "a" se algum pacote está afetado; senão "d"; senão "c" com a maior versão. No Windows, o KB da atualização cumulativa com o menor build.
- **Ubuntu:**
  - O OVAL dá c, p e kernels.
  - O "pode precisar de correção" recebe o estado do VEX: needs fixing → a; decided to not fix, no longer supported ou deferred → d; em análise → t. Sem dado no VEX, fica t, como o padrão da v1.
  - As versões dos 320 avisos USN mais recentes entram no índice.
- **RHEL:**
  - Só o RHEL comum (CPE `enterprise_linux:N`), sem EUS, SAP e afins.
  - Pacotes de módulo, `mingw*` e `*-doc` ficam de fora.
  - "Will not fix" e "Out of support scope" viram d.
- **Windows:** só a remediação "Vendor Fix" do CVRF, de subtipo "Security Update". O hotpatch fica de fora.

## Paridade com a v1

**Mesma entrada.** O `completo.py` da v1 rodou sobre os mesmos arquivos que a v2 baixou, e o índice foi comparado linha a linha (tipo, pacote, estado, versão, CVE). Comando: `python -m radar.paridade indice`.

| Versão | Linhas | Iguais |
|---|---|---|
| Debian 12 | 63.250 | 100% |
| Debian 13 | 63.409 | 100% |
| Ubuntu 20.04 | 146.326 | 100% |
| Ubuntu 22.04 | 270.873 | 100% |
| Ubuntu 24.04 | 235.004 | 100% |
| Ubuntu 26.04 | 98.290 | 100% |

**KEV por versão, mesmo dia.** O "so" da `exploradas.json` publicada pela v1 em 03/12 foi comparado com o pior caso da v2. Comando: `python -m radar.paridade kev`.

| Versão | CVEs | Iguais | Com explicadas | Diferenças |
|---|---|---|---|---|
| Debian 12 / 13 | 229 / 231 | 100% | 100% | — |
| Ubuntu 20.04 / 26.04 | 90 / 16 | 100% | 100% | — |
| Ubuntu 22.04 | 96 | 56,3% | **100%** | 42 × UCT `retired/` |
| Ubuntu 24.04 | 78 | 46,2% | **100%** | 42 × UCT `retired/` |
| RHEL 8 | 85 | 97,6% | 97,6% | 1 sufixo de versão, 1 empate de pacote |
| RHEL 9 | 57 | 98,2% | 98,2% | 1 empate de pacote |
| RHEL 10 | 18 | 100% | 100% | — |
| Windows Server 2016 | 158 | 98,7% | 100% | 2 só na v2 (fornecedor) |
| Windows Server 2019 | 157 | 98,1% | 100% | 3 só na v2 (fornecedor) |
| Windows Server 2022 | 109 | 97,2% | 100% | 3 só na v2 (fornecedor) |
| Windows Server 2025 | 42 | 95,2% | 100% | 2 só na v2 (fornecedor) |

### Diferenças explicadas

1. **Ubuntu, v1 "em triagem" × v2 "adiado" (42 CVEs em cada versão: 39 do `qtwebkit-opensource-src`, 2 do `mozjs102` e 1 do `openjdk-8`).**
   - A v1 lia só a pasta `active/` do Ubuntu CVE Tracker. Nenhum dos 42 está lá (conferido um a um no Launchpad em 03/12); os 13 conferidos em `retired/` estão nela.
   - Sem o dado, a v1 caía no padrão "t". O VEX traz o estado real: "decided to not fix" (`ignored` no UCT), que a própria regra da v1 traduz como "d".
   - **A v2 está certa aqui.**
   - Atenção: o modo `indice` compara os estados em aberto como "u", então estas linhas do KEV são a única conferência da tradução VEX → UCT (a, d, t).
2. **RHEL, empate de pacote.** Thunderbird e Firefox foram corrigidos na mesma versão; a v1 pegava o primeiro na ordem da API Hydra, e a v2 pega o primeiro em ordem alfabética. Estado e versão batem.
3. **RHEL 8, `spice-client-win`.** A Hydra mostrava `0:8.10-1`, e o VEX traz o release completo do pacote-fonte, `0:8.10-1.el8_10`.
4. **Windows, CVEs só na v2.**
   - São CVE-2023-44487 (HTTP/2 Rapid Reset, fornecedor IETF no KEV), CVE-2025-47827 (IGEL) e CVE-2026-111497 (Google Brotli). O CVRF da Microsoft lista a atualização cumulativa do Windows para eles.
   - A v1 só consultava a Microsoft quando o fornecedor no KEV era "Microsoft" (`construir_dados.py`, linha 677). A v2 olha o CVRF para todo CVE: mostra mais, e nada da v1 ficou de fora.

**Contra as metas do plano** (100% para Debian e Ubuntu; ≥ 98% antes das explicações para Red Hat e Microsoft), sem contar as explicações ficam abaixo: Ubuntu 22.04 (56%) e 24.04 (46%), RHEL 8 (97,6%), Windows Server 2022 (97,2%) e 2025 (95,2%). Com as explicações, só o RHEL 8 fica em 97,6% (um empate de pacote e um sufixo de versão, sem estado divergente).

## Problemas achados e corrigidos

- **Windows com o KB errado.**
  - **Causa:** o CVRF repete cada KB em remediações de tipo 3 e 6, sem build. A última linha gravada apagava a boa (tipo 2), e a escolha caía no hotpatch.
  - **Correção:** só o tipo 2. Linhas com build passaram de 12.716 para 46.697 de 51.225. Uma mudança na regra de leitura (`msrc.leitor`) força reler todos os meses.
- **Kernels do Ubuntu.** A janela de avisos USN vinha do VEX, que atrasa dias e não segue a ordem do site. Agora vem do `notices.json`, como na v1.
- **Rede.** Um dos três IPs do ubuntu.com não responde. O Python esperava o tempo de leitura inteiro (até 180 s) antes de tentar o próximo endereço. Agora a conexão tem 10 s por endereço, e a leitura mantém o limite de cada fonte.

## Medidas na VM

- **Primeira coleta completa das distros:** Debian 2,8 s, Ubuntu 1.343 s, Red Hat 211 s, MSRC 342 s; publicação em 115 s.
- **Tamanho:** cada geração do `serve.db` tem 1,4 GB e o `sources.db` tem 1,1 GB.
- **Memória:** o `memory.peak` do coletor chegou a 2 GiB, quase tudo cache de disco, sem OOM.
- **Páginas:** a busca filtrada por distro e situação leva de 35 a 75 ms no servidor.

## Pendências

- **Ubuntu leva ~22 min por dia,** quase todo na leitura do VEX (1,8 milhão de linhas). Roda com `nice 10` e `cpu_shares 256`. Se pesar, o próximo passo é ler só os documentos de CVE alterados.
- **A publicação continua completa** (fase 1). Com as distros, a montagem leva ~2 min.
