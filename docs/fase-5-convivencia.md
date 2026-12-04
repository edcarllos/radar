# Fase 5: convivência com a v1 e troca

## Critério da troca (decisão de 03/12/2026)

No lugar das "duas semanas" do plano, a troca acontece quando as três condições valem juntas:

1. **5 dias comparáveis seguidos** com o diff diário limpo, ou com toda diferença explicada.
2. A sequência **inclui o Patch Tuesday de 08/12**. A v1 só o vê na coleta de 09/12.
3. **Nenhum aviso de operação** fica sem explicação.

Dia não comparável (abaixo) fica registrado, mas não conta para os 5 dias nem quebra a sequência.

## Diff diário automático

**Como roda** (`radar/convivencia.py`, ligado no coletor por `RADAR_CONVIVENCIA=1`, que o compose liga por padrão):

1. A cada 10 min o coletor faz um GET condicional (ETag) do `vulns.json` da v1 no Pages.
2. Quando aparece um `coleta.id` ainda não comparado, a v2 roda uma **coleta completa** (motivo `convivencia`): todas as fontes, inclusive as diárias e as lentas. Assim as duas versões olham as fontes com no máximo cerca de 1 h de diferença.
3. Logo depois, compara:
   - itens curados: `vulns.json` da v1 contra os itens publicados pela v2, campo a campo;
   - KEV por versão de sistema: `exploradas.json` da v1 contra o `cve_distro` da v2, nas 13 versões.
4. O resultado completo vai para o `state.db` (tabela `convivencia`, uma linha por coleta da v1, então repetir não duplica) e para `dados/convivencia/<coleta>.json`. O resumo vai para o painel.

Se o `exploradas.json` ainda não for da mesma coleta, a comparação espera a próxima checagem, sem outra coleta completa.

**Quando o dia é comparável:** a v1 coletou na mesma data local da v2 e as duas usam a mesma versão do catálogo KEV.

**Primeiro o bruto, depois as explicações.** Cada diferença sai bruta e só conta como explicada quando tem causa comprovada:

| Regra | Prova |
|---|---|
| Ubuntu, linha "não verificado" na v1 | a v1 não tinha o arquivo da Ubuntu por CVE; a v2 traz o estado da Canonical para o mesmo pacote |
| Prioridade da Ubuntu só na v2 | mesma causa |
| Prioridade da Ubuntu só na v1 | nenhum CVE do item está na lista da Ubuntu por CVE (mesma regra nas duas versões), então a v1 tirou o valor de uma cópia antiga do cache |
| EPSS diferente | só o EPSS difere e o valor da v1 é **exatamente** o do arquivo datado do dia anterior (`epss_scores-AAAA-MM-DD.csv.gz`, baixado na hora) |
| Fonte da v1 fora | a própria v1 marca a fonte "falhou nesta coleta" ou "desatualizada" em `fontes_estado`; vale só para a família que essa fonte alimenta (Ubuntu, Debian, RHEL, Windows) |
| RHEL VEX × Hydra e casos do KEV | lista fixa em `radar/convivencia_explicadas.json`, conferida uma a uma nas fases 2 e 3 (5 itens no RHEL; empate Thunderbird/Firefox e sufixo do `spice-client-win` no KEV) |
| KEV, tipos já classificados | Ubuntu `retired/` do UCT e fornecedor fora da Microsoft (fase 2) |

Todo o resto fica "não explicada" até alguém olhar.

**Onde ver:**

- `/api/v1/convivencia`: os últimos 30 resumos e o estado do critério (`dias_limpos_seguidos`, `inclui_patch_tuesday`, `fechado`).
- `/api/v1/status` (vigia → Telegram de operação): avisa quando o último dia comparável tem diferença não explicada (`convivencia-<coleta>`) ou quando passam 36 h sem comparação (`convivencia-parada`).

## Primeira comparação (03/12, antes da coleta alinhada)

v1 `2026-12-03T09:36-03:00` contra a produção da v2 às 22:42, 13 h depois. **Não comparável:** catálogo KEV 2026.11.30 na v1 e 2026.12.03 na v2.

**Bruto:** 136 diferenças.

**Explicadas: 117**, assim:

| Explicação | Quantas |
|---|---|
| KEV, UCT `retired/` | 84 |
| KEV, fornecedor fora da Microsoft | 10 |
| Linhas Ubuntu dos itens com a Ubuntu por CVE da v1 em falha nesta coleta | 6 |
| RHEL VEX × Hydra (lista fixa, itens) | 4 |
| EPSS do dia anterior na v1 (conferido no arquivo de 02/12) | 4 |
| Prioridade da Ubuntu: sem o arquivo na v1 (2) ou cache antigo da v1 (2) | 4 |
| KEV RHEL (lista fixa: empate de pacote e `spice-client-win`) | 3 |
| Ubuntu "não verificado" na v1 | 2 |

**Não explicadas: 19**, a conferir no primeiro dia comparável. Devem vir da defasagem de 13 h ou da carga em andamento:

- **3 itens só na v2** (`nvd-veeam`, `nvd-zabbix`, `nvd-zimbra`) e os CVEs e textos do `nvd-grafana`: CVEs que a NVD publicou depois da coleta da v1.
- **9 linhas RHEL e 1 linha Debian/Ubuntu** (`sistema-base-2026-11`): na coleta 16, mais perto da v1, só as linhas RHEL fixas diferiam.
- **Prioridade da Ubuntu ausente na v2** em `gitlab-cicd-regex` e `kernel-nfsd-oob-99362`: os CVEs estão entre os 27 que a carga inicial da Ubuntu por CVE ainda não baixou (808 de 835).
- **KEV CVE-2026-48710 (starlette) no Ubuntu 24.04 e 26.04:** a v1 diz "sem correção", a v2 "em triagem". O KEV do Ubuntu na v1 vem do OVAL e do UCT (em dia na v1), então a falha das páginas por CVE não explica isso.

## Atenção

- A **Microsoft na v1** está "desatualizada" desde 27/11. Enquanto ela continuar assim, as diferenças do Windows contam como explicadas pela fonte da v1, e o Patch Tuesday de 08/12 não valida a paridade do Windows. Se a fonte da v1 não voltar até 09/12, a decisão sobre esse ponto do critério fica com você.

## Falta nesta fase

- Importar o histórico da branch `dados` da v1, idempotente pela coleta da v1, com a última passada no dia da troca.
- Tirar a faixa "versão beta".
- Troca no Pages, na forma que você escolher.
