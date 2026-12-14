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

**Quando o dia é comparável:** as três coisas abaixo valem juntas.

- A v1 coletou na mesma data local da v2.
- As duas usam a mesma versão do catálogo KEV.
- A coleta `convivencia` da v2 começou até 3 h antes ou depois da hora da coleta da v1. Isso cobre o dia do deploy, um reinício e um `exploradas.json` atrasado.

**Dias, não linhas:** o critério conta as comparações em sequência. Um dia em que a v1 não publicou simplesmente não aparece, e a lista `dias` no `/api/v1/convivencia` mostra os buracos.

**Reclassificação:** ao subir, o coletor aplica as explicações atuais aos dias já gravados. Quando uma diferença é investigada e a causa entra no `convivencia_explicadas.json` (ou numa regra), o dia que estava "sujo" vira limpo. O contexto de cada dia fica gravado junto: fontes da v1 fora, EPSS conferido, lista da Ubuntu por CVE e, nos itens com prazo diferente, o `coletado_em` e o `prazo_dias` de cada lado. Regra que depende de um contexto novo não explica dia gravado antes dele.

**Primeiro o bruto, depois as explicações.** Cada diferença sai bruta e só conta como explicada quando tem causa comprovada:

| Regra | Prova |
|---|---|
| Ubuntu, linha "não verificado" na v1 | a v1 não tinha o arquivo da Ubuntu por CVE; a v2 traz o estado da Canonical para o mesmo pacote |
| Prioridade da Ubuntu só na v2 | mesma causa |
| Prioridade da Ubuntu só na v1 | nenhum CVE do item está na lista da Ubuntu por CVE (mesma regra nas duas versões), então a v1 tirou o valor de uma cópia antiga do cache |
| EPSS diferente | só o EPSS difere e o valor da v1 é **exatamente** o do arquivo datado do dia anterior (`epss_scores-AAAA-MM-DD.csv.gz`, baixado na hora) |
| Fonte da v1 fora (só no KEV) | a própria v1 marca a fonte "falhou nesta coleta" ou "desatualizada" em `fontes_estado`. Vale só para o KEV da família que a fonte alimenta: OVAL, UCT e USN no Ubuntu; tracker no Debian; Red Hat; Microsoft. O dia fica marcado "não validado" nessa família. Nos itens não há regra assim: na primeira comparação ela escondia casos em que a v1 era o lado mais novo |
| Prazo contado da primeira vista | nos dois lados a referência é o `coletado_em` do próprio lado (a primeira vez que cada versão viu o item), as duas primeiras vistas distam no máximo 2 dias (`PRIMEIRA_VISTA_MAX`), o `prazo_dias` é igual e o vencimento é referência + prazo. Referência vinda do KEV ou da publicação não entra. Hoje as diferenças são de 1 dia (a v2 coleta de 2 em 2 h, a v1 uma vez por dia); 2 dias cobrem um dia sem coleta da v1, e o limite impede que um `coletado_em` reiniciado num lado passe como explicado |
| RHEL VEX × Hydra e casos do KEV | lista fixa em `radar/convivencia_explicadas.json`, conferida uma a uma nas fases 2 e 3 (5 itens no RHEL; empate Thunderbird/Firefox e sufixo do `spice-client-win` no KEV) |
| RHEL, `kpatch-patch-*` só na v2 | em cada versão de sistema que difere, as linhas da v1 estão todas na v2 e as que só a v2 tem são `kpatch-patch-*`: o VEX lista os kpatch, o Hydra não (a mesma causa do `kernel-fragnesia` da lista fixa) |
| Alerta nacional só na v2 | lista fixa por item e URL em `radar/convivencia_explicadas.json`: as URLs da v1 estão todas na v2 e as que sobram estão na lista. Hoje só o alerta do CAIS de 26/11 (CVE-2026-125350, `chromium-125350`), publicado só com a assinatura: a v2 tira o CVE do título da lista do CAIS e a v1 só procura CVE no corpo |
| KEV, tipos já classificados | Ubuntu `retired/` do UCT e fornecedor fora da Microsoft (fase 2) |

Todo o resto fica "não explicada" até alguém olhar.

**Onde ver:**

- `/api/v1/convivencia`: os últimos 30 resumos e o estado do critério (`dias_limpos_seguidos`, `dias`, `inclui_patch_tuesday`, `patch_tuesday_sem_microsoft_na_v1`, `nao_validado`, `fechado`).
- `/api/v1/status` (vigia → Telegram de operação): avisa quando o último dia comparável tem diferença não explicada (`convivencia-<dia>`) ou quando passam 36 h sem comparação (`convivencia-parada`).

**Patch Tuesday:** só conta se, no dia da sequência que o pega, a Microsoft da v1 estava em dia. Senão o Windows não foi validado: o critério não fecha e marca `patch_tuesday_sem_microsoft_na_v1`.

## Primeira comparação (03/12, antes da coleta alinhada)

v1 `2026-12-03T09:36-03:00` contra a produção da v2, 13 h depois, pelo caminho real (`nova_coleta_v1`, `executar`, `painel`), com um `state.db` temporário e os bancos de produção só para leitura. **Não comparável:** catálogo KEV 2026.11.30 na v1 e 2026.12.03 na v2, e defasagem de 13,3 h.

**Bruto:** 136 diferenças. **Explicadas: 111**, assim:

| Explicação | Quantas |
|---|---|
| KEV, UCT `retired/` | 84 |
| KEV, fornecedor fora da Microsoft | 10 |
| RHEL VEX × Hydra (lista fixa, itens) | 4 |
| EPSS do dia anterior na v1 (conferido no arquivo de 02/12) | 4 |
| Prioridade da Ubuntu: sem o arquivo na v1 (2) ou cache antigo da v1 (2) | 4 |
| KEV RHEL (lista fixa: empate de pacote e `spice-client-win`) | 3 |
| Ubuntu "não verificado" na v1 | 2 |

**Não explicadas: 25**, a conferir no primeiro dia comparável:

| Diferença | Pista |
|---|---|
| 3 itens só na v2 (`nvd-veeam`, `nvd-zabbix`, `nvd-zimbra`), CVEs e textos do `nvd-grafana` | CVEs que a NVD publicou depois da coleta da v1 |
| 9 linhas RHEL | na coleta 16, mais perto da v1, só as linhas RHEL fixas diferiam |
| `email-dovecot-sogo-sympa`, `cyrus-sasl2` no Ubuntu: a v2 traz USN-9275-1 | aviso publicado depois da coleta da v1 |
| `exim4-dla-4940` no Ubuntu: **a v1 tem a versão mais nova** (4.97-4ubuntu4.8 contra 4.7) | a investigar na v2 |
| `ruby-rails-2026-11` no Ubuntu: **a v2 perdeu o aviso USN-9176-1** na linha corrigida | a investigar na v2 |
| `libzstd-124851` e `postgresql-2026-11` no Ubuntu 24.04: v1 "em triagem", v2 "sem correção" | a investigar |
| `kernel-nfsd-oob-99362` e a prioridade da Ubuntu do `gitlab-cicd-regex` | CVEs entre os 27 que a carga inicial da Ubuntu por CVE ainda não baixou (808 de 835) |
| `sistema-base-2026-11`, uma linha Debian/Ubuntu | a investigar |
| KEV CVE-2026-48710 (starlette), Ubuntu 24.04 e 26.04: v1 "sem correção", v2 "em triagem" | o KEV do Ubuntu na v1 vem do OVAL e do UCT, em dia na v1 |

**Memória:** a comparação em si fica em cerca de 30 MB. Montar a lista da Ubuntu por CVE com `itens.Dados` levava o processo a 956 MB; agora a fonte grava a lista no cursor e a convivência só lê. O `paridade.kev` passou a ler só as linhas dos CVEs do KEV.

## Atenção

- A **Microsoft na v1** está "desatualizada" desde 27/11. Enquanto ela continuar assim, as diferenças do Windows no KEV contam como explicadas pela fonte da v1, mas o critério **não fecha**: o Patch Tuesday exige a Microsoft da v1 em dia. Se a fonte da v1 não voltar até 09/12, a decisão sobre esse ponto fica com você. Mexer na v1 também depende da sua confirmação.

## Encerramento (14/12/2026)

A troca saiu antes do critério: em 14/12 o dono abriu mão dos 5 dias limpos, porque a v2 já cobre o que a v1 mostra. No último dia comparado (13/12), 8 das 113 diferenças seguiam sem explicação, e o dono aceitou a troca com elas. Os casos "a investigar" da tabela acima ficam como pendências da v2, agora sem a v1 para comparar.

- A convivência foi desligada em produção (`RADAR_CONVIVENCIA=0`), e o compose passou a deixá-la desligada por padrão. O código e os dias gravados ficam, para consulta em `/api/v1/convivencia`.
- A curadoria passou do repositório da v1 para a pasta `curadoria/` deste repositório.
- Saiu a faixa "versão beta".
- O Pages da v1 virou um redirecionamento para https://radar.esantos.info, e a coleta diária da v1 parou. Com ela pararam os scripts de verificação, correção e rollback, os índices e a issue de candidatos.
- Fica para depois: importar o histórico da branch `dados` da v1, idempotente pela coleta da v1. A branch continua no repositório da v1.
