# Sistema de design do Radar

Fonte única: `radar/web/static/radar.css`, com os componentes em Jinja em `radar/web/templates/_macros.html`.
O teste `tests/test_design.py` confere o contraste dos tokens nos dois temas. O job `navegador` da CI roda o axe (WCAG 2.2 AA).

## Regras

1. **Só tokens.** Cor, tamanho de fonte, espaço, raio e sombra vêm de variáveis em `:root`. Cor literal só aparece nos blocos de tema e na impressão, e o teste reprova qualquer outra.
2. **Dois temas, um bloco escuro duplicado.** O tema escuro vale pelo sistema (`prefers-color-scheme`) e pelo botão (`data-theme="dark"`). Os dois blocos precisam ser idênticos; o teste compara.
3. **Funciona sem JavaScript.** O menu e o painel de filtros são `<details>`. O JS só faz acabamento: o Esc fecha o menu, o tema troca e o botão "Atualizar agora" funciona.
4. **CSP `default-src 'self'`.** Nada de `style=` ou `<script>` inline, nem recurso de terceiros. Ícones são feitos em CSS.
5. **Textos nas duas línguas.** Toda chave nova entra em `pt.json` e `en.json`; a CI confere a paridade. Plural tem chave própria (`_1`/`_n`), nunca "dia(s)".
6. **Prazo é sempre "sugestão do Radar".** O componente de prazo traz o rótulo em toda ocorrência.

## Tokens

| Grupo | Tokens | Uso |
|---|---|---|
| Superfície | `--c-fundo`, `--c-superficie`, `--c-superficie-2` | página, cartão, fundo sutil (cabeçalho de tabela, hover) |
| Texto | `--c-texto`, `--c-texto-2` | principal; secundário (datas, rótulos, descrições) |
| Borda | `--c-borda`, `--c-borda-forte` | divisória decorativa; borda de campo e de botão secundário (3:1) |
| Ação | `--c-marca`, `--c-marca-hover`, `--c-marca-ativo`, `--c-marca-texto`, `--c-marca-suave`, `--c-marca-suave-texto`, `--c-link`, `--c-foco` | botão primário e seus estados, item ativo, etiqueta, link, anel de foco |
| Tom de estado | `--t-{critico,alto,medio,ok,neutro,kev,info}` e o fundo `-f` de cada um | selos, faixas de aviso, prazo vencido |
| Tipografia | `--fs-1` 12 px · `--fs-2` 13 · `--fs-3` 14 · `--fs-4` 16 · `--fs-5` 18 · `--fs-6` 22 · `--fs-7` 28 · `--fs-8` 34; pesos 400/600/700; `--lh` 1,55 e `--lh-justo` 1,25 | 8 tamanhos no lugar de 19 |
| Espaço | `--e-1` 4 px · `--e-2` 8 · `--e-3` 12 · `--e-4` 16 · `--e-5` 24 · `--e-6` 32 · `--e-7` 48 | margem, espaçamento interno, gap |
| Raio | `--r-1` 6 px · `--r-2` 10 · `--r-3` 14 · `--r-pilula` | código e foco; botão e campo; cartão; selo e aba |
| Alvo | `--alvo` 40 px (44 em tela de toque), `--alvo-p` 32 px (40) | altura mínima de botão, campo e link de navegação |

**Contraste exigido** (o teste mede cada par): texto 4,5:1 sobre fundo, cartão e fundo sutil; borda de campo, anel de foco e botão primário 3:1. O par mais justo hoje é `--t-alto` sobre `--t-alto-f` no tema claro, com 4,85:1.

## Componentes

| Componente | Marcação | Variantes e estados |
|---|---|---|
| Botão | `.botao` + `.botao-primario`, `.botao-secundario` ou `.botao-fantasma`; `.botao-p` para o pequeno | hover, active, `:focus-visible`, `:disabled` e `[aria-disabled]` |
| Campo | `<label class="campo">Rótulo<input …></label>`; caixa de marcar em `.caixa` | borda forte, hover e foco; caixa de 18 px dentro de uma linha clicável de 32 px ou mais |
| Selo | `.selo` + a classe do código (`decisao-*`, `situacao-*`, `estado-*`, `linha-*`, `fonte-*`, `sev-*`) ou um tom (`tom-*`) | o CSS liga cada código a um tom. Exploração confirmada (`selo-kev`, `situacao-explorado`) é sólida, para não se confundir com a decisão |
| Nota CVSS | macro `cvss()` | sempre com o rótulo "CVSS", menos na tabela de notas, onde a coluna já diz |
| Prazo | macro `prazo(vence, hoje, t, lingua)` | "Prazo (sugestão do Radar): até 05/12/2026"; "vence hoje"; já vencido: selo crítico "vencido há N dias" com a data ao lado. `hoje` é a data dos dados no horário de Brasília (UTC−3), coerente com o ETag; data ilegível mostra só a data |
| Cartão | `.cartao`, `.cartao-cabeca` (título + link "ver todos"), `.cartao-desc` | |
| Linha de lista | `.lista > .linha` com `.linha-meta` (selos e `.linha-data` à direita), `.linha-titulo`, `.linha-resumo`, `.linha-detalhe` | `.lista-soltas` vira um cartão por linha. Itens, CVEs, KEV, alertas e eventos usam o mesmo desenho |
| Métrica | `.metricas > li > a.metrica` com `.metrica-valor` e `.metrica-rotulo` | `.metrica-critico` |
| Faixa de aviso | `.faixa-aviso` | tom médio por padrão; `.tom-info` |
| Tabela | `.tabela`, `.tabela.compacta`, `.num` para números; `.rolagem` ou `.rolagem-alta` | Exploradas: cabeçalho e primeira coluna fixos |
| Paginação | macro `paginacao()` | anterior, informação e próxima como botões secundários |
| Abas | `nav.abas` com `aria-current="page"` | |
| Etiqueta de filtro | `.filtros-ativos .etiqueta` | remove aquele filtro; nome acessível "Remover filtro …" |
| Sumário | `nav > ul.sumario` com âncoras | página de CVE e de item |
| Menu | `details.menu` no topo | até 1.179 px: botão "Menu" abre um painel sobre o conteúdo (links em coluna no celular, em linha a partir de 600 px). A partir de 1.180 px (o menu em linha precisa de uns 1.110 px): sempre aberto em linha (`::details-content`); navegador sem esse recurso mantém o botão |
| Painel de filtros | `details.painel-filtros` | celular: recolhido acima da lista, com "Filtros (N ativos)". Desktop: coluna lateral aberta, com título próprio |
| Estado vazio | `.vazio` | texto explica o que apareceria ali |

## Páginas

- **Cabeçalho de página:** `header.cabeca` com `.trilha` (caminho), `h1`, `.selos`, `.cabeca-desc`.
- **Grades:** `.grade-2`, `.grade-3`, `.grade-inicio` (7:5) e `.lista-layout` (filtros + resultados). Todas viram uma coluna abaixo de 860 px.
- **Topo:** marca, menu (navegação, idioma e tema) e busca. Abaixo, a barra de estado: aviso de beta e "Dados de …", que aparece mesmo sem JS, com o botão "Atualizar agora" só com JS.

## Como conferir uma mudança visual

1. `pytest -q tests/test_design.py`: contraste, tema escuro igual nos dois blocos, nenhuma cor ou tamanho solto.
2. Job `navegador` da CI (axe nos dois temas e nas duas línguas, sem terceiros, sem cookie, sem JS). Para rodar local: o mesmo `requirements-navegador.txt`, o axe conferido pelo sha256 e `RADAR_NAVEGADOR=1 RADAR_AXE=… pytest tests/test_navegador.py`.
3. No navegador, com a aplicação rodando: 320 px, 375 px e desktop; tema claro e escuro; Tab do topo até o conteúdo; menu e filtros abrindo e fechando.

## Pendências conhecidas

- Em Exploradas, a versão corrigida aparece só no `title` do selo, invisível em tela de toque e no teclado. A planilha `kev-distros.csv` tem tudo.
- A tabela de correção por distro do item rola para o lado no celular (cerca de 450 px de largura).
- Exploradas usa uma região com rolagem própria (cabeçalho fixo) dentro da página, ou seja, duas rolagens.
- O desktop sem `::details-content` (navegadores antigos) e o Firefox e o Safari não foram conferidos; o caminho de reserva é o botão "Menu".
