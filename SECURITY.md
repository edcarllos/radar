# Segurança

Se você achar um problema que possa causar dano, não abra issue pública. São exemplos:
- uma forma de alterar o conteúdo publicado;
- uma forma de derrubar o site ou o coletor;
- um vazamento de dado.

Use **Report a vulnerability**, na aba **Security** do repositório, para falar em particular com os mantenedores. Respondemos assim que possível e combinamos a divulgação com você.

Não inclua dados da sua instituição (servidores, versões, IPs) no relato. Eles não são necessários.

## Como o projeto se protege

- **Fontes:** só oficiais. O conteúdo de avisos e feeds é tratado como dado, nunca como instrução.
- **Site:**
  - Sem cookies, rastreamento ou recursos de terceiros, e a política de conteúdo (CSP) só permite o próprio site.
  - O banco é aberto só para leitura, cada consulta tem limite de tempo e os filtros vêm de uma lista fechada.
- **Containers:** usuário sem privilégio, sistema de arquivos só leitura, nenhuma capability e limite de memória.
- **Mudanças:** entram por pull request, com testes na CI.
