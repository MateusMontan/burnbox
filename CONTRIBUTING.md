# Contribuindo

Obrigado pelo interesse! Este é um projeto de segurança, então algumas regras são mais rígidas que o comum.

## Antes de começar

1. Leia o [README](README.md), o [modelo de ameaças](docs/THREAT_MODEL.md) e as [decisões de design](docs/DECISIONS.md).
2. Para vulnerabilidades, **não** abra issue: siga o [SECURITY.md](SECURITY.md).
3. Para mudanças grandes, abra uma issue antes para alinhar a ideia.

## Regras específicas do projeto

- **Sem criptografia própria.** Só biblioteca padrão do Go e `golang.org/x/crypto`. PRs que implementem algoritmos à mão serão recusados.
- **Mudanças criptográficas** (qualquer coisa em `internal/seal`, formato do payload, derivação de chaves) exigem: testes novos, fuzzing do parser afetado, atualização de [CRYPTOGRAPHY.md](docs/CRYPTOGRAPHY.md) e do [THREAT_MODEL.md](docs/THREAT_MODEL.md), e revisão de duas pessoas.
- **Novas dependências** precisam de justificativa na descrição do PR (por que a biblioteca padrão não basta, manutenção, histórico de vulnerabilidades) e entrada na tabela de [ARCHITECTURE.md](docs/ARCHITECTURE.md#5-dependências-e-por-que-cada-uma).
- **Nunca** registre em log payloads, chaves, senhas ou tokens.
- **Nunca** inclua segredos reais em testes, exemplos ou commits. Use valores de teste obviamente falsos.

## Fluxo de trabalho

1. Faça um fork e crie um branch descritivo (`fix/consume-race`, `feat/password-flag`).
2. Escreva testes junto do código. Rode `go test -race ./...`, `go vet ./...` e `govulncheck ./...`.
3. Commits pequenos, mensagem no imperativo, de preferência assinados.
4. Abra o PR explicando **o quê**, **por quê** e **quais linhas do modelo de ameaças são afetadas**.

## Estilo

`gofmt` obrigatório; erros embrulhados com `%w`; sem mensagens de erro que contenham dados secretos. Detalhes em [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md#5-convenções-de-código).

## Conduta

Seja respeitoso e objetivo. Críticas são ao código, não às pessoas.
