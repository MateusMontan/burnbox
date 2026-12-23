# Guia de desenvolvimento

## 1. Pré-requisitos

| Ferramenta | Versão | Observação |
|---|---|---|
| Go | **1.26 ou superior** | É o mínimo exigido pelas dependências atuais (`go.mod`). Os recursos de criptografia que usamos (`crypto/hkdf`, `crypto/mlkem`, TLS híbrido por padrão) existem desde o Go 1.24 |
| gcc (opcional) | qualquer | Só para `go test -race` no Windows (o detector de corrida exige CGO). O CI roda em Linux e já o inclui |
| Git | qualquer recente | |

Instalar o Go no Windows:

```powershell
winget install GoLang.Go
```

Feche e reabra o terminal e confirme:

```powershell
go version
```

## 2. Comandos do dia a dia

```powershell
go build ./...          # compila tudo
go test ./...           # executa os testes
go test -race ./...     # testes com detector de corrida (importante para o consumo atômico)
go vet ./...            # análise estática da própria ferramenta Go
govulncheck ./...       # vulnerabilidades conhecidas nas dependências
```

Instalar as ferramentas auxiliares:

```powershell
go install golang.org/x/vuln/cmd/govulncheck@latest
go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@latest
```

### Rodando localmente

```powershell
go run ./tools/buildweb                 # gera a página web (WebAssembly)
go build -trimpath -o bin\burnboxd.exe ./cmd/burnboxd
go build -trimpath -o bin\burnbox.exe  ./cmd/burnbox

$env:BURNBOX_ADDR = "127.0.0.1:8080"      # só a sua máquina
.\bin\burnboxd.exe                         # servidor (em outro terminal)

"meu segredo" | .\bin\burnbox.exe create --server http://127.0.0.1:8080 --trim
.\bin\burnbox.exe read -                   # cole o link e tecle Enter
```

Regenerar os vetores de teste (**somente** ao mudar o formato, o que exige nova versão, [ADR-013](DECISIONS.md#adr-013-vetores-de-teste-como-contrato-entre-linguagens)):

```powershell
go test ./internal/seal -run TestVectors -update
```

## 3. Estratégia de testes

| Camada | O que testar | Ferramenta |
|---|---|---|
| `internal/seal` | Ida e volta, adulteração, versão/flags inválidas, nonce único, senha errada | `testing` + fuzzing |
| `internal/store` | Consumo atômico sob concorrência (N goroutines, só 1 vence), expiração, limites | `testing` com `-race` |
| `internal/api` | Códigos de status, erros RFC 9457, limites de tamanho, respostas idênticas para 404, cabeçalhos | `net/http/httptest` |
| `internal/ratelimit` | Estouro de limite, recuperação, IP forjado | `testing` |
| Fim a fim | CLI contra servidor real em processo, criar → ler → não ler de novo | `testing` |

**Fuzzing** (o parser do payload é a fronteira com dados não confiáveis):

```powershell
go test -fuzz=FuzzOpen -fuzztime=60s ./internal/seal
```

**Cobertura:** o CI exige só **60% no total**. As metas por pacote (`internal/seal` ≥ 90%, demais ≥ 80%) são nossas e não são verificadas automaticamente. Cobertura não prova segurança, mas cobertura baixa em criptografia é sinal de risco.

## 4. Integração contínua (GitHub Actions)

O workflow `.github/workflows/ci.yml` roda em cada PR e em cada push no `main`, em quatro jobs:

| Job | O que faz |
|---|---|
| `test` | Gera a página web, `go build`, testes de `internal/seal` e `internal/link` em WebAssembly, `go vet`, `go test -race` (inclui a regra de arquitetura de `internal/archtest`), cobertura mínima de 60% no total, `golangci-lint`, validação do `openapi.yaml`, ponta a ponta com TLS e `go mod tidy` sem diferenças |
| `fuzz` | Fuzzing curto de `seal.Open` e `format.Parse` |
| `security` | `govulncheck` e, num passo separado, `gosec` |
| `docker` | Constrói a imagem e faz um teste de fumaça |

Há ainda o `fuzz.yml` (10 minutos por alvo, toda semana) e o `release.yml`. O **CodeQL** está ligado pela configuração padrão do GitHub, sem workflow no repositório.

Ligados no GitHub: **Dependabot**, **secret scanning** com **push protection** e **private vulnerability reporting** (canal do [SECURITY.md](../SECURITY.md)). A proteção do branch `main` exige apenas que os quatro jobs passem; **não** exige PR, revisão nem commits assinados.

## 5. Convenções de código

- `gofmt`/`goimports` obrigatórios.
- Erros são tratados e embrulhados com `fmt.Errorf("...: %w", err)`; **mensagens de erro nunca incluem dados secretos**.
- Contexto (`context.Context`) em toda operação de E/S.
- Comparação de segredos só com `crypto/subtle`.
- Proibido: `math/rand` em código de segurança, criptografia própria, logar payloads/chaves/senhas.
- Todo código criptográfico novo exige revisão de pelo menos uma segunda pessoa e atualização do [THREAT_MODEL](THREAT_MODEL.md). É a regra para contribuições: o código criptográfico atual ainda não teve essa segunda revisão.

## 6. Releases e cadeia de suprimentos

- Versionamento semântico; tags `vX.Y.Z`.
- Builds com `go build -trimpath` e `CGO_ENABLED=0`, para serem reproduzíveis (ainda não verificado por terceiros).
- Binários publicados com **checksum SHA-256** e **atestado de procedência** (GitHub Artifact Attestations).
- **SBOM** gerado a cada release.

## Publicando no GitHub

Feito: o repositório é público. A lista abaixo era a conferência antes da primeira publicação.

1. ~~Adicionar o arquivo `LICENSE`~~ (texto oficial da Apache-2.0).
2. ~~Confirmar que **nenhum segredo** está no histórico.~~
3. ~~Criar o repositório, enviar e ativar as proteções da seção 4.~~

Continua valendo: manter no README o aviso de que o projeto **não foi auditado**.
