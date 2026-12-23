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

## 2. Comandos do dia a dia (quando houver código)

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

**Cobertura mínima exigida no CI:** `internal/seal` ≥ 90%, demais ≥ 80%. Cobertura não prova segurança, mas cobertura baixa em criptografia é sinal de risco.

## 4. Integração contínua (GitHub Actions)

Um workflow em `.github/workflows/ci.yml` rodará a cada push e PR:

1. `go build`, `go vet`, `go test -race`
2. `golangci-lint` (inclui `gosec`, que detecta usos inseguros como `math/rand` em contexto sensível)
3. `govulncheck`
4. **CodeQL**, análise de segurança do GitHub para Go
5. Verificação da regra de arquitetura: `internal/api` e `internal/store` **não** importam `internal/seal`
6. Verificação de que `go.mod` e `go.sum` estão consistentes (`go mod tidy` sem diferenças)

Além disso, ligar no GitHub (Settings → Code security):

- **Dependabot** (alertas e atualizações automáticas)
- **Secret scanning** e **push protection** (impede subir chaves por engano)
- **Private vulnerability reporting** (canal do [SECURITY.md](../SECURITY.md))
- Proteção do branch `main`: exigir PR, CI verde e commits assinados

## 5. Convenções de código

- `gofmt`/`goimports` obrigatórios.
- Erros são tratados e embrulhados com `fmt.Errorf("...: %w", err)`; **mensagens de erro nunca incluem dados secretos**.
- Contexto (`context.Context`) em toda operação de E/S.
- Comparação de segredos só com `crypto/subtle`.
- Proibido: `math/rand` em código de segurança, criptografia própria, logar payloads/chaves/senhas.
- Todo código criptográfico novo exige revisão de pelo menos uma segunda pessoa e atualização do [THREAT_MODEL](THREAT_MODEL.md).

## 6. Releases e cadeia de suprimentos

- Versionamento semântico; tags `vX.Y.Z`.
- Builds reproduzíveis: `go build -trimpath -buildvcs=true` e `CGO_ENABLED=0`.
- Binários publicados com **checksum SHA-256** e **assinatura** (cosign ou GitHub Artifact Attestations).
- **SBOM** gerado a cada release.

## Publicando no GitHub

Checklist antes da primeira publicação:

1. ~~Adicionar o arquivo `LICENSE`~~ (feito: texto oficial da Apache-2.0, 11357 bytes).
2. Confirmar que **nenhum segredo** está no histórico (`git log -p` e *secret scanning*).
3. Criar o repositório, enviar, ativar as proteções da seção 4.
4. Manter no README o aviso de que o projeto **não foi auditado**.

Comandos (após `go` instalado e o repositório criado no GitHub):

```powershell
git init
git add .
git commit -m "docs: documentação inicial do projeto"
```
