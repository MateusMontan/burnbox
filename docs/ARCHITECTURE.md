# Arquitetura

## 1. Visão geral

Dois binários Go, sem dependências de execução:

| Binário | Função |
|---|---|
| `burnboxd` | Servidor HTTP/REST. Guarda e entrega **texto cifrado**. Nunca decifra. |
| `burnbox` | CLI. Cifra, envia, lê e decifra. Aqui mora toda a criptografia. |

```
┌────────────────────┐        HTTPS (TLS 1.3, híbrido PQ)       ┌─────────────────────────┐
│  burnbox  (CLI)    │ ───────────────────────────────────────► │  burnboxd  (servidor)   │
│                    │   POST /v1/secrets   {payload cifrado}   │                         │
│  internal/seal     │ ◄─────────────────────────────────────── │  internal/api           │
│  (cifra/decifra)   │   201 {id, expires_at}                   │  internal/ratelimit     │
│                    │                                          │  internal/store ──► SQLite
│  chave K só aqui   │   POST /v1/secrets/{id}/consume          │                         │
└────────────────────┘                                          └─────────────────────────┘
```

**Regra de fronteira:** o pacote `internal/seal` (criptografia) **não pode ser importado** por `internal/api` nem `internal/store`. O servidor é incapaz de decifrar porque o código nem está presente nele. O CI verifica essa regra. O cliente público (`pkg/burnbox`, fase 1.5) é o único outro consumidor de `internal/seal`, e roda sempre do lado de quem *envia*, nunca no servidor.

## 2. Estrutura de pastas planejada

```
burnbox/
├── cmd/
│   ├── burnbox/        # CLI: subcomandos create, read, version
│   └── burnboxd/       # servidor: leitura de config, wiring, shutdown limpo
├── internal/
│   ├── seal/           # Seal/Open: formato do payload, padding, HKDF, Argon2id, XChaCha20-Poly1305
│   ├── format/         # layout binário do payload e validação do cabeçalho (SEM criptografia; usado por servidor e cliente)
│   ├── link/           # montar e interpretar o link (id + fragmento K)
│   ├── client/         # cliente HTTP da API (sem redirecionamentos, HTTPS obrigatório fora de localhost)
│   ├── archtest/       # teste que FALHA se o servidor passar a depender de criptografia de segredos
│   ├── api/            # handlers HTTP, validação, erros RFC 9457, cabeçalhos de segurança
│   ├── store/          # interface Store + implementação SQLite (consumo atômico, expiração)
│   ├── ratelimit/      # limitador de taxa por IP (token bucket)
│   ├── webhook/        # entrega de eventos assinados com retry; lê a tabela webhook_outbox
│   └── config/         # leitura e validação de variáveis de ambiente
├── pkg/burnbox/        # (fase 1.5) cliente Go público para outros projetos
├── testdata/           # vectors.json: vetores de teste para clientes em outras linguagens
├── docs/               # esta documentação
├── .github/
│   └── workflows/      # CI: testes, vet, lint, govulncheck, CodeQL
├── go.mod
├── README.md  SECURITY.md  CONTRIBUTING.md  LICENSE
```

Por que `internal/`? O compilador do Go **proíbe** que outros módulos importem pacotes `internal`. Assim, a API pública do projeto é só a CLI e o REST, e podemos refatorar o interior sem quebrar ninguém.

## 3. Componentes em detalhe

### 3.1 `internal/seal`: criptografia

- Funções centrais: `Seal(plaintext, password) (payload, key)` e `Open(payload, key, password) (plaintext)`.
- Não faz entrada/saída (rede, disco). Isso facilita testar exaustivamente e com fuzzing.
- Detalhes dos algoritmos em [CRYPTOGRAPHY](CRYPTOGRAPHY.md).

### 3.2 `internal/store`: persistência

Interface pequena, com a implementação SQLite por trás:

```go
type Store interface {
    Create(ctx context.Context, s Secret) error
    Consume(ctx context.Context, id string, now time.Time) (Secret, error) // atômico
    Peek(ctx context.Context, id string, now time.Time) (Secret, error)    // não gasta leitura
    Ping(ctx context.Context) error
    Close() error
    DeleteExpired(ctx context.Context, now time.Time) (int64, error)
    TotalBytes(ctx context.Context) (int64, error)
}
```

Esquema do banco:

```sql
CREATE TABLE secrets (
  id           TEXT    PRIMARY KEY,      -- 128 bits aleatórios, base64url
  payload      BLOB    NOT NULL,         -- texto cifrado opaco
  expires_at   INTEGER NOT NULL,         -- epoch em segundos
  views_left   INTEGER NOT NULL CHECK (views_left >= 0),   -- chega a 0 só dentro da transação que apaga o registro
  created_at   INTEGER NOT NULL
) STRICT;
CREATE INDEX secrets_expires_at ON secrets(expires_at);

-- webhooks: colunas novas em secrets (um banco antigo é completado ao abrir)
ALTER TABLE secrets ADD COLUMN ref            TEXT NOT NULL DEFAULT '';
ALTER TABLE secrets ADD COLUMN correlation_id TEXT NOT NULL DEFAULT '';  -- opaco, ≤ 64 caracteres

-- outbox transacional: só existe com BURNBOX_WEBHOOK_URL definida
CREATE TABLE webhook_outbox (
  id              INTEGER PRIMARY KEY AUTOINCREMENT,
  event_id        TEXT    NOT NULL UNIQUE,
  type            TEXT    NOT NULL,
  occurred_at     INTEGER NOT NULL,
  ref             TEXT    NOT NULL,
  correlation_id  TEXT    NOT NULL,
  views_remaining INTEGER NOT NULL,
  attempts        INTEGER NOT NULL DEFAULT 0,
  next_attempt_at INTEGER NOT NULL,
  failed          INTEGER NOT NULL DEFAULT 0   -- entregue = linha apagada
) STRICT;
```

**Consumo atômico.** Duas pessoas abrindo o link no mesmo instante não podem ler duas vezes. Em uma única transação:

1. `UPDATE secrets SET views_left = views_left - 1 WHERE id = ? AND expires_at > ? AND views_left > 0 RETURNING payload, views_left`
2. Se `views_left` chegou a 0, `DELETE FROM secrets WHERE id = ?` na mesma transação.

O SQLite serializa escritas, então só uma das requisições concorrentes recebe o último "slot".

**Expiração.** Uma goroutine remove registros vencidos a cada minuto (`DeleteExpired`). A leitura também confere `expires_at`, então um segredo vencido nunca é entregue mesmo que a limpeza ainda não tenha rodado.

**Apagamento.** Registros apagados podem deixar vestígios em arquivos de página do SQLite. Mitigações: `PRAGMA secure_delete=ON` (sobrescreve com zeros) e `journal_mode=WAL` com checkpoints regulares. Como o conteúdo já é texto cifrado sem a chave, o risco residual é baixo.

### 3.3 `internal/api`: HTTP

- Roteamento com `net/http.ServeMux` (padrões com método e curinga, desde o Go 1.22): `POST /v1/secrets`, `POST /v1/secrets/{id}/consume`.
- Limite de corpo via `http.MaxBytesReader`; *timeouts* de leitura/escrita no `http.Server` para impedir conexões lentas (Slowloris).
- Leitura do JSON com `DisallowUnknownFields`.
- Comparação do token com `crypto/subtle.ConstantTimeCompare`.
- Erros sempre via um único construtor (RFC 9457), para garantir que nada sensível entre na mensagem.

### 3.4 `internal/ratelimit`

Limitador *token bucket* por IP, em memória, com expulsão de entradas antigas para não crescer sem limite. O IP real só é lido de `X-Forwarded-For` se o operador listar proxies confiáveis (senão qualquer um forjaria o cabeçalho).

### 3.5 Logs e observabilidade

- `log/slog` (biblioteca padrão), formato JSON.
- **Lista de permissão** de campos: método, rota padrão (`/v1/secrets/{id}/consume`, não o id real), status, latência. Nunca payload, nunca id completo, nunca token.

### 3.6 Encerramento e robustez

`signal.NotifyContext` + `http.Server.Shutdown` para finalizar requisições em andamento. `panic` nos handlers é capturado por um *middleware* de recuperação que registra sem dados sensíveis.

## 4. Fluxos de dados

### Criar
1. CLI lê o segredo (arquivo, `stdin` ou argumento).
2. `seal.Seal` gera `K`, cifra e produz `payload`.
3. CLI faz `POST /v1/secrets`. Servidor valida, gera `id`, grava e responde.
4. CLI imprime `https://host/s/<id>#<K>`.

### Ler
1. CLI separa `id` e `K` do link (`internal/link`).
2. `POST /v1/secrets/<id>/consume`. Servidor consome atomicamente e devolve `payload`.
3. `seal.Open` decifra localmente. Falha (chave errada, dados adulterados) retorna erro sem texto parcial.
4. O segredo vai para `stdout` (ou arquivo com permissão `0600`). A CLI **não** o grava em histórico.

## 5. Dependências e por que cada uma

Princípio: **a biblioteca padrão primeiro**. Cada dependência externa aumenta a superfície de ataque da cadeia de suprimentos.

| Dependência | Tipo | Para quê | Alternativa considerada |
|---|---|---|---|
| `crypto/rand` | stdlib | Aleatoriedade segura | n/a |
| `crypto/hkdf` | stdlib (Go ≥ 1.24) | Derivação de chaves | `x/crypto/hkdf` (equivalente, mais antiga) |
| `crypto/subtle` | stdlib | Comparação em tempo constante | n/a |
| `crypto/mlkem`, `crypto/ecdh` | stdlib (Go ≥ 1.24) | KEM híbrido da fase 2 | `liboqs` (C, exige CGO, rejeitada) |
| `crypto/tls` | stdlib | TLS 1.3 com X25519MLKEM768 por padrão | n/a |
| `net/http`, `log/slog`, `encoding/json`, `flag` | stdlib | Servidor, logs, JSON, CLI | `chi`, `gin`, `cobra`: adicionam peso sem necessidade para 3 rotas |
| `golang.org/x/term` | mantida pelo time do Go | Ler a senha no terminal **sem eco** | `bufio` (mostraria a senha na tela) |
| `golang.org/x/crypto` (`chacha20poly1305`, `argon2`) | mantida pelo time do Go | XChaCha20-Poly1305 e Argon2id | n/a, não estão na stdlib |
| `modernc.org/sqlite` | externa | SQLite em Go puro (sem CGO) | `mattn/go-sqlite3` (exige compilador C e CGO; complica builds cruzados) |

Ferramentas de desenvolvimento (não entram no binário): `govulncheck`, `golangci-lint`, `gosec`, CodeQL. Veja [DEVELOPMENT](DEVELOPMENT.md).

## 6. Implantação (visão)

- Binário único `burnboxd` + arquivo SQLite. Pode rodar em uma VM pequena ou em contêiner.
- **Sempre atrás de TLS**: diretamente no Go (`ListenAndServeTLS`) ou em um proxy reverso (Caddy, nginx). Exigir TLS 1.3.
- Contêiner: imagem mínima (`scratch` ou `distroless`), usuário sem privilégios, sistema de arquivos somente leitura exceto o volume do banco.
- Backups do banco não são recomendados (o conteúdo é efêmero por natureza); se existirem, tratar como dados sensíveis.
