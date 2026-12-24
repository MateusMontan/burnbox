# Compatibilidade entre versões

> **Proposta para a `1.0.0`. Ainda não vale.** Passa a ser promessa quando a `1.0.0` for lançada. Até lá, qualquer item pode mudar.

A promessa é: dentro da série `1.x`, o que está listado aqui não muda de forma incompatível. Uma mudança incompatível exige a `2.0.0` (e um caminho novo, `/v2`, se for na API). A única exceção prevista é correção de segurança sem alternativa compatível, avisada nas notas da release.

A promessa **não** significa que o projeto foi auditado.

## O que fica estável

### Formato do segredo (payload)

- **v1** (chave no link): layout, HKDF-SHA256, Argon2id (tempo 3, 64 MiB, 4 threads), XChaCha20-Poly1305, padding em blocos de 256 bytes, senha normalizada em Unicode NFC. Veja [CRYPTOGRAPHY §5](CRYPTOGRAPHY.md#5-formato-do-payload-v1).
- **v2** (chave pública do destinatário): layout e HPKE com ML-KEM-768 + X25519, HKDF-SHA256 e ChaCha20-Poly1305. Veja [modo destinatário](CRYPTOGRAPHY.md#modo-destinatário-formato-v2) e a ressalva [abaixo](#o-que-não-é-garantido).

Uma versão `1.x` mais nova continua abrindo os payloads v1 e v2.

### Link

```
https://<host>[/prefixo]/s/<id>#<K>     v1
https://<host>[/prefixo]/s/<id>         v2 (sem chave)
```

`id` são 16 bytes e `K` são 32 bytes, ambos em base64url sem padding (22 e 43 caracteres). `http://` só é aceito em `localhost` e endereços de loopback; o link não pode ter query string nem usuário e senha.

### Chave pública e identidade

| Item | Formato |
|---|---|
| Chave pública (`.pub`) | uma linha: `burnbox-pk1:` + base64url da chave pública do KEM |
| Identidade (`.key`) | uma linha: `burnbox-sk1:` + base64url de `salt (16) ‖ nonce (24) ‖ chave privada cifrada`; Argon2id com os parâmetros acima + XChaCha20-Poly1305 |
| Id da chave e código de conferência | 16 primeiros bytes de `SHA-256("burnbox key id v1" ‖ chave pública)`; o código é o mesmo valor em hexadecimal, em grupos de 4 |

Identidades e chaves públicas criadas na `1.x` continuam funcionando nas versões `1.x` seguintes. A senha da identidade é normalizada em Unicode NFC e tem no mínimo 8 bytes depois disso.

### API REST `/v1`

Ficam estáveis as rotas, os métodos, os campos, os códigos de status e o significado de cada um, como descritos em [API](API.md) e [`openapi.yaml`](../openapi.yaml):

- `POST /v1/secrets`, `GET /v1/secrets/{id}`, `POST /v1/secrets/{id}/consume`;
- `GET /healthz` (fora de `/v1`);
- `Authorization: Bearer` só na criação;
- `Retry-After` nas respostas `429` e `503 storage-full`;
- um segredo inexistente, expirado ou consumido responde o mesmo `404`.

Os valores configuráveis pelo operador (TTL máximo, tamanho máximo, limite de taxa) podem ser diferentes em cada servidor.

### Erros

Formato `application/problem+json`. São estáveis o `status` e o `type`; os textos `title` e `detail` não são, e `detail` pode faltar.

| `type` | Status |
|---|---|
| `/problems/invalid-request` | 400 |
| `/problems/invalid-payload` | 400 |
| `/problems/unauthorized` | 401 |
| `/problems/not-found` | 404 |
| `/problems/payload-too-large` | 413 |
| `/problems/unsupported-media-type` | 415 |
| `/problems/invalid-ttl` | 422 |
| `/problems/invalid-max-views` | 422 |
| `/problems/invalid-correlation-id` | 422 |
| `/problems/rate-limited` | 429 |
| `/problems/internal` | 500 |
| `/problems/storage-full` | 503 |
| `/problems/unhealthy` | 503 (só `/healthz`) |

Pode surgir um `type` novo em `1.x`. Um cliente que não o conhece deve se guiar pelo status.

### Webhooks

- Corpo: `event_id`, `type`, `occurred_at`, `ref`, `correlation_id` (opcional) e `views_remaining`.
- Eventos: `secret.created`, `secret.consumed`, `secret.exhausted`, `secret.expired`.
- Assinatura: `X-Burnbox-Signature: t=<unix>,v1=<hex de HMAC-SHA256(segredo, t + "." + corpo_cru)>`.
- `ref`: `base64url` dos 16 primeiros bytes de `HMAC-SHA256(BURNBOX_WEBHOOK_SECRET, id)`.
- Entrega: `2xx` confirma; o receptor deve aceitar repetições e eventos fora de ordem.

A quantidade de tentativas e os intervalos entre elas podem ser ajustados.

### Linha de comando

**Comandos e opções:**

| Comando | Opções |
|---|---|
| `burnbox create` | `--server`, `--ttl`, `--views`, `--file`, `--trim`, `--correlation-id`, `--password-prompt`, `--password-env` |
| `burnbox send` | as de `create` (senha é recusada) e `--to` |
| `burnbox read [opções] <link ou ->` | `--password-prompt`, `--password-env`, `--out`, `--force`, `--identity`, `--identity-password-env` |
| `burnbox keygen` | `--out` (padrão `burnbox-identity.key`, mais o `.pub`), `--identity-password-env` |
| `burnbox version` (ou `--version`) | |
| `burnbox help` (ou `-h`, `--help`) | |

`--ttl` aceita durações como `90m`, `24h` e `1h30m`, ou um número inteiro de dias (`7d`). Sem `--ttl`, o cliente não envia a validade e vale o padrão do servidor.

**Códigos de saída:**

| Código | Significado |
|---|---|
| 0 | deu certo |
| 1 | a operação falhou (rede, servidor, link, senha, arquivo, chave) |
| 2 | uso errado: sem comando, comando ou opção desconhecidos, argumentos a mais ou a menos |

**A saída padrão (stdout) e o código de saída são contrato. O texto da saída de erro (stderr) não é.**

| Comando | stdout |
|---|---|
| `create`, `send` | só o link, em uma linha |
| `read` redirecionado (arquivo ou pipe) | exatamente os bytes do segredo |
| `read --out ARQ`, `keygen` | nada |
| `version` | `burnbox <versão>`, em uma linha |

Quando o `read` escreve direto num terminal, caracteres de controle são mostrados escapados e há uma quebra de linha a mais; essa apresentação é para pessoas e pode mudar. O texto do `help` também pode mudar.

A validade, o `ref` e o código de conferência saem no stderr. Quem precisa do `ref` num programa deve usar a API.

### Variáveis de ambiente

Os nomes e o significado ficam estáveis. Uma versão `1.x` não passa a recusar um valor que a `1.0.0` aceitava, salvo por segurança.

- **Cliente:** `BURNBOX_SERVER`, `BURNBOX_API_TOKEN` (além das variáveis que você nomeia em `--password-env` e `--identity-password-env`).
- **Servidor:** `BURNBOX_ADDR`, `BURNBOX_DB`, `BURNBOX_API_TOKEN`, `BURNBOX_MAX_PAYLOAD`, `BURNBOX_MAX_TTL`, `BURNBOX_RATE_PER_MIN`, `BURNBOX_MAX_TOTAL_BYTES`, `BURNBOX_WEB`, `BURNBOX_TRUSTED_PROXIES`, `BURNBOX_TLS_CERT`, `BURNBOX_TLS_KEY`, `BURNBOX_WEBHOOK_URL`, `BURNBOX_WEBHOOK_SECRET`, `BURNBOX_WEBHOOK_ALLOW_HTTP`. Padrões e limites em [API](API.md#limites-configuráveis-variáveis-de-ambiente-do-servidor).

### Banco de dados (SQLite)

- Uma versão `1.x` mais nova abre o banco de uma versão `1.x` anterior e o atualiza sozinha, sem perder segredos pendentes.
- **Voltar para uma versão anterior não é garantido.** A versão do esquema fica em `user_version`, e o servidor recusa abrir um banco mais novo que ele. Faça backup antes de atualizar.
- As tabelas em si não são uma interface: não dependa delas em outros programas.

## Regras de evolução

Uma versão `1.x` pode:

- acrescentar campos nas respostas e no corpo dos webhooks;
- acrescentar tipos de evento, tipos de erro, rotas, comandos, opções e variáveis de ambiente opcionais;
- acrescentar uma chave nova ao cabeçalho de assinatura, mantendo `t` e `v1`.

Por isso:

- **Clientes e receptores de webhook devem ignorar** campos, chaves de assinatura e tipos de evento que não conhecem.
- **O contrário não vale para o pedido:** o servidor **recusa campos desconhecidos** (`400 invalid-request`). Um cliente novo que envie um campo novo falha num servidor antigo. Atualize o servidor primeiro, ou só envie o campo quando ele for usado.
- **Um formato de payload novo** (v3, por exemplo) seria opcional e não mudaria v1 e v2. Um servidor antigo o recusa. Atenção: um **leitor** antigo não sabe recusar um formato novo antes de consumir um link, e a leitura se perderia. Antes de enviar num formato novo, quem lê precisa estar atualizado.

## O que não é garantido

- **O formato v2 depende de um padrão ainda em rascunho.** O KEM híbrido (`MLKEM768X25519`, também chamado X-Wing) vem do pacote `crypto/hpke` da biblioteca padrão do Go, que o documenta como implementação de `draft-ietf-hpke-pq`, um rascunho do IETF. Se o rascunho mudar e o Go acompanhar, segredos v2 pendentes, identidades e chaves públicas podem deixar de funcionar. A promessa de compatibilidade do Go não é uma garantia nossa sobre esses bytes. O que fazemos: os testes usam um segredo v2 e uma chave pública fixos ([`vectors_v2.json`](../testdata/vectors_v2.json) e [`public_key_v2.json`](../testdata/public_key_v2.json)); eles falham se uma versão nova do Go mudar esses formatos, e nesse caso a release não deve sair.
- **Não houve auditoria externa** do código nem da composição criptográfica.
- **Trocar o `BURNBOX_WEBHOOK_SECRET` muda o `ref`.** Os segredos já criados mantêm o `ref` antigo, e um mesmo `id` passaria a gerar outro. Os avisos seguintes, inclusive os dos segredos antigos, são assinados com o segredo novo.
- Textos para pessoas: mensagens da CLI no stderr, `title` e `detail` dos erros, logs do servidor.
- A aparência e o HTML das páginas web e as funções internas do WebAssembly.
- Os pacotes Go (ficam em `internal/`: não há biblioteca pública).
- Os arquivos de `deploy/` e o conteúdo da imagem Docker, além das variáveis de ambiente acima.
