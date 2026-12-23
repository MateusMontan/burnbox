# API REST (v1)

Base: `https://<host>/v1`. Corpo e respostas em JSON (`application/json`), exceto erros (`application/problem+json`).

> **Status:** especificação do design. Mudanças são esperadas antes da `v1.0`. O contrato legível por máquina está em [`openapi.yaml`](../openapi.yaml) (cobre só o que já está implementado).

## Princípios de design

- **Ler é `POST`, não `GET`.** `GET` deve ser seguro e repetível (RFC 9110). Se a leitura destrutiva fosse `GET`, bots de pré-visualização de chat/e-mail consumiriam o segredo antes do destinatário.
- **Respostas indistinguíveis.** Um segredo que não existe, expirou ou já foi lido responde exatamente igual (`404`), para não criar um "oráculo" que confirma ids.
- **O servidor só vê texto cifrado.** `payload` é um bloco opaco; veja o formato em [CRYPTOGRAPHY](CRYPTOGRAPHY.md#5-formato-do-payload-v1).
- **Sem estado de sessão.** Sem cookies.

---

## `POST /v1/secrets` — criar

Armazena um payload cifrado.

**Cabeçalhos**

| Cabeçalho | Obrigatório | Descrição |
|---|---|---|
| `Content-Type: application/json` | sim | |
| `Authorization: Bearer <token>` | só se o operador configurou `BURNBOX_API_TOKEN` | Protege a *criação*; a leitura nunca exige token |

**Corpo**

```json
{
  "payload": "AQDx...base64url...",
  "ttl_seconds": 3600,
  "correlation_id": "proposal-1042",
  "max_views": 1
}
```

| Campo | Tipo | Regra |
|---|---|---|
| `payload` | string | base64url sem padding; decodificado ≤ 64 KiB; byte inicial = versão suportada |
| `ttl_seconds` | inteiro | mínimo 60, máximo 604800 (7 dias); padrão 86400 |
| `max_views` | inteiro | 1 a 10; padrão 1 |
| `correlation_id` | string, opcional | até 64 caracteres `[A-Za-z0-9._:-]`. Rótulo **opaco** definido por quem cria, devolvido nos webhooks. **O servidor o enxerga em texto claro: nunca coloque dados sensíveis nele** |

**Resposta `201 Created`**

```json
{
  "id": "q3Zp9tHk1mYw0xA7bC2dEg",
  "ref": "Zk3v8Qw1nT5yJ0aP6sLm2A",
  "expires_at": "2026-12-20T15:04:05Z"
}
```

O cliente monta o link: `https://<host>/s/<id>#<K>`. A chave `K` **nunca** é enviada a este endpoint.

**Erros:** `400` payload inválido, `401` token ausente/errado, `413` payload grande demais, `422` TTL ou `max_views` fora do intervalo, `429` limite de taxa.

---

## `GET /v1/secrets/{id}` — consultar sem consumir

**Não destrutivo:** não gasta nenhuma leitura e é seguro para bots de pré-visualização. Existe para que o cliente descubra **se há senha antes de consumir**. Sem isso, quem esquecesse a senha perderia o segredo.

**Resposta `200 OK`**

```json
{
  "password_required": true,
  "views_remaining": 1,
  "expires_at": "2026-12-20T15:04:05Z"
}
```

Em segredos cifrados para uma chave pública (formato v2), a resposta traz também `recipient_key_id` (32 hexadecimais) e o link não tem `#`.

`404` com a mesma resposta de sempre se o segredo não existe, expirou ou já foi consumido. Como o `id` tem 128 bits aleatórios, esta rota não permite descobrir ids por tentativa.

---

## `POST /v1/secrets/{id}/consume` — ler e consumir

Devolve o payload e registra uma leitura. Quando as leituras chegam a `max_views`, o registro é **apagado** na mesma operação atômica.

**Corpo:** vazio.

**Resposta `200 OK`**

```json
{
  "payload": "AQDx...base64url...",
  "views_remaining": 0
}
```

O cliente decifra localmente usando `K`.

**Erros:** `404` segredo inexistente, expirado **ou já consumido** (mesma resposta), `429` limite de taxa.

> `GET /` serve a página de envio, `GET /s/<id>` a de leitura e `GET /web/<arquivo>` os seus arquivos. Abrir a página **não** consome nada; a leitura só acontece quando a pessoa clica. A página de envio usa `POST /v1/secrets`, com o mesmo token e os mesmos limites de qualquer cliente. Desative as duas com `BURNBOX_WEB=false`.

---

## `GET /healthz` — saúde

`200 OK` com `{"status":"ok"}`. Não toca no banco de segredos além de uma verificação de conectividade. Usado por orquestradores e monitoramento.

---

## Webhooks

Contexto de uso em [INTEGRATIONS](INTEGRATIONS.md).

O servidor pode avisar um sistema externo quando algo acontece com um segredo. O webhook **nunca** carrega conteúdo, `id` nem chave.

### Ativação

Somente o **operador** configura, por variáveis de ambiente (`BURNBOX_WEBHOOK_URL`, `BURNBOX_WEBHOOK_SECRET`). Nenhum cliente da API consegue apontar o servidor para uma URL arbitrária, o que elimina o risco de SSRF (o servidor fazer requisições a endereços escolhidos por um atacante).

### `ref`: um identificador seguro para guardar

O `id` do segredo funciona como a "chave do cofre" (quem o tem pode consumir e destruir o segredo), então ele **não** aparece no webhook. No lugar vai o `ref`:

```
ref = base64url( HMAC-SHA256(chave = BURNBOX_WEBHOOK_SECRET, mensagem = id) )  truncado a 16 bytes
```

O `ref` é devolvido também na resposta de criação (somente quando `BURNBOX_WEBHOOK_SECRET` está definido; sem ele, o campo é omitido). Quem criou pode guardá-lo em banco e logs e casá-lo com os eventos; **não** dá para derivar o `id` a partir dele ([ADR-012](DECISIONS.md#adr-012-ref-derivado-por-hmac-em-vez-do-id-nos-webhooks)).

### Eventos

| `type` | Quando |
|---|---|
| `secret.created` | Segredo gravado |
| `secret.consumed` | Uma leitura aconteceu (`views_remaining` indica quantas restam) |
| `secret.exhausted` | A última leitura permitida aconteceu e o registro foi apagado |
| `secret.expired` | O TTL venceu sem a leitura completa |

### Requisição

`POST` para a URL configurada, `Content-Type: application/json`, timeout de 5 s, **sem seguir redirecionamentos**.

```json
{
  "event_id": "3f6c2a1e-9b4d-4c7a-8e21-5d0f6a9b1c34",
  "type": "secret.consumed",
  "occurred_at": "2026-12-19T15:04:05Z",
  "ref": "Zk3v8Qw1nT5yJ0aP6sLm2A",
  "correlation_id": "proposal-1042",
  "views_remaining": 0
}
```

Nada de IP, `User-Agent` ou tamanho do segredo no evento. `event_id` é um UUID; `correlation_id` só aparece se foi informado na criação. A última leitura gera `secret.consumed` **e** `secret.exhausted`. `secret.expired` sai quando a limpeza (uma vez por minuto) remove o segredo vencido.

Só geram eventos os segredos criados com os webhooks configurados: os anteriores não têm `ref`.

### Assinatura

Cabeçalho `X-Burnbox-Signature: t=<unix>,v1=<hex>` onde:

```
v1 = hex( HMAC-SHA256( chave = BURNBOX_WEBHOOK_SECRET, mensagem = t + "." + corpo_cru ) )
```

**Como o receptor valida:**

1. Calcular o HMAC sobre o **corpo cru** (os bytes exatos recebidos, antes de qualquer `json_decode`).
2. Comparar em **tempo constante**.
3. Rejeitar se `|agora − t| > 300 s` (proteção contra reenvio de uma captura antiga).
4. Tratar `event_id` como chave de **idempotência**.

### Garantia de entrega

*At-least-once*: o mesmo evento pode chegar mais de uma vez, e fora de ordem. O receptor **deve** ser idempotente.

O servidor grava o evento numa tabela `webhook_outbox` **na mesma transação** da mudança no segredo (o mesmo padrão de *outbox transacional* que o credit-messaging usa) e um *worker* entrega. Resposta `2xx` encerra; qualquer outra resposta ou erro de rede reagenda, com *backoff* exponencial: até 5 novas tentativas, depois de 2 s, 4 s, 8 s, 16 s e 32 s (cerca de um minuto no total). Falhando a última, o evento fica marcado como falho por 7 dias, aparece no log, **não é reenviado sozinho** e **não bloqueia** os demais. Um webhook indisponível nunca impede a criação ou a leitura de segredos.

---

## Formato de erro (RFC 9457)

Todos os erros usam `application/problem+json`:

```json
{
  "type": "/problems/payload-too-large",
  "title": "Payload too large",
  "status": 413,
  "detail": "O payload decodificado excede 65536 bytes."
}
```

Os textos de `detail` **nunca** repetem o conteúdo recebido, para não vazar dados em logs de clientes ou proxies.

## Resumo dos códigos

| Código | Quando |
|---|---|
| 200 | Leitura bem-sucedida |
| 201 | Segredo criado |
| 400 | JSON malformado ou payload com formato inválido |
| 401 | Token de criação exigido e ausente/incorreto |
| 404 | Segredo inexistente, expirado ou já consumido |
| 413 | Corpo ou payload acima do limite |
| 415 | `Content-Type` diferente de `application/json` |
| 422 | Parâmetros fora dos intervalos permitidos |
| 429 | Limite de taxa excedido (`Retry-After` indica quando tentar de novo) |
| 500 | Erro interno (detalhes só no log do servidor, sem dados sensíveis) |
| 503 | Armazenamento cheio (`storage-full`, com `Retry-After`) ou banco indisponível em `/healthz` |

## Cabeçalhos de segurança em todas as respostas

| Cabeçalho | Valor | Por quê |
|---|---|---|
| `Cache-Control` | `no-store` | Proxies e navegadores não devem guardar payloads |
| `Referrer-Policy` | `no-referrer` | Não vazar URLs de origem |
| `X-Content-Type-Options` | `nosniff` | Impedir interpretação errada do tipo de conteúdo |
| `Strict-Transport-Security` | `max-age=63072000; includeSubDomains` | Forçar HTTPS (quando atrás de TLS) |
| `Content-Security-Policy` | `default-src 'none'; frame-ancestors 'none'` (API) | Reduz a superfície em caso de erro |

## Exemplo com `curl`

Na CLI, `--correlation-id proposta-1042` preenche o campo, e o `ref` é mostrado junto da validade.

Criação (o `payload` aqui é ilustrativo; na prática a CLI o gera):

```powershell
curl.exe -s -X POST https://burnbox.example/v1/secrets `
  -H "Content-Type: application/json" `
  -d '{"payload":"AQ...","ttl_seconds":3600,"max_views":1}'
```

Leitura:

```powershell
curl.exe -s -X POST https://burnbox.example/v1/secrets/q3Zp9tHk1mYw0xA7bC2dEg/consume
```

## Limites configuráveis (variáveis de ambiente do servidor)

| Variável | Padrão | Significado |
|---|---|---|
| `BURNBOX_ADDR` | `:8080` | Endereço de escuta |
| `BURNBOX_DB` | `burnbox.db` | Caminho do arquivo SQLite |
| `BURNBOX_API_TOKEN` | *(vazio)* | Se definido, exige bearer token para criar |
| `BURNBOX_MAX_PAYLOAD` | `65536` | Bytes máximos do payload decodificado |
| `BURNBOX_MAX_TTL` | `604800` | TTL máximo em segundos |
| `BURNBOX_RATE_PER_MIN` | `30` | Requisições por minuto por IP |
| `BURNBOX_MAX_TOTAL_BYTES` | `1073741824` | Cota total de armazenamento |
| `BURNBOX_TRUSTED_PROXIES` | *(vazio)* | IPs ou CIDRs separados por vírgula dos proxies em que se confia para o `X-Forwarded-For`. Vazio = o cabeçalho é ignorado (impede forjar o IP para escapar do limite de taxa) |
| `BURNBOX_TLS_CERT` / `BURNBOX_TLS_KEY` | *(vazio)* | Caminhos do certificado e da chave; se definidos, o servidor fala TLS 1.3 direto. Devem ser definidos juntos |
| `BURNBOX_WEBHOOK_URL` | *(vazio)* | Destino dos webhooks. Vazio = webhooks desligados. Deve ser `https://` fora de `localhost` |
| `BURNBOX_WEBHOOK_SECRET` | *(vazio)* | Segredo (≥ 32 caracteres aleatórios) para assinar webhooks e derivar o `ref`. Obrigatório se a URL estiver definida |
| `BURNBOX_WEBHOOK_ALLOW_HTTP` | `false` | Libera `http://` para outro host. Só para rede local, como a do Docker Compose |
