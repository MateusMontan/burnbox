# Integrações com outros projetos

Este documento descreve como o burnbox pode conversar com outros projetos do mesmo autor, **onde isso faz sentido e onde não faz**.

> **Status:** a auditoria do `credit-messaging` (§4.2) está **implementada**. As demais integrações são **proposta de design**: os projetos foram avaliados pelo README e pela estrutura de pastas, e cada ponto marcado com "validar" precisa ser confirmado no código antes de implementar.

---

## 1. Princípios

1. **Burnbox continua independente.** Ele não conhece os outros projetos. Quem integra é sempre *cliente* da API REST. Nenhum banco, pasta ou código é compartilhado.
2. **Conversa por contratos estáveis:** API `v1`, formato de payload versionado, webhook assinado. Veja [API](API.md).
3. **Acoplamento opcional.** Cada projeto deve funcionar sem o burnbox (por exemplo, atrás de uma *feature flag*). Se o burnbox cair, o outro projeto degrada com elegância em vez de parar.
4. **Sem broker no burnbox.** Ligar o burnbox direto ao RabbitMQ o obrigaria a depender de um broker e quebraria o princípio de [poucas dependências](ARCHITECTURE.md#5-dependências-e-por-que-cada-uma). A ponte é um **webhook**, e quem recebe decide se joga o evento numa fila ([ADR-011](DECISIONS.md#adr-011-integrar-por-api-rest-e-webhook-não-por-broker)).
5. **Integrar só quando há ganho real.** Um projeto sem dado sensível para compartilhar não ganha nada com o burnbox (veja a seção 8).

## 2. O que o burnbox oferece a quem integra

| Recurso | Descrição | Fase |
|---|---|---|
| API REST `v1` | Criar e consumir segredos ([API](API.md)) | 1 |
| Formato de payload versionado | Especificado em [CRYPTOGRAPHY §5](CRYPTOGRAPHY.md#5-formato-do-payload-v1) | 1 |
| **Vetores de teste** | Arquivo `testdata/vectors.json` com entradas e saídas esperadas, para provar que uma implementação em outra linguagem é compatível | 1 |
| Cliente Go público (`pkg/burnbox`) | Para projetos escritos em Go. **Ainda não existe** | planejado |
| `correlation_id` (só no `main`, sem release ainda) | Rótulo opaco, escolhido por quem cria, que volta nos webhooks para correlacionar eventos | 1.5 |
| `ref` | Identificador **derivado** do `id` (não permite ler o segredo), seguro para guardar em logs e bancos | 1.5 |
| **Webhook assinado** | Avisa "criado", "consumido" e "expirado" sem nunca enviar conteúdo | 1.5 |
| Token por cliente | Um token de criação por projeto integrado, revogável. **Ainda não existe**: há um único `BURNBOX_API_TOKEN` | planejado |

### Por que cada projeto precisa de um cliente de cifragem

Como o burnbox é **zero-knowledge**, o servidor não cifra nada: **quem cria o segredo tem que cifrar do seu lado**, no formato v1. Logo, cada linguagem precisa de um cliente que implemente o formato:

| Linguagem | Primitivas disponíveis | Observação |
|---|---|---|
| Go | `x/crypto` (`chacha20poly1305`, `argon2`) + `crypto/hkdf` | Ainda não há cliente público: `internal/seal` não pode ser importado por outros módulos |
| PHP | libsodium (`sodium_crypto_aead_xchacha20poly1305_ietf_*`, Argon2id) e `hash_hkdf` | **Validar** que a extensão `sodium` está ativa na imagem Docker do projeto |
| TypeScript/Workers | WebCrypto **não** tem XChaCha20-Poly1305; usar uma biblioteca auditada (por exemplo `@noble/ciphers` e `@noble/hashes`) | É uma dependência nova a justificar no projeto cliente |

Nenhum cliente escreve algoritmos à mão; todos chamam bibliotecas e **passam nos vetores de teste**.

## 3. Regras de ouro para quem integra

Estas regras valem para **qualquer** projeto que crie segredos. Quebrá-las anula a garantia do burnbox.

1. **A chave `K` nunca é persistida pelo projeto que integra.** Não vai para banco, não vai para log, não vai para **mensagem de fila** (RabbitMQ, SQS), não vai para fila de retry/DLQ. O link completo existe só na memória, no instante em que é entregue ao destinatário.
2. **Criar o segredo no momento do envio.** Em um consumer com retry, crie o segredo *dentro* da tentativa. Se a tentativa falhar, crie outro na próxima; o antigo expira sozinho pelo TTL. Nunca guarde o link para "reenviar depois".
3. **TTL curto e `max_views=1`.** O padrão para integrações é 24 h ou menos.
4. **Guarde só o `ref` e o `correlation_id`**, nunca o `id` (o `id` é a "chave do cofre": quem o tem pode *consumir* e destruir o segredo).
5. **O canal de entrega é parte da segurança.** Se o link vai por e-mail, o provedor de e-mail pode lê-lo; se vai por WhatsApp, a Meta é intermediária. O burnbox melhora o cenário (uso único, expira, não fica no histórico para sempre), mas não torna o e-mail um canal seguro. Para dados muito sensíveis, combine com **senha enviada por outro canal**.
6. **Quem cria o segredo viu o texto claro.** O projeto integrado está dentro da fronteira de confiança; trate-o como tal (logs, memória, dumps).

## 4. Integração com o `credit-messaging`

**O que é:** plataforma de propostas de crédito (Laravel 12 + RabbitMQ + MongoDB). Quando uma proposta é aprovada, a API grava um evento `proposta.aprovada` na **outbox**; um relay publica no broker; consumers geram contrato PDF, pedem assinatura ao parceiro, enviam e-mail e gravam auditoria.

**Encaixe: bom, em dois pontos.**

### 4.1 Consumer de notificação envia link de uso único

**Problema:** o e-mail de aprovação pode precisar entregar algo sensível (código de acesso à área do contrato, senha temporária). Colocar isso no corpo do e-mail deixa o dado na caixa de entrada para sempre.

**Solução:** o consumer de notificação cria um segredo no burnbox e o e-mail leva só o link.

```
proposta.aprovada ──► notification.q ──► Consumer de notificação (PHP)
                                              │ 1. monta o segredo (ex.: código de acesso)
                                              │ 2. cifra com libsodium (formato v1)
                                              │ 3. POST /v1/secrets  {payload, ttl, max_views=1,
                                              │                        correlation_id="proposal-1042"}
                                              ▼
                                         burnboxd ◄── guarda só texto cifrado
                                              │ 4. devolve id + ref
                                              ▼
                                  e-mail com https://burnbox/s/<id>#<K>  ──► Mailpit / cliente
                              (o link só existe em memória; não vai para fila, log ou banco)
```

**Pontos de atenção (validar no código do credit-messaging):**

- **O PDF do contrato não vai pelo burnbox** (limite de 64 KiB e contém CPF). O segredo é o *código de acesso* ou um *token de download* de uso único. A distribuição do PDF continua sendo responsabilidade do credit-messaging.
- Regra de ouro 1 e 2: o link **não pode** entrar na mensagem de retry/DLQ nem em log. Como o projeto já usa `IdempotentExecutor` (chave antes do efeito), uma queda entre "criar segredo" e "enviar e-mail" deixa um segredo órfão, que **expira pelo TTL**. É aceitável.
- Onde encaixar: `app/Messaging/Handlers` (o README cita contrato, e-mail e assinatura). Um cliente PHP isolado (`app/Services/Burnbox`) com interface, para ser trocado por um *fake* nos testes (o projeto já usa canais falsos e TDD).
- Feature flag (`BURNBOX_ENABLED`): desligada, o fluxo atual continua igual.
- Adicionar o `burnboxd` ao `docker-compose.yml` como mais um serviço.

### 4.2 Auditoria: webhook do burnbox entra pelo pipeline existente (implementada)

**Problema:** saber **quando** o destinatário abriu o segredo (ou se ele expirou sem ser lido) é útil para auditoria e para suporte.

**Solução:** o burnbox envia um webhook assinado; o credit-messaging o transforma em evento e reaproveita **toda** a sua confiabilidade (outbox, retry, DLQ, idempotência).

```
burnboxd ──webhook assinado (HMAC)──► POST /api/webhooks/burnbox   (proposals-api)
                                           │ valida HMAC sobre o corpo cru + janela de tempo
                                           │ grava na outbox (idempotente por event_id)
                                           ▼
                              relay ──► broker ──► audit.q (ou Kafka) ──► audit-consumer (NestJS) ──► MongoDB
                              routing keys: burnbox.segredo.{criado,consumido,esgotado,expirado}
```

- Segue o mesmo padrão do webhook de assinatura do parceiro (HMAC do corpo cru).
- O `correlation_id` (`proposal-1042`) liga o evento à proposta sem expor nada sensível.
- O `burnboxd` entra no `docker-compose.yml` de lá num perfil opcional; sem `BURNBOX_WEBHOOK_SECRET`, o endpoint não existe.
- Testada em ambiente local ([ROADMAP](ROADMAP.md#fase-15-integrações)). Formato do webhook em [API: Webhooks](API.md#webhooks).

### 4.3 Uso operacional (sem código)

O segredo HMAC compartilhado com o parceiro (`partner-mock` hoje, parceiro real depois) e credenciais de ambiente podem ser enviados pela CLI do burnbox em vez de colados em chat ou e-mail.

## 5. Integração com o `formulario-planilha-whatsapp`

**O que é:** formulário → Google Sheets → confirmação por WhatsApp (API oficial da Meta), em **Cloudflare Workers** (TypeScript).

**Encaixe: médio.** Útil se o fluxo passar a entregar algo sensível por WhatsApp (ex.: protocolo com dados pessoais). Em vez do dado cru na mensagem, o Worker cria um segredo e envia o link.

Limitações a considerar:

- **Cliente em TypeScript:** exige uma biblioteca de cifragem (WebCrypto não tem XChaCha20-Poly1305). É uma dependência nova no Worker.
- **Argon2id (64 MiB) pode não caber no limite de memória de um Worker** (verificar o limite atual do plano). Na primeira versão, **não usar o modo com senha** nesse cliente.
- O burnbox precisa estar acessível por HTTPS público.
- Os modelos de mensagem do WhatsApp precisam de um campo de variável para o link (conferir regras de modelos da Meta antes).
- Regra de ouro 5: WhatsApp é canal intermediário (a Meta processa a mensagem).

## 6. `landing-contabilidade` (futuro)

Uma página para escritório de contabilidade tem um caso natural: o **cliente enviar documentos sensíveis ao escritório**. Isso **não** é o modelo de "segredo de uso único por link": é o **modo destinatário com chave pública** da Fase 2 ([CRYPTOGRAPHY §6](CRYPTOGRAPHY.md#6-onde-entra-a-criptografia-pós-quântica)): o escritório publica sua chave pública (X25519 + ML-KEM-768), e o cliente cifra para ela.

O modo destinatário já existe, mas só na CLI. Antes de ser viável ainda precisa de: payloads maiores (hoje 64 KiB), uma página web que cifre para a chave pública (a de envio atual não faz isso) e revisão externa. Fica registrado como direção, **não como compromisso**.

## 7. Fluxo pessoal: `modelo-relatorio-qa-ux`

Não é integração de código. Ao entregar um relatório de QA, o cliente costuma receber também **credenciais de contas de teste**. Em vez de colocá-las no relatório ou em chat, use a CLI:

```
burnbox create --ttl 24h --password-prompt < credenciais.txt
```

e mande o link por um canal e a senha por outro. O relatório pode citar apenas "credenciais entregues por link de uso único em <data>".

## 8. Projetos sem encaixe natural

| Projeto | Motivo |
|---|---|
| `barbearia-navalha-de-ouro` | Site estático, sem dados sensíveis |
| `agenda-laravel-vue` | Tem login e dados de clientes, mas nenhum fluxo de "entregar um segredo a alguém". Forçar a integração só aumentaria a superfície |
| `dashboard-vendas-python` | Gera relatório em HTML/Excel; o limite de 64 KiB não comporta, e a distribuição é por arquivo |

Integrar por integrar contraria o princípio 5. Se um desses projetos ganhar um fluxo de "entregar credencial/segredo", reavalie.

## 9. Como implementar um cliente em outra linguagem

Checklist para PHP, TypeScript ou qualquer outra:

1. Ler [CRYPTOGRAPHY](CRYPTOGRAPHY.md) por inteiro, em especial §3 a §5.
2. Usar **apenas** bibliotecas de cifragem auditadas (libsodium, noble). Nada de algoritmo manual.
3. Implementar `seal` com um **gancho de teste** que aceita chave e nonce fixos (em produção, sempre aleatórios).
4. Passar **todos** os vetores de `testdata/vectors.json`:
   - `key_hex`, `nonce_hex`, `plaintext_hex`, `salt_hex` e `password` opcionais
   - `payload_b64url` esperado
   - casos **negativos**: byte adulterado, versão desconhecida, payload truncado, senha errada; todos devem falhar.
5. Testar a ida e volta com o servidor real (`burnbox` CLI lê o que o cliente criou, e o contrário).
6. Garantir a regra de ouro 1 em teste: nenhum log, exceção ou mensagem contém `K`, o link ou o texto claro.
7. Registrar a dependência de cifragem na documentação do projeto cliente.

## 10. Ordem sugerida

1. ~~Concluir a **Fase 1** do burnbox (MVP, com vetores de teste).~~
2. **Fase 1.5:** `correlation_id`/`ref` e webhook (feitos); cliente Go (não feito).
3. Integrar com o `credit-messaging`: primeiro 4.2 (auditoria via webhook, que não exige cifrar em PHP; feita), depois 4.1 (notificação, que exige o cliente PHP e os vetores).
4. Só então avaliar o `formulario-planilha-whatsapp`.

A ordem do passo 3 é deliberada: o webhook exercita o contrato sem pôr criptografia dentro de outro projeto.
