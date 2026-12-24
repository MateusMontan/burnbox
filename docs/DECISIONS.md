# Registro de decisões (ADRs)

Cada entrada explica **o que foi decidido, por quê, e o que foi descartado**. Se uma decisão mudar, não apague: adicione uma nova entrada que a substitui e marque a antiga como *substituída*.

Formato: Contexto → Decisão → Consequências.

---

## ADR-001: Cifrar no cliente (zero-knowledge)

**Contexto.** Se o servidor cifrasse, veria o texto claro; um vazamento ou operador malicioso exporia tudo.
**Decisão.** Toda a cifragem e decifragem acontecem na CLI. O servidor guarda um blob opaco.
**Consequências.** (+) Vazamento de banco não expõe segredos. (−) Não há "recuperar senha": perdeu o link, perdeu o segredo. (−) A interface web futura exige confiar no JavaScript entregue pelo servidor ([THREAT_MODEL T10](THREAT_MODEL.md)), por isso a CLI é a referência.

*Nota (2026-12-23):* a interface web já existe, para ler e para criar ([ADR-016](#adr-016-página-de-leitura-em-webassembly-a-partir-do-mesmo-código-go)); a cifragem continua no cliente, na CLI ou no navegador.

## ADR-002: Chave no fragmento da URL

**Contexto.** O destinatário precisa receber a chave sem que o servidor a veja.
**Decisão.** `https://host/s/<id>#<K>`. O fragmento não é enviado em requisições HTTP nem no `Referer`.
**Descartado.** Enviar a chave por canal separado obrigatório (pior usabilidade); derivar a chave só de senha (depende totalmente da qualidade da senha).

## ADR-003: XChaCha20-Poly1305 como cifra

**Contexto.** Precisamos de AEAD com baixo risco de erro de uso.
**Decisão.** XChaCha20-Poly1305 (`x/crypto/chacha20poly1305.NewX`) com nonce aleatório de 24 bytes.
**Descartado.** AES-256-GCM: excelente, mas o nonce de 12 bytes aleatório tem limite de segurança por chave e uma repetição é catastrófica. Como a chave aqui é nova a cada segredo o risco seria baixo, mas XChaCha elimina a classe inteira de problema sem custo relevante.

## ADR-004: Argon2id para a senha opcional

**Decisão.** `time=3, memory=64 MiB, parallelism=4`, saída de 32 bytes (RFC 9106, segunda recomendação).
**Descartado.** PBKDF2 (barato em GPU), scrypt (aceitável, mas Argon2id é o padrão atual recomendado pela OWASP e pela RFC 9106).
**Consequências.** Derivar a chave leva centenas de milissegundos e 64 MiB de RAM no cliente. Aceitável para uso interativo.

## ADR-005: Consumir com `POST`, nunca `GET`

**Contexto.** Chats e e-mails fazem `GET` automático em links para gerar prévia. Se `GET` consumisse o segredo, ele seria destruído antes do destinatário.
**Decisão.** Ler = `POST /v1/secrets/{id}/consume`.
**Consequências.** (+) Prévias não gastam o segredo. (−) Não dá para "abrir no navegador" sem JavaScript, o que é aceitável.

## ADR-006: `id` fora do AAD

**Contexto.** O `id` é gerado pelo servidor *depois* de a cifragem terminar, então não pode ser autenticado junto do texto cifrado.
**Decisão.** O AAD é só `"burnbox/v1"` + flags.
**Consequências.** Um servidor malicioso pode entregar o payload de *outro* segredo para um `id`.
- **Modo link (v1):** a decifragem falha, porque cada segredo tem sua própria chave. Causa só falha.
- **Modo destinatário (v2):** dois segredos para a mesma chave pública abrem com a mesma chave privada. Trocados, **os dois abrem normalmente**, e o destinatário pode tomar um pelo outro.

**Reavaliação para a `1.0.0`.** O `id` continua fora. No modo destinatário não há assinatura do remetente (T28), então o servidor já pode criar um segredo falso com a chave pública; o `id` no AAD impediria a troca de segredos verdadeiros, mas não a falsificação. Incluí-lo exige o cliente gerar o `id` (API, CLI, página e vetores). Como o payload tem byte de versão, uma versão nova pode incluir o `id` depois sem quebrar os segredos existentes.

## ADR-007: SQLite em Go puro (`modernc.org/sqlite`)

**Decisão.** Um arquivo, sem CGO, compilação cruzada simples, binário estático.
**Descartado.** PostgreSQL (infraestrutura extra sem benefício no MVP); `mattn/go-sqlite3` (exige CGO e compilador C). A interface `Store` permite trocar depois.

## ADR-008: Biblioteca padrão antes de frameworks

**Decisão.** `net/http` com `ServeMux`, `log/slog`, `flag`. Sem `gin`, `chi`, `cobra`.
**Motivo.** São três rotas e dois comandos. Menos dependências significam menos superfície de ataque na cadeia de suprimentos e menos código para entender e auditar.

## ADR-009: Híbrido pós-quântico apenas na fase 2

**Contexto.** No MVP a chave não passa por criptografia de chave pública, então não há o que migrar. O TLS já é híbrido por padrão no Go ≥ 1.24.
**Decisão.** Introduzir X25519 + ML-KEM-768 somente quando existir o modo "destinatário com chave pública".
**Motivo.** Não adicionar PQC por enfeite; cada peça criptográfica nova é nova superfície de erro.

## ADR-010: Sem contas de usuário no MVP

**Decisão.** Sem cadastro, login ou senhas de usuário no servidor. A criação pode ser protegida por um token estático do operador.
**Motivo.** Contas trazem armazenamento de credenciais, recuperação de senha e muito mais superfície. Primeiro fazemos uma coisa bem feita.

## ADR-011: Integrar por API REST e webhook, não por broker

**Contexto.** O autor mantém outros projetos (por exemplo, o `credit-messaging`, que usa RabbitMQ) e quer que conversem com o burnbox. Ver [INTEGRATIONS](INTEGRATIONS.md).
**Decisão.** O burnbox expõe apenas API REST e **webhooks assinados**. Quem recebe o webhook decide se o transforma em mensagem de fila.
**Descartado.** Publicar direto no RabbitMQ/Kafka a partir do `burnboxd`: tornaria um broker dependência obrigatória, acoplaria o burnbox a um projeto específico e adicionaria uma biblioteca de mensageria ao binário.
**Consequências.** (+) O burnbox continua um binário único e independente; (+) funciona com qualquer linguagem. (−) Entrega *at-least-once* exige receptor idempotente (o credit-messaging já tem esse padrão).

## ADR-012: `ref` derivado por HMAC em vez do `id` nos webhooks

**Contexto.** O `id` do segredo é a "chave do cofre": quem o possui pode consumir (e destruir) o segredo. Sistemas integrados precisam correlacionar eventos sem guardar algo com esse poder.
**Decisão.** Webhooks e logs usam `ref = HMAC-SHA256(BURNBOX_WEBHOOK_SECRET, id)` truncado a 16 bytes. Não é reversível para o `id`.
**Consequências.** Rotacionar o `BURNBOX_WEBHOOK_SECRET` muda os `ref` de segredos futuros; os já emitidos deixam de casar. Aceitável, pois segredos são efêmeros (TTL máximo de 7 dias).

*Nota (2026-12-23):* os logs do servidor não usam o `ref`: registram só método, rota, status e duração, sem `id` nem `ref`. O `ref` aparece na resposta de criação e nos webhooks. Os 7 dias são o máximo padrão; o operador pode elevar `BURNBOX_MAX_TTL` até 30 dias.

## ADR-013: Vetores de teste como contrato entre linguagens

**Contexto.** Como a cifragem é zero-knowledge, cada projeto que **cria** segredos implementa o formato v1 na sua linguagem (PHP, TypeScript...). Um erro sutil produz payloads que a CLI não consegue abrir, ou, pior, enfraquece a cifragem sem sinal visível.
**Decisão.** O repositório mantém `testdata/vectors.json` (entradas fixas e saídas esperadas, inclusive casos negativos). Todo cliente precisa passá-los antes de ser usado.
**Consequências.** O formato v1 fica congelado: qualquer mudança exige novo número de versão e novos vetores.

## ADR-014: Consulta não destrutiva (`GET /v1/secrets/{id}`) antes de consumir

**Contexto.** Se o segredo tem senha e o destinatário não a tem à mão, consumir primeiro significa perder o segredo para sempre. O servidor só descobre o byte de flags olhando o payload, e o cliente só o descobre consumindo.
**Decisão.** Uma rota `GET` não destrutiva devolve `password_required`, `views_remaining` e `expires_at`. A CLI sempre a chama antes de consumir e só gasta a leitura depois de ter a senha.
**Consequências.** (+) Nenhum segredo se perde por esquecer a senha. (+) Seguro para bots, pois não altera estado. (−) Quem tem o `id` aprende que ele existe, o que não importa: o `id` tem 128 bits e quem o possui já tem o link.

## ADR-015: Pacote `format` separado, sem criptografia

**Contexto.** O servidor precisa validar a *forma* do payload (versão, flags, tamanho em blocos) para recusar lixo cedo e saber se há senha, mas não pode conter código capaz de decifrar.
**Decisão.** O layout binário vive em `internal/format`, que não importa nada criptográfico. O pacote `internal/archtest` roda `go list -deps` no servidor e **falha** se `internal/seal`, `chacha20poly1305` ou `argon2` aparecerem entre as dependências, inclusive nas dos testes.
**Consequências.** "O servidor não consegue decifrar" deixa de ser promessa de documentação e passa a ser verificado a cada `go test`.

## ADR-016: página de leitura em WebAssembly, a partir do mesmo código Go

**Contexto:** quem recebe o link não deveria precisar de linha de comando. O WebCrypto não tem XChaCha20-Poly1305 nem Argon2id.

**Decisão:** compilar `internal/link` e `internal/seal` para WebAssembly (`cmd/burnbox-wasm`). O JavaScript só cuida da tela. Os arquivos são embutidos no `burnboxd`, que não importa a criptografia (ela está no `.wasm`, um arquivo que o servidor apenas entrega). O `.wasm` é gerado por `go run ./tools/buildweb` e não é versionado.

**Consequências:** nenhuma criptografia reescrita e nenhuma dependência JavaScript; download de cerca de 3,4 MB (menos com gzip); a CSP precisa de `'wasm-unsafe-eval'`; o destinatário passa a confiar no código que o servidor entrega (T25). Só a **leitura** está na web; criar continua pela CLI ou API.

*Nota (2026-12-23):* a criação também passou a existir na web (`GET /`), no mesmo WebAssembly (ainda não saiu numa release). O `.wasm` tem hoje cerca de 4,1 MB, ou 1,2 MB com gzip. O modo destinatário segue só na CLI.

## ADR-017: modo destinatário com HPKE híbrido da biblioteca padrão

**Contexto.** O desenho planejado combinava X25519 e ML-KEM-768 à mão com HKDF. O Go 1.26 passou a oferecer `crypto/hpke` com o KEM híbrido ML-KEM-768 + X25519.

**Decisão.** Usar o HPKE da biblioteca padrão e descartar o combinador manual. O payload ganha a versão 2, com o id da chave do destinatário. A v1 não muda.

**Consequências.**
- Nenhum combinador próprio para errar.
- O link não tem chave: quem tiver o id pode gastar a leitura, mas não decifrar.
- O servidor vê o id da chave do destinatário (metadado).
- A página web não abre segredos v2, porque não guarda chaves privadas.
- **Sem assinatura do remetente:** ML-DSA não está disponível na biblioteca padrão da versão do Go que usamos; reavaliar quando estiver.
- O `id` continua fora do AAD (ADR-006): colocá-lo exige o cliente gerar o id, uma mudança de API que fica para depois.
- **O desenho e o código não passaram por revisão externa.**

## ADR-018: Como os webhooks são gravados e entregues

**Contexto.** O aviso não pode se perder se o servidor cair, nem anunciar algo que não aconteceu. Em desenvolvimento, com Docker Compose, o receptor é outro contêiner, alcançado por HTTP.

**Decisão.**
- O aviso é gravado na mesma transação da mudança no segredo (*outbox transacional*) e entregue depois por uma única goroutine.
- O `ref` é guardado com o segredo, para os eventos de leitura e expiração.
- A outbox só existe com `BURNBOX_WEBHOOK_URL` definida; aviso entregue é apagado.
- HTTPS continua obrigatório fora de `localhost`; `BURNBOX_WEBHOOK_ALLOW_HTTP=true` libera HTTP de forma explícita.

**Consequências.**
- Entrega *at-least-once*: o receptor precisa ignorar `event_id` repetido.
- Com o receptor fora do ar por mais de um minuto, os avisos ficam marcados como falhos e não são reenviados sozinhos.
- Um receptor lento atrasa os avisos seguintes (até 5 s por tentativa), mas não os bloqueia nem afeta criação e leitura.

## ADR-019: Senha normalizada em Unicode NFC

**Contexto.** A mesma senha com acento pode ser gravada de duas formas (um caractere só, ou letra + acento combinante), que geram chaves diferentes. Quem digitava certo podia receber "senha errada".

**Decisão.**
- A senha do segredo (v1) e a da identidade são convertidas para NFC antes do Argon2id, com `golang.org/x/text/unicode/norm`.
- Se a forma NFC falhar e os bytes digitados forem diferentes, a abertura tenta os bytes originais, para não quebrar o que foi criado antes.
- O compromisso de chave (*key commitment*) fica como está: só quem cria o segredo poderia explorá-lo, e essa pessoa já escolhe o conteúdo.

**Consequências.**
- Uma dependência a mais, no cliente, e o WebAssembly fica maior.
- Outra implementação do formato precisa normalizar da mesma forma.
- Uma senha errada digitada em forma não normalizada custa duas derivações Argon2id.
