# Roadmap

Lista de tudo o que queremos fazer, em ordem. Legenda: `[x]` feito e testado · `[~]` escrito, ainda **não executado/validado** · `[ ]` a fazer.

## Regras de condução

1. **O burnbox é terminado primeiro** (Fases 0 e 1). Integrações só começam depois.
2. **Integrações só em projetos já concluídos.** Projetos em desenvolvimento entram na lista como *pendentes*, até serem concluídos.
3. Cada integração passa por um **portão de decisão**: existe um dado sensível real para entregar? Se não, não integra ([INTEGRATIONS §1](INTEGRATIONS.md#1-princípios)).
4. Nenhuma fase começa antes de a anterior estar testada.

---

## Fase 0: Design
- [x] Escopo, modelo de ameaças, criptografia, API e arquitetura documentados
- [x] Plano de integrações documentado ([INTEGRATIONS](INTEGRATIONS.md))
- [x] Go instalado
- [ ] Revisão crítica dos documentos (por você e, idealmente, por alguém de fora)

## Fase 1: MVP, o burnbox em si (segredo de uso único)

**Base**
- [x] Módulo Go, estrutura de pastas, `.gitignore`
- [x] `internal/format`: constantes e validação do cabeçalho do payload (sem criptografia, compartilhado por servidor e cliente)

**Criptografia**
- [x] `internal/seal`: Seal/Open (XChaCha20-Poly1305, HKDF, padding, Argon2id opcional)
- [x] Testes: ida e volta, adulteração de cada byte, truncamento, versão/flags, senha, unicidade de nonce, mensagens de erro sem segredos
- [x] Fuzzing do `Open` e do `Parse` (curto em cada PR e 10 minutos por alvo toda semana, ver abaixo)
- [x] **Vetores de teste** (`testdata/vectors.json`, com casos negativos) e formato v1 congelado ([ADR-013](DECISIONS.md#adr-013-vetores-de-teste-como-contrato-entre-linguagens))
- [x] `internal/link`: montar e interpretar o link (`id` + `#K`)

**Servidor**
- [x] `internal/store`: SQLite, consumo atômico (testado com 60 goroutines), expiração, cota total, `Peek`
- [x] `internal/ratelimit` e detecção do IP do cliente com proxies confiáveis
- [x] `internal/config`: variáveis de ambiente validadas
- [x] `internal/api`: endpoints, erros RFC 9457, cabeçalhos de segurança, logs sem dados sensíveis
- [x] `cmd/burnboxd`: timeouts, encerramento limpo, limpeza de expirados, TLS opcional (TLS em si ainda não foi exercitado com um certificado real)

**Cliente**
- [x] `internal/client`: chamadas à API (sem seguir redirecionamentos, HTTPS obrigatório fora de localhost)
- [x] `cmd/burnbox`: `create`, `read`, `version`; senha por prompt ou variável de ambiente (os testes automáticos usam um prompt simulado)

**Qualidade e publicação**
- [x] Teste ponta a ponta: criar → ler → segunda leitura falha; servidor nunca recebe texto claro, senha nem chave
- [x] Teste de concorrência: só as leituras permitidas vencem
- [x] Teste com `-race` (roda no CI em Linux; no Windows precisaria de gcc)
- [x] Regra de arquitetura verificada por teste: o servidor não depende de `internal/seal` ([ADR-015](DECISIONS.md#adr-015-pacote-format-separado-sem-criptografia))
- [x] CI (GitHub Actions): build, vet, test -race, govulncheck, consistência do `go.mod`
- [x] CI: gosec, govulncheck, cobertura mínima (60%), fuzzing curto, build e teste de fumaça do Docker, actions fixadas por SHA, Dependabot
- [x] CI: golangci-lint, CodeQL, validação do `openapi.yaml` e teste ponta a ponta com TLS
- [x] `openapi.yaml` (só o implementado; validado no CI)
- [x] `Dockerfile` mínimo (imagem de 22 MB, usuário sem privilégios, testada localmente com `/healthz`)
- [x] `LICENSE` (Apache-2.0), `git init` e primeiro commit local
- [x] Repositório público no GitHub com proteções: Dependabot, secret scanning, push protection, relato privado de vulnerabilidade, CodeQL e `main` protegida (CI verde obrigatório) ([DEVELOPMENT](DEVELOPMENT.md#publicando-no-github))
- [x] Primeira execução do CI e correção do que falhou
- [x] Revisão de segurança do código e correções: 6 achados corrigidos, `govulncheck` e `gosec` limpos ([SECURITY_REVIEW](SECURITY_REVIEW.md)). **Foi feita pelo próprio autor do código**; a revisão independente segue na Fase 4
- [x] Cobertura de `internal/seal` em 91% ao fim da Fase 1 (com o modo destinatário caiu para 85%, abaixo da meta de 90%)
- [x] Fuzzing no CI: curto em cada PR e 10 minutos por alvo toda semana (`fuzz.yml`)
- [x] TLS testado com certificado autoassinado (TLS 1.2 recusado; certificado desconhecido recusado pela CLI; criar e ler no CI)
- [x] Teste manual do prompt de senha num terminal real (Windows, `keygen`)
- [ ] TLS com certificado público, num servidor de verdade
- [x] Release com binários e `SHA256SUMS` (`v0.1.0`); a partir da `v0.1.1`, também SBOM (SPDX) e atestado de procedência

## Fase 1.5: Integrações

Só começa com a Fase 1 concluída.

**Infraestrutura no burnbox (pré-requisito de todas)**
- [x] `correlation_id` e `ref` (HMAC) na API ([ADR-012](DECISIONS.md#adr-012-ref-derivado-por-hmac-em-vez-do-id-nos-webhooks))
- [x] Webhooks assinados com `webhook_outbox` transacional, retry e `event_id` ([API: Webhooks](API.md#webhooks)); testados com um receptor local e com o `credit-messaging` (ambiente local)
- [ ] Cliente Go público (`pkg/burnbox`); não é necessário para a auditoria
- [ ] Um token de criação por cliente integrado, revogável; não é necessário para a auditoria

**Projetos concluídos (podem receber a integração)**
- [ ] `formulario-planilha-whatsapp`: **portão de decisão** (o fluxo entrega dado sensível por WhatsApp?). Se sim: cliente TypeScript passando nos vetores de teste, sem modo com senha por causa do limite de memória do Worker
- [ ] `modelo-relatorio-qa-ux`: sem código; apenas adicionar ao modelo a orientação de entregar credenciais de teste por link de uso único ([INTEGRATIONS §7](INTEGRATIONS.md#7-fluxo-pessoal-modelo-relatorio-qa-ux))

**`credit-messaging` (projeto concluído; a auditoria não depende dos itens abertos acima)**
- [x] `credit-messaging`, auditoria: endpoint `POST /api/webhooks/burnbox` → outbox → `audit.q` (ou Kafka) → MongoDB ([credit-messaging#19](https://github.com/MateusMontan/credit-messaging/pull/19))
- [ ] `credit-messaging`, notificação (depois): cliente PHP (libsodium) passando nos vetores; consumer de notificação envia link de uso único
- [x] `credit-messaging`: `burnboxd` no `docker-compose.yml`, num perfil opcional (desligado por padrão)

**Avaliados e sem aplicação por enquanto**
`barbearia-navalha-de-ouro`, `agenda-laravel-vue`, `dashboard-vendas-python` ([INTEGRATIONS §8](INTEGRATIONS.md#8-projetos-sem-encaixe-natural)).

## Fase 2: Pós-quântico híbrido e identidades
- [x] Par de chaves do destinatário (ML-KEM-768 + X25519) e comando `burnbox keygen`
- [x] `burnbox send --to <chave pública>`, com o HPKE híbrido da biblioteca padrão ([ADR-017](DECISIONS.md#adr-017-modo-destinatário-com-hpke-híbrido-da-biblioteca-padrão))
- [x] Assinaturas (ML-DSA): avaliadas e adiadas (ADR-017)
- [ ] `id` no AAD (exige o cliente gerar o id; adiado)
- [ ] Revisão externa do desenho criptográfico (depende de outra pessoa)
- [ ] Caso de uso `landing-contabilidade`: clientes enviam documentos à chave pública do escritório (exige payloads maiores; ver [INTEGRATIONS §6](INTEGRATIONS.md#6-landing-contabilidade-futuro))

## Fase 3: Conforto de uso
- [x] Página web de **leitura**, com CSP estrita e sem dependências de terceiros ([ADR-016](DECISIONS.md)); testada em Chromium, falta testar em celulares reais, Firefox e Safari
- [x] Página web para **criar** segredos (`GET /`; no `main`, ainda sem release), testada em Chromium; o modo destinatário (chave pública) segue só na CLI
- [ ] Segredos maiores via cifragem em blocos
- [x] Guia de implantação com HTTPS ([DEPLOY](DEPLOY.md)); testado em `localhost`, falta num servidor com domínio real
- [ ] Documentação em inglês

## Fase 4: Maturidade
- [ ] Auditoria de segurança independente
- [ ] Builds reproduzíveis verificados por terceiros
- [ ] Possível cofre completo (contas, coleções), tratado como projeto à parte

## Caminho para a 1.0.0

A `1.0.0` é uma promessa de estabilidade: o formato e a API deixam de mudar de forma incompatível. Ela **não** significa que o projeto foi auditado.

**Obrigatório**
- [x] Decidir se o `id` entra no AAD: fica fora na `1.0.0` ([ADR-006](DECISIONS.md#adr-006-id-fora-do-aad))
- [ ] Congelar o formato do segredo (v1 e v2) e a API, e escrever o que continua compatível entre versões
- [ ] Testar num servidor de verdade, com certificado TLS público
- [ ] Testar as páginas web no Firefox, no Safari e num celular (até aqui, só Chromium)
- [ ] Atualizar os avisos do README e do [SECURITY](../SECURITY.md) para dizer o que a `1.0.0` garante e o que não garante

**Muito recomendado (depende de outra pessoa)**
- [ ] Revisão de fora do desenho criptográfico. Sem ela, a `1.0.0` pode sair, mas os avisos continuam dizendo que não houve auditoria

**Pode ficar para depois**

Cliente Go, token por cliente, integrações que faltam, segredos maiores, documentação em inglês e cofre completo.

## Ideias não comprometidas
Integração com gerenciadores de CI/CD para injetar segredos temporários, PostgreSQL como armazenamento alternativo, métricas Prometheus.
