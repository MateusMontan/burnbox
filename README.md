# burnbox

Compartilhamento de segredos de **uso único**, com **cifragem no cliente** (zero-knowledge) e API REST, escrito em Go.

Você cifra um segredo (senha, token, `.env`) no seu computador, envia só o texto cifrado para o servidor e recebe um link. Quem abrir o link lê o segredo **uma vez**; depois ele é destruído. O servidor nunca vê o conteúdo nem a chave.

[![CI](https://github.com/MateusMontan/burnbox/actions/workflows/ci.yml/badge.svg)](https://github.com/MateusMontan/burnbox/actions/workflows/ci.yml)
[![Licença](https://img.shields.io/badge/licen%C3%A7a-Apache--2.0-blue)](LICENSE)

> ⚠️ **Status: MVP (pré-1.0), sem auditoria externa.**
> O código tem testes, fuzzing, `govulncheck` e `gosec` limpos e uma [revisão de segurança](docs/SECURITY_REVIEW.md), mas **a revisão foi feita pelo próprio autor, cobre só o MVP** (não o modo destinatário, as páginas web nem os webhooks) e a composição criptográfica não foi auditada por terceiros. Também ainda não foi validado o TLS com certificado público num servidor de verdade. **Não use para proteger segredos reais** até uma release declarar o contrário. Veja [SECURITY.md](SECURITY.md) e o [ROADMAP](docs/ROADMAP.md).

## Experimentar (localmente)

Binários prontos (Linux, macOS, Windows) ficam nas [Releases](https://github.com/MateusMontan/burnbox/releases), com `SHA256SUMS`, SBOM (SPDX) e atestado de procedência a partir da `v0.1.1`, que você confere com `gh attestation verify <arquivo> --repo MateusMontan/burnbox`. Ou use Docker: `docker build -t burnbox . && docker run --rm -p 127.0.0.1:8080:8080 -v burnbox-data:/data burnbox`. A API está descrita em [openapi.yaml](openapi.yaml).

Para compilar, requer Go 1.26 ou superior ([DEVELOPMENT](docs/DEVELOPMENT.md)).

```powershell
go run ./tools/buildweb                              # gera a página web
go build -o bin\burnboxd.exe ./cmd/burnboxd
go build -o bin\burnbox.exe  ./cmd/burnbox

$env:BURNBOX_ADDR = "127.0.0.1:8080"
.\bin\burnboxd.exe                                   # servidor (deixe rodando)
```

Em outro terminal:

```powershell
"meu segredo" | .\bin\burnbox.exe create --server http://127.0.0.1:8080 --trim
# imprime um link como http://127.0.0.1:8080/s/<id>#<chave>

.\bin\burnbox.exe read -                              # cole o link; o segredo aparece UMA vez
```

> A **página de envio** e os **webhooks** (com `correlation_id` e `ref`) estão no branch `main`, mas **ainda não saíram numa release**: a `v0.3.0` é anterior a eles. Para usá-los, compile o `main`.

**Ninguém precisa instalar nada:** para enviar, abra o endereço do servidor no navegador; para receber, abra o link. As páginas cifram e decifram ali mesmo, com o mesmo código Go da CLI compilado para WebAssembly. A leitura só é gasta quando a pessoa clica em "Abrir segredo". Se o servidor exige token de criação, a página de envio o pede. Para segredos muito sensíveis, prefira a CLI: na web, você confia que o servidor entrega a página sem alterações ([THREAT_MODEL](docs/THREAT_MODEL.md)). Desative com `BURNBOX_WEB=false`.

**Sem chave no link (pós-quântico):** se quem recebe criar uma identidade, o segredo é cifrado para a chave pública dele com ML-KEM-768 + X25519, e o link sozinho não abre nada.

```powershell
.\bin\burnbox.exe keygen                      # quem recebe: cria burnbox-identity.key e .pub
"segredo" | .\bin\burnbox.exe send --to burnbox-identity.key.pub --server http://127.0.0.1:8080 --trim
.\bin\burnbox.exe read --identity burnbox-identity.key <link>
```

Confira por outro canal o código mostrado pelo `keygen` e pelo `send`. Esse modo só funciona pela linha de comando.

Para publicar num servidor com HTTPS, veja o [guia de implantação](docs/DEPLOY.md).

Com senha extra: `create --password-prompt` (a senha vai por outro canal). Veja `burnbox help`.

---

## Como funciona (em 30 segundos)

```
 Remetente (CLI)                         Servidor burnbox                Destinatário (CLI)
 ───────────────                         ────────────────                ──────────────────
 1. gera chave K aleatória (32 bytes)
 2. cifra o segredo com K
 3. envia SÓ o texto cifrado  ───────►   guarda cifrado + validade
                              ◄───────   devolve um id
 4. monta o link:
    https://host/s/<id>#<K>
 5. manda o link por outro canal ─────────────────────────────────────►  6. separa id e K
                                                                         7. pede o cifrado ao servidor
                                         entrega e APAGA  ◄──────────    (POST .../consume)
                                                                         8. decifra com K localmente
```

O desenho mostra o modo com a chave no link, pela CLI; as páginas web fazem os mesmos passos no navegador.

A chave `K` fica depois do `#` (o *fragmento* da URL). Por definição do protocolo HTTP, o fragmento **nunca é enviado ao servidor**. Por isso o servidor só guarda dados que não consegue ler. Detalhes em [docs/CRYPTOGRAPHY.md](docs/CRYPTOGRAPHY.md).

## O que o projeto oferece

- Criar um segredo com validade (TTL) e número máximo de leituras (padrão: 1).
- Ler o segredo uma única vez; depois ele é apagado de forma atômica.
- Senha opcional adicional (derivada com Argon2id) para proteger o link.
- Modo destinatário: cifrar para a chave pública de quem vai ler (pela CLI).
- Páginas web para enviar e ler (a de envio ainda não saiu numa release).
- CLI (`burnbox`) e servidor (`burnboxd`) em binários únicos, sem dependências externas.
- API REST documentada, com erros no formato padrão RFC 9457.
- Armazenamento em SQLite (um arquivo).
- Vetores de teste (`testdata/vectors.json`) para que outros projetos implementem o mesmo formato com segurança.

**Integrações:** o servidor pode avisar outro sistema por **webhook assinado** quando um segredo é criado, lido ou expira, sem enviar conteúdo, `id` nem chave ([API](docs/API.md#webhooks)). A primeira integração é a auditoria do `credit-messaging`. Veja [docs/INTEGRATIONS.md](docs/INTEGRATIONS.md).

**Fora do escopo atual:** contas de usuário e cofre com pastas e versionamento. Veja [docs/ROADMAP.md](docs/ROADMAP.md).

## E a parte "quântica"?

Sendo direto, para não prometer demais:

- **Criptografia quântica (QKD)** exige hardware óptico dedicado. Não é o que fazemos.
- **Criptografia pós-quântica (PQC)** são algoritmos de software resistentes a computadores quânticos. É o que usamos onde faz sentido:
  - O transporte (TLS) no Go 1.24+ já negocia por padrão a troca híbrida **X25519 + ML-KEM-768**.
  - O modo "destinatário com chave pública" usa um KEM híbrido X25519 + ML-KEM-768.
- A cifra simétrica do modo com chave no link (XChaCha20-Poly1305, chave de 256 bits) já é considerada segura contra ataques quânticos conhecidos. Detalhes e limites em [docs/CRYPTOGRAPHY.md](docs/CRYPTOGRAPHY.md#6-onde-entra-a-criptografia-pós-quântica).

## Princípios

1. **Nenhuma criptografia escrita por nós.** Só bibliotecas padrão do Go e `golang.org/x/crypto`. Nosso trabalho é *combinar* peças, e é aí que ficam os testes e a revisão mais cuidadosa.
2. **O servidor não é confiável** para confidencialidade. Se o banco vazar, o atacante leva texto cifrado inútil.
3. **Poucas dependências.** Cada uma é listada e justificada em [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#5-dependências-e-por-que-cada-uma).
4. **Honestidade sobre limites.** O que o projeto *não* protege está em [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Índice da documentação

| Documento | Para que serve |
|---|---|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Componentes, estrutura de pastas, banco de dados, dependências |
| [docs/CRYPTOGRAPHY.md](docs/CRYPTOGRAPHY.md) | Cada algoritmo usado, por que ele, parâmetros e formato dos dados |
| [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) | Contra quem protegemos, contra quem não, e como |
| [docs/API.md](docs/API.md) | Endpoints REST, exemplos, códigos de erro |
| [docs/SECURITY_REVIEW.md](docs/SECURITY_REVIEW.md) | Revisão de segurança do código: achados corrigidos, riscos residuais, o que não foi verificado |
| [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) | Instalar Go, compilar, testar, CI, como o código será validado |
| [docs/DECISIONS.md](docs/DECISIONS.md) | Registro das decisões de design (ADRs) |
| [docs/GLOSSARY.md](docs/GLOSSARY.md) | Todos os termos técnicos explicados |
| [docs/INTEGRATIONS.md](docs/INTEGRATIONS.md) | Como o burnbox conversa com outros projetos (credit-messaging e outros), regras para quem integra |
| [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md) | Proposta do que fica estável a partir da `1.0.0` |
| [docs/ROADMAP.md](docs/ROADMAP.md) | Fases do projeto |
| [SECURITY.md](SECURITY.md) | Como reportar vulnerabilidades |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Como contribuir |

Se você quer **entender o projeto do zero**, a ordem sugerida é: este README → [GLOSSARY](docs/GLOSSARY.md) → [CRYPTOGRAPHY](docs/CRYPTOGRAPHY.md) → [THREAT_MODEL](docs/THREAT_MODEL.md) → [ARCHITECTURE](docs/ARCHITECTURE.md) → [API](docs/API.md).

## Licença

[Apache-2.0](LICENSE).
