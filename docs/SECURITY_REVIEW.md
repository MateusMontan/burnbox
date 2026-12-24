# Revisão de segurança do código (Fase 1)

**Data:** 2026-12-19 · **Escopo:** todo o código Go do MVP (`cmd/`, `internal/`) · **Versão:** anterior ao primeiro commit.

> **Escopo:** só o MVP. O **modo destinatário** (formato v2), as **páginas web**, os **webhooks** (com `correlation_id` e `ref`) e os arquivos de implantação vieram depois e **não passaram por esta revisão**.

> **Limite desta revisão:** foi feita pelo **mesmo autor do código** (uma IA), com ferramentas automáticas e leitura manual. Isso encontra falhas reais, como as abaixo, mas **não substitui uma revisão independente**. Autores tendem a não ver os próprios erros. A auditoria externa continua no [ROADMAP](ROADMAP.md) (Fase 4).

## O que foi feito

| Verificação | Resultado |
|---|---|
| `govulncheck` (vulnerabilidades conhecidas nas dependências e na biblioteca padrão) | Nenhuma encontrada |
| `gosec` (análise estática de segurança) | 4 achados na primeira execução; **0 depois das correções** (3 supressões `#nosec`, todas justificadas no código) |
| Fuzzing de `seal.Open` (90 s) e `format.Parse` (60 s) | ~15,9 milhões e ~27,6 milhões de execuções, **sem falhas** |
| Leitura manual do código, procurando falhas de lógica | 6 achados corrigidos, listados abaixo |
| Regra de arquitetura (`internal/archtest`) | O servidor não depende da criptografia dos segredos; o teste foi conferido nos dois sentidos |

Fuzzing por minutos é uma amostra, não uma prova: ele deve rodar por mais tempo e de forma contínua no CI.

## Achados corrigidos

### 1. Overflow no TTL aceitava valores absurdos como válidos. Gravidade: média

**Onde:** `internal/api/api.go`, validação de `ttl_seconds`.
**Problema:** o servidor multiplicava os segundos por `time.Second` (nanossegundos) **antes** de comparar com os limites. Um número muito grande estoura o `int64` e "embrulha" para um valor pequeno. Por exemplo, `ttl_seconds = 36028797018967568` virava exatamente 1 hora e era aceito (`201`), em vez de recusado (`422`).
**Impacto:** o atacante só consegue um TTL dentro do intervalo permitido, então não passa do máximo, mas a validação não fazia o que prometia, e um erro assim em outro campo seria grave.
**Correção:** comparar em segundos, como inteiro, antes de converter. **Teste de regressão** com o valor acima e com `int64` máximo (o teste foi visto **falhando** antes da correção).

### 2. Segredo malicioso podia atacar o terminal de quem o lê. Gravidade: média

**Onde:** `cmd/burnbox` (`read` imprimindo na tela).
**Problema:** quem cria o segredo controla todos os bytes. Imprimidos num terminal, eles podem conter sequências de escape que limpam a tela, escrevem na **área de transferência** (OSC 52), fingem uma saída falsa (`\r` sozinho sobrescreve a linha) ou usam caracteres bidirecionais que invertem o texto exibido.
**Correção:** quando a saída é um terminal, caracteres de controle, bytes UTF-8 inválidos e controles bidirecionais são mostrados **escapados** (`\u{001b}`, `\xff`) com um aviso. Nada se perde (o segredo já foi consumido). Para os bytes exatos, `--out` ou redirecionar para arquivo/pipe, que mantêm os bytes intactos. Testes cobrem o caso e o caminho sem terminal.

### 3. Um servidor desonesto podia enviar texto de erro com escapes. Gravidade: baixa

**Onde:** `internal/client`.
**Problema:** o texto dos erros do servidor era repassado ao terminal sem tratamento.
**Correção:** o texto é limpo (sem caracteres de controle e bidirecionais) e limitado a 200 caracteres. Teste com um servidor falso malicioso.

### 4. Varredura O(n) a cada requisição com o limitador cheio. Gravidade: média

**Onde:** `internal/ratelimit`.
**Problema:** com 100 mil chaves, cada requisição disparava uma varredura completa. Um atacante enchendo o mapa transformava cada requisição em trabalho proporcional ao tamanho dele (amplificação de CPU).
**Correção:** no máximo uma varredura forçada por segundo. Teste confere o número de varreduras.

### 5. Quem tem uma rede IPv6 /64 escapava do limite de taxa. Gravidade: média

**Onde:** `internal/ratelimit` / `internal/api`.
**Problema:** o limite era por endereço. Uma rede /64 tem 2^64 endereços; trocar de endereço a cada requisição burlava o limite e ainda enchia a memória do limitador.
**Correção:** endereços IPv6 são agrupados pelo prefixo /64. Teste: 50 endereços do mesmo /64 passam só a rajada de 2.

### 6. Arquivo do banco criado com a permissão padrão. Gravidade: baixa

**Onde:** `internal/store`.
**Problema:** o SQLite criava o arquivo com 0644 (legível por outros usuários da máquina). O conteúdo é texto cifrado, mas ids, validades e tamanhos não deveriam ser expostos.
**Correção:** o arquivo é criado antes com 0600; `-wal` e `-shm` herdam. Teste (pulado no Windows, onde permissões POSIX não se aplicam; ali vale a ACL da pasta).

### Endurecimentos menores
- Se um servidor desonesto disser "sem senha" na consulta e o segredo exigir senha, a CLI pede a senha **com o payload já em memória**, sem perder a leitura.
- `gosec`: erros de `Close` agora tratados; caminhos de arquivo escolhidos pelo usuário (`--file`, `--out`) marcados e justificados.

## Riscos residuais (conhecidos e **não corrigidos**)

| # | Risco | Por que fica | Mitigação sugerida |
|---|---|---|---|
| R1 | **Esgotamento da cota:** sem `BURNBOX_API_TOKEN`, qualquer um enche o armazenamento (1 GiB padrão) com segredos de 7 dias | É o custo de um serviço aberto; a cota protege o disco, não a disponibilidade | Definir `BURNBOX_API_TOKEN`; reduzir `BURNBOX_MAX_TTL` |
| R2 | Com 100 mil IPs simultâneos o limitador recusa chaves **novas** | Preferível a estourar a memória; exige um ataque distribuído | Proxy/CDN com proteção contra DDoS na frente |
| R3 | **Corrigido depois da revisão: senha sem normalização Unicode.** "é" digitado como um caractere ou como "e" + acento gerava chaves diferentes | A senha passou a ser normalizada em NFC, com tentativa nos bytes originais para o que já existia | Só resta o caso de um segredo antigo criado com a forma decomposta e digitado com a composta |
| R4 | O XChaCha20-Poly1305 **não é "key-committing"**: em teoria um payload pode ser fabricado para abrir sob duas chaves | Irrelevante para o modelo de uso (quem cria o payload escolhe o que o destinatário vê de qualquer forma) | Considerar uma construção com compromisso de chave no `v2` |
| R5 | Senha por `--password-env` fica no ambiente do processo, visível a processos filhos | É o custo de permitir automação sem terminal | Preferir `--password-prompt` |
| R6 | `--out` segue links simbólicos | É um comando que o usuário aponta de propósito | Aviso na documentação |
| R7 | A validade depende do relógio do servidor | Inevitável sem um relógio confiável | Manter o servidor com NTP |
| R8 | Erros TLS do `http.Server` podem registrar o IP do cliente | Vem da biblioteca padrão; só no nível de aviso | Registrar com o log do proxy, ou filtrar |
| R9 | Link passado como argumento do shell fica no histórico | A CLI oferece `read -` (lê o link de stdin) | Documentado; preferir `read -` |
| R10 | Cobertura de `internal/seal` em 86% (meta 90%); o que falta são ramos de falha do gerador aleatório | Difíceis de provocar de forma honesta | Injetar o gerador para testá-los |

## Não verificado nesta revisão

- **TLS com certificado real** e o comportamento do cliente com ele.
- **Prompt de senha em terminal real** (os testes usam um prompt simulado).
- **`go test -race`** (precisa de gcc; roda no CI em Linux, que ainda não foi executado).
- **CI, Dockerfile e imagem** (escritos, nunca executados).
- **Carga e concorrência em escala** além dos testes unitários.
- **Revisão independente** da composição criptográfica.

## Atualização de 2026-12-23

Depois da revisão: o `-race` e o Dockerfile passaram a rodar no CI, o TLS foi testado com certificado autoassinado, entraram golangci-lint, CodeQL e fuzzing semanal. O prompt de senha foi testado manualmente num terminal real no Windows, com o `keygen` (os outros prompts e sistemas não foram). Continuam sem verificação: certificado público em servidor real e revisão independente.

Dos riscos residuais: R3 foi corrigido com a normalização NFC da senha; R4 foi aceito como limitação para a 1.0.0; a cobertura de R10 era 91% ao fim da Fase 1 e, com o modo destinatário, está em 85%.

Esta atualização não é uma nova revisão.

## Como repetir

```powershell
go run golang.org/x/vuln/cmd/govulncheck@latest ./...
go run github.com/securego/gosec/v2/cmd/gosec@latest ./...
go test -count=1 ./...
go test ./internal/seal   -run xxx -fuzz FuzzOpen  -fuzztime 90s
go test ./internal/format -run xxx -fuzz FuzzParse -fuzztime 60s
```
