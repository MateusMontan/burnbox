# Modelo de ameaças

Um modelo de ameaças responde: **o que estamos protegendo, de quem, e o que aceitamos não proteger.** Sem isso, "seguro" não significa nada. Este documento é a referência para decidir se uma mudança de código melhora ou piora a segurança.

---

## 1. O que protegemos (ativos)

| Ativo | Descrição | Prioridade |
|---|---|---|
| **Texto claro do segredo** | A senha/token/arquivo que o remetente quer compartilhar | Crítica |
| **Chave do link (`K`)** | Permite decifrar o segredo | Crítica |
| **Senha opcional** | Segundo fator do segredo | Crítica |
| **Garantia de uso único** | O segredo não pode ser lido duas vezes | Alta |
| **Disponibilidade do serviço** | Servidor não pode ser derrubado com facilidade | Média |
| **Metadados** | Quem, quando e quanto foi enviado | Média/Baixa |

## 2. Quem pode atacar (atores)

| Ator | Capacidade |
|---|---|
| **A1. Rede passiva** | Observa o tráfego entre cliente e servidor |
| **A2. Rede ativa** | Observa e altera o tráfego (Wi-Fi malicioso, proxy) |
| **A3. Vazamento de banco/backup** | Obtém uma cópia do SQLite e dos logs do servidor |
| **A4. Operador curioso ou malicioso** | Controla o servidor, lê memória e logs, altera o código do servidor |
| **A5. Adivinhador/scanner** | Tenta ids aleatórios, abusa da API, automatiza requisições |
| **A6. Bot de pré-visualização** | Chat/e-mail que "abre" links sozinho para gerar prévia |
| **A7. Interceptador do link** | Alguém que vê o link no canal onde foi enviado |
| **A8. Adversário com computador quântico (futuro)** | Grava tráfego hoje e decifra depois |

## 3. Ameaças e mitigações

| # | Ameaça | Ator | Mitigação | Risco residual |
|---|---|---|---|---|
| T1 | Ler o tráfego e obter o segredo | A1 | TLS 1.3; além disso o segredo já viaja **cifrado no cliente** e a chave nunca passa pela rede | Metadados (IP, tamanho) visíveis |
| T2 | Alterar o texto cifrado em trânsito ou no banco | A2, A3 | AEAD (Poly1305): qualquer alteração faz a decifragem **falhar** | Atacante pode *destruir* o segredo (negação de serviço). No modo link não consegue forjá-lo, pois não tem `K`. **No modo destinatário consegue:** quem tem a chave pública e controla o banco ou o caminho pode trocar o segredo por outro, forjado, que abre normalmente (T28; troca entre segredos verdadeiros: [ADR-006](DECISIONS.md#adr-006-id-fora-do-aad)) |
| T3 | Vazamento do banco de dados | A3 | Só texto cifrado, sem chaves; chave `K` nunca chega ao servidor | Nenhum acesso ao conteúdo; metadados expostos |
| T4 | Servidor malicioso lê segredos | A4 | Zero-knowledge: o servidor não possui `K` | **Ver T10 (interface web)**; com a CLI o servidor não consegue enganar o cliente para obter `K` |
| T5 | Adivinhar o id de um segredo | A5 | `id` de 128 bits aleatórios; respostas **idênticas** para inexistente, expirado e já consumido (sem oráculo) | Praticamente nenhum |
| T6 | Força bruta na API (criar muitos segredos, encher o disco) | A5 | Limite de tamanho (64 KiB), TTL máximo, limite de taxa por IP, cota total de armazenamento, token de criação opcional | Um atacante distribuído ainda pode degradar o serviço |
| T7 | Bot de prévia consome o segredo antes do destinatário | A6 | Leitura exige **`POST .../consume`** (nunca `GET`); bots de prévia fazem `GET` e não gastam o segredo (o `GET /v1/secrets/{id}` só consulta metadados, sem consumir). O fragmento `#K` também não é enviado a bots | Bots que executam JavaScript e fazem `POST` (fora do escopo) |
| T8 | Link interceptado antes do destinatário | A7 | Uso único: se o atacante ler primeiro, o destinatário vê "já consumido" e sabe que há problema. Senha opcional enviada por **outro canal** como segundo fator | Se o atacante também sabe a senha, ele ganha |
| T9 | Ataque quântico "colete agora, decifre depois" | A8 | Cifra simétrica de 256 bits; TLS híbrido X25519+ML-KEM-768 (Go ≥ 1.24); `K` nunca passa por chave pública | Se o link em si for gravado em canal de chat sem proteção pós-quântica, o risco é do canal |
| T10 | Servidor entrega JavaScript malicioso na interface web | A4 | **Limitação conhecida de qualquer web "zero-knowledge".** Mitigação: a CLI é o cliente de referência; as páginas web têm CSP estrita, nenhum script de terceiros e código versionado no repositório; o usuário é avisado (ver T25) | Quem usa o web confia no servidor para entregar o JS correto |
| T11 | Vazamento do fragmento `#K` por histórico, `Referer` ou logs | A5, A4 | Fragmento não vai em `Referer`, nem em logs do servidor; CLI não escreve a chave em arquivos; a interface web limpa o fragmento da barra de endereço depois de ler (`history.replaceState`) | Histórico do navegador e extensões podem ter o link completo |
| T12 | Segredo aparece em logs | A3, A4 | Nunca logar payload, ids completos, chaves, senhas; logs estruturados com lista de campos permitidos; testes de regressão | Logs de proxy reverso do operador, que ele deve configurar |
| T13 | Corrida: duas leituras simultâneas do mesmo segredo | A5 | Consumo atômico no banco (`UPDATE ... RETURNING` seguido de `DELETE` na mesma transação): só **uma** requisição recebe o conteúdo | Nenhum |
| T14 | Enumeração por tempo de resposta | A5 | Mesmo caminho de código e resposta para ausente/expirado/consumido | Variação de rede dificulta qualquer medição |
| T15 | Dependência comprometida | cadeia | Poucas dependências, `go.sum` verificado, `govulncheck` e Dependabot no CI, releases com atestado de procedência e SBOM | Risco inerente a qualquer software |
| T16 | Senha fraca em modo com senha | A7 | Argon2id (64 MiB) encarece cada tentativa. **Nem a CLI nem a página web avisam ou exigem tamanho mínimo** para a senha do segredo (o mínimo de 8 caracteres vale só para a identidade, T29) | Senha fraca continua fraca |
| T17 | Webhook forjado ou reenviado contra o sistema integrado | A2, A5 | Assinatura HMAC-SHA256 sobre `t + "." + corpo_cru`, comparação em tempo constante, janela de 300 s, `event_id` para idempotência ([API](API.md#webhooks)) | Se o `BURNBOX_WEBHOOK_SECRET` vazar, eventos podem ser forjados; rotacionar o segredo |
| T18 | Servidor induzido a chamar um endereço interno (SSRF) via webhook | A5 | A URL é **só do operador** (variável de ambiente), HTTPS obrigatório fora de localhost (http só com `BURNBOX_WEBHOOK_ALLOW_HTTP`, que o servidor registra no log), sem seguir redirecionamentos, timeout de 5 s | Operador mal configurado |
| T19 | **Link completo vaza no sistema integrado** (log, fila, DLQ, banco, e-mail de erro) | integrador | [Regras de ouro](INTEGRATIONS.md#3-regras-de-ouro-para-quem-integra): `K` nunca persistido, segredo criado no momento do envio, só `ref`/`correlation_id` guardados; cada cliente testa que nada disso aparece em log | **É o maior risco das integrações**: depende da disciplina de cada projeto cliente |
| T20 | `id` vaza e alguém consome o segredo (negação de serviço) | A5, integrador | `id` fora dos webhooks e dos logs; integradores guardam o `ref` | Quem tem o `id` ainda pode destruir o segredo (não consegue lê-lo sem `K`) |
| T22 | **Segredo malicioso ataca o terminal de quem o lê** (escapes ANSI/OSC 52, `\r`, bidi) | quem cria o segredo | `burnbox read` mostra caracteres de controle **escapados** quando a saída é um terminal; `--out` e pipes mantêm os bytes exatos ([SECURITY_REVIEW](SECURITY_REVIEW.md) #2) | Um terminal com falhas próprias; texto escapado ainda pode confundir |
| T23 | Rotação de endereços IPv6 (/64) para escapar do limite de taxa | A5 | Chave do limitador agrupa IPv6 por /64; varredura do limitador limitada a 1 por segundo ([SECURITY_REVIEW](SECURITY_REVIEW.md) #4 e #5) | Ataque distribuído com muitos IPs distintos |
| T24 | Servidor desonesto envia texto de erro com escapes ou finge "sem senha" | servidor | Texto de erro limpo e limitado; a CLI pede a senha mesmo depois de consumir, se for preciso | Um servidor desonesto sempre consegue **destruir** o segredo (nunca lê-lo) |
| T25 | **Servidor comprometido ou malicioso entrega uma página alterada** que rouba a chave ou o segredo aberto no navegador | servidor, A1 | CSP estrita, nenhum recurso externo, página versionada no repositório; quem não quer essa confiança usa a CLI ou `BURNBOX_WEB=false` | **Não há defesa no navegador contra o próprio servidor:** na web, o "zero-knowledge" vale enquanto o código servido for o publicado |
| T26 | Segredo aberto na web fica na memória, na área de transferência ou é lido por extensão do navegador | A3 | Chave retirada da barra de endereço após abrir; nada é gravado em armazenamento do navegador | Extensões e malware no aparelho do destinatário |
| T27 | **Chave pública trocada no caminho**: o remetente cifra para o atacante | canal de envio da chave | Código de conferência mostrado no `keygen` e no `send` | Se ninguém conferir o código, o ataque passa |
| T28 | Remetente forjado no modo destinatário | quem tem a chave pública | Nenhuma: o modo não assina | Confirmar por outro canal quem enviou |
| T29 | Identidade (chave privada) roubada | arquivo no disco | Cifrada com senha (Argon2id); `*.key` no `.gitignore` | Senha fraca ou malware no aparelho; **não há sigilo futuro**: a identidade abre tudo o que foi enviado a ela e ainda estiver guardado |
| T30 | Segredo digitado na página de envio fica no aparelho de quem envia (memória, corretor ortográfico, preenchimento automático, área de transferência) ou é lido por extensão | A3 | Campos sem corretor e sem preenchimento automático; apagados depois de criar o link e ao sair da página; nada vai para o armazenamento do navegador; o token também não é guardado | Extensões e malware no aparelho de quem envia; o link copiado contém a chave. Vale também o T25 |
| T21 | `correlation_id` carrega dado sensível por engano | integrador | Documentado como texto claro visível ao servidor; validação de caracteres e tamanho (64) limita o abuso | Disciplina de quem integra |

## 4. Suposições de confiança

Segurança depende do que assumimos. Se alguma suposição for falsa, as garantias deixam de valer:

1. O **sistema operacional do remetente e do destinatário não está comprometido** e o `crypto/rand` entrega bytes aleatórios de qualidade.
2. As **bibliotecas criptográficas** (biblioteca padrão do Go e `x/crypto`) estão corretas.
3. O **canal usado para enviar o link** não é lido por terceiros em tempo real, ou, se for, existe uma senha enviada por outro canal.
4. A **CLI vem de uma fonte íntegra** (releases com checksum e atestado de procedência; veja [DEVELOPMENT](DEVELOPMENT.md)).
5. O **relógio do servidor** é razoavelmente correto (para expiração).

## 5. Fora de escopo (não protegemos)

- **Dispositivo comprometido:** malware, keylogger, captura de tela, extensões maliciosas.
- **Coerção física**, olhar por cima do ombro.
- **Análise de tráfego avançada** (correlacionar horários e volumes para descobrir quem fala com quem). Use Tor/VPN se isso importa.
- **Que o destinatário seja a pessoa certa:** o burnbox não autentica identidades.
- **Recuperação:** segredos destruídos ou expirados não voltam. Isso é uma característica, não um defeito.
- **Negação de serviço volumétrica** (DDoS em larga escala). Use um proxy/CDN na frente.

## 6. Metadados que o servidor consegue ver

Para evitar surpresas, a lista honesta do que **não** é protegido:

| Metadado | Quem vê | Observação |
|---|---|---|
| Endereço IP de quem cria e de quem lê | Servidor e proxy | Não registrado em log por padrão |
| Horários de criação e leitura | Servidor | Necessário para expirar |
| Tamanho aproximado | Servidor | Padding em faixas de 256 bytes |
| Se havia senha | Servidor | Está no byte de flags |
| Id da chave do destinatário (modo destinatário) | Servidor | Permite saber quais segredos vão para a mesma chave |
| TTL e número de leituras | Servidor | Necessário para o funcionamento |
| `correlation_id` | Servidor e sistema que recebe o webhook | Opaco e opcional; não pode conter dado sensível |

## 7. Como este documento é usado

- Todo PR que altera criptografia, API ou armazenamento deve dizer **quais linhas desta tabela afeta**.
- Novas funcionalidades começam adicionando as ameaças novas aqui.
- Ele deve ser revisado a cada mudança de formato do payload (`v2`, `v3`).
