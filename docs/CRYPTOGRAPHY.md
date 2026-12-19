# Criptografia no burnbox

Este documento explica **cada primitiva criptográfica** usada, por que foi escolhida, com quais parâmetros, e como elas se encaixam. Termos desconhecidos estão no [GLOSSARY](GLOSSARY.md).

> **Regra do projeto:** não implementamos nenhum algoritmo. Chamamos bibliotecas auditadas e apenas as *compomos*. Erros de composição (reusar nonce, esquecer de autenticar um campo, misturar chaves sem separação de domínio) são a causa mais comum de falhas reais, então esta é a parte mais testada.

Todas as versões do formato são identificadas por um byte de versão, para permitir evoluir sem quebrar dados antigos.

---

## 1. Visão geral do fluxo

```
K  = 32 bytes aleatórios (crypto/rand)                      ← "chave do link"
[opcional] pwKey = Argon2id(senha, salt)                    ← "chave da senha"
encKey = HKDF-SHA256(K [‖ pwKey], salt, info="burnbox v1 enc")
payload = versão ‖ flags ‖ [salt] ‖ nonce ‖ XChaCha20-Poly1305(encKey, nonce, plaintext_com_padding, AAD)
link = https://host/s/<id>#<base64url(K)>
```

O servidor recebe apenas `payload`. A chave `K` vive só no link.

---

## 2. Geração de números aleatórios

- **O que:** `crypto/rand` (biblioteca padrão do Go).
- **Por quê:** usa o gerador aleatório criptograficamente seguro do sistema operacional (CSPRNG). Toda a segurança depende de chaves imprevisíveis.
- **Regra:** **nunca** usar `math/rand` para nada sensível. O linter do CI (gosec/golangci-lint) bloqueia esse import em código de segurança.
- **Usado para:** a chave `K` (32 bytes), os nonces (24 bytes), o salt do Argon2id (16 bytes) e o `id` do segredo (16 bytes).

---

## 3. Cifragem autenticada: XChaCha20-Poly1305

- **O que:** cifra autenticada (AEAD) que combina a cifra de fluxo XChaCha20 com o autenticador Poly1305.
- **Pacote:** `golang.org/x/crypto/chacha20poly1305`, função `NewX`.
- **O que "autenticada" significa:** além de esconder o conteúdo, detecta qualquer alteração. Se um bit do texto cifrado for modificado, a decifragem **falha** em vez de devolver lixo.
- **Parâmetros:** chave de 256 bits (32 bytes), nonce de 192 bits (24 bytes), tag de autenticação de 128 bits (16 bytes).
- **Por que XChaCha20 e não AES-GCM?**
  - O nonce de 24 bytes pode ser **gerado aleatoriamente** sem risco prático de repetição. Reusar um nonce com a mesma chave em AES-GCM (nonce de 12 bytes) é catastrófico; aqui a probabilidade é desprezível.
  - É rápido em software, sem depender de instruções de hardware, o que dá desempenho e comportamento previsíveis em qualquer máquina.
  - Cada segredo usa uma chave nova de qualquer forma, o que reduz ainda mais o risco.
- **AAD (dados associados):** a string fixa `"burnbox/v1"` mais o byte de flags é autenticada junto. Isso impede que alguém troque o formato/versão do payload sem ser detectado. (O `id` não entra no AAD porque é atribuído pelo servidor depois da cifragem; está registrado como limitação em [DECISIONS](DECISIONS.md#adr-006-id-fora-do-aad).)

### Padding (preenchimento)

O tamanho do texto cifrado revelaria o tamanho do segredo (uma senha curta é distinguível de um arquivo grande). Antes de cifrar, o texto claro recebe o padding `0x80` seguido de zeros até um múltiplo de **256 bytes**. Ao decifrar, remove-se do final tudo até o último `0x80`. Isso reduz o vazamento de tamanho para "faixas" de 256 bytes.

---

## 4. Derivação de chaves

### 4.1 HKDF-SHA256

- **O que:** função de derivação de chaves (RFC 5869) baseada em HMAC-SHA-256.
- **Pacote:** `crypto/hkdf` (biblioteca padrão desde o Go 1.24).
- **Para que serve aqui:**
  1. **Separação de domínio:** a chave final de cifragem (`encKey`) nunca é a `K` crua. É derivada com um rótulo (`info = "burnbox v1 enc"`). Assim, a mesma `K` jamais seria reutilizada com outro propósito sem produzir chaves diferentes.
  2. **Misturar fontes:** quando há senha, `K` e `pwKey` entram juntas; é preciso ter **as duas** para obter `encKey`.
- **Entrada:** `IKM = K` (ou `K ‖ pwKey` com senha), `salt` = salt do Argon2id (ou vazio sem senha), `info = "burnbox v1 enc"`, saída de 32 bytes.

### 4.2 Argon2id (somente com senha opcional)

- **O que:** função de derivação a partir de senha, projetada para ser **cara de propósito**, para atrasar ataques de força bruta. A variante `id` resiste tanto a ataques de canal lateral quanto a GPUs.
- **Pacote:** `golang.org/x/crypto/argon2`, função `IDKey`.
- **Parâmetros (v1):** `time=3`, `memory=64 MiB`, `parallelism=4`, saída de 32 bytes, salt de 16 bytes. É o segundo conjunto recomendado pela RFC 9106 para ambientes com menos memória.
- **Onde roda:** **no cliente**. O servidor nunca recebe a senha.
- **Por que senha, se já existe `K`?** Defesa em profundidade: se o link vazar (chat comprometido, histórico do navegador), a senha, enviada por outro canal, ainda protege o segredo. A força contra adivinhação offline depende da qualidade da senha; Argon2id apenas encarece cada tentativa.

---

## 5. Formato do payload (v1)

Tudo o que o servidor armazena e devolve é um único bloco binário, codificado em base64url (sem padding) na API.

```
offset  tamanho  campo
0       1        versão        = 0x01
1       1        flags         bit 0 = tem senha (e portanto salt)
2       16       salt          (presente apenas se bit 0 estiver ligado)
...     24       nonce         aleatório
...     n + 16   ciphertext    XChaCha20-Poly1305(plaintext_padded) + tag
```

- O decodificador **rejeita** versões desconhecidas, flags desconhecidas e blocos curtos demais **antes** de tentar decifrar.
- Limite de tamanho do payload: 64 KiB (configurável). Segredos maiores ficam para uma versão futura com cifragem em blocos.

### O link

```
https://<host>/s/<id>#<K em base64url, 43 caracteres>
```

- `id` = 16 bytes aleatórios em base64url (22 caracteres), 128 bits de entropia: impossível de adivinhar.
- `K` = 32 bytes em base64url.
- Tudo depois de `#` é o *fragmento*; navegadores e clientes HTTP **não o enviam** ao servidor, nem no cabeçalho `Referer`.

---

## 6. Onde entra a criptografia pós-quântica

Vale entender o problema para não "colocar PQC por enfeite".

### O que um computador quântico quebra, e o que não

| Primitiva | Efeito de um computador quântico grande | Situação |
|---|---|---|
| RSA, Diffie-Hellman, curvas elípticas (X25519, ECDSA) | **Quebrados** pelo algoritmo de Shor | Precisam de substituição (PQC) |
| Cifras simétricas (AES, ChaCha20) com chave de 256 bits | O algoritmo de Grover reduz a segurança efetiva para cerca de 128 bits | **Continuam seguras** |
| Hashes (SHA-256) | Resistência a colisão e pré-imagem reduzida, ainda adequada | **Continuam seguras** |

### A ameaça real: "colete agora, decifre depois"

Um adversário pode gravar hoje tráfego cifrado com troca de chaves clássica e decifrá-lo no futuro, quando houver computador quântico. Isso atinge **trocas de chaves**, não a cifra simétrica.

### O que isso significa para o burnbox

1. **MVP:** a chave do segredo **não é trocada por nenhum algoritmo de chave pública**: ela viaja no link, por um canal que você escolhe. Logo, a cifragem do segredo em si não depende de algo que Shor quebre.
2. **Transporte (TLS):** o servidor Go 1.24+ negocia por padrão a troca híbrida **X25519MLKEM768** com clientes que a suportem, protegendo a conexão contra "colete agora, decifre depois". Isso vem da biblioteca padrão; não escrevemos nada. A documentação de deploy exige Go ≥ 1.24 e TLS 1.3.
3. **Fase 2, modo destinatário:** quando houver chave pública do destinatário (em vez de link com chave), a troca de chave **será** híbrida: X25519 **e** ML-KEM-768, combinadas com HKDF. Ficam seguras se *pelo menos um* dos dois resistir. Esquema abaixo.

### Primitivas pós-quânticas relevantes

- **ML-KEM (FIPS 203, antigo CRYSTALS-Kyber):** mecanismo de encapsulamento de chave. Um lado gera um par de chaves; o outro "encapsula" um segredo compartilhado usando a chave pública. Pacote: `crypto/mlkem` (Go ≥ 1.24). Usaremos ML-KEM-768 (nível de segurança comparável a AES-192).
- **ML-DSA (FIPS 204, antigo CRYSTALS-Dilithium):** assinatura digital pós-quântica. **Não está no MVP** nem previsto na biblioteca padrão do Go 1.24; a necessidade de assinaturas será reavaliada na fase 2 (ver [ROADMAP](ROADMAP.md)).

### Esquema híbrido planejado (fase 2)

```
Destinatário publica:  pk_x (X25519) + pk_k (ML-KEM-768)
Remetente:
  (eph_sk, eph_pk)  = X25519 efêmero
  ss_x              = X25519(eph_sk, pk_x)
  (ct_k, ss_k)      = ML-KEM-768.Encapsulate(pk_k)
  K                 = HKDF-SHA256(
                          IKM  = ss_x ‖ ss_k,
                          salt = vazio,
                          info = "burnbox v2 hybrid" ‖ eph_pk ‖ ct_k ‖ pk_x ‖ pk_k )
  payload           = eph_pk ‖ ct_k ‖ XChaCha20-Poly1305(K, ...)
```

Por que incluir `eph_pk`, `ct_k` e as chaves públicas no `info`? Para **amarrar** a chave final a toda a troca e evitar ataques em que partes do protocolo são trocadas. Este desenho segue a mesma ideia de combinadores híbridos como o X-Wing (rascunho do IETF); antes de implementar, o desenho será revisado contra a especificação vigente. Se uma construção padronizada estiver disponível na biblioteca padrão, ela **substitui** esta composição manual.

---

## 7. O que a criptografia do burnbox NÃO garante

- **Não autentica o remetente.** Quem tem o link pode ter criado o segredo ou apenas o interceptado. Se isso importa, combine o link por um canal autenticado.
- **Não protege contra quem lê o link antes do destinatário.** Se alguém abrir o link primeiro, o destinatário verá que o segredo já foi consumido, o que é um **sinal de alerta**, não uma prevenção.
- **Não protege um endpoint comprometido** (malware, keylogger, terminal gravado).
- **A senha é usada como bytes UTF-8 exatamente como digitada, sem normalização Unicode.** Um "é" digitado como um caractere ou como "e" mais acento gera bytes diferentes e, portanto, uma chave diferente. Hoje, evite acentos em senhas; a normalização fica para o `v2` ([SECURITY_REVIEW R3](SECURITY_REVIEW.md#riscos-residuais-conhecidos-e-não-corrigidos)).
- **O XChaCha20-Poly1305 não é "key-committing":** em teoria dá para fabricar um payload que abre sob duas chaves diferentes. Isso não afeta este modelo de uso (R4), mas deve ser reavaliado no `v2`.
- **Metadados são visíveis ao servidor:** IP, horário, faixa de tamanho, TTL. Veja o [THREAT_MODEL](THREAT_MODEL.md).

---

## 8. Como a composição será testada

- **Vetores conhecidos:** testes que confirmam que as primitivas (via bibliotecas) se comportam conforme os vetores publicados nas RFCs.
- **Ida e volta:** `Open(Seal(x)) == x` para tamanhos 0, 1, 255, 256, 257 e o máximo.
- **Falhas obrigatórias:** alterar qualquer byte do payload, trocar versão/flags, truncar, usar chave ou senha errada: tudo deve **falhar** e nunca devolver dados.
- **Unicidade:** dois `Seal` do mesmo texto com a mesma chave geram payloads diferentes (nonce novo).
- **Fuzzing:** `go test -fuzz` no decodificador do payload (o código que lê dados não confiáveis).
- **Sem segredo em log:** testes garantem que chaves, senhas e texto claro nunca aparecem em mensagens de erro ou logs.
