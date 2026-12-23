# Glossário

Termos técnicos usados no projeto, em ordem alfabética, explicados de forma direta.

**AAD (Additional Authenticated Data).** Dados que não são cifrados, mas **são autenticados** junto do texto cifrado. Se alguém mudar esses dados, a decifragem falha. Aqui: o rótulo `"burnbox/v1"` e as flags (v1), ou o cabeçalho com o id da chave do destinatário (v2).

**AEAD (Authenticated Encryption with Associated Data).** Tipo de cifra que esconde o conteúdo **e** detecta adulteração. Exemplos: XChaCha20-Poly1305, AES-GCM.

**Argon2id.** Função para derivar uma chave a partir de uma senha, desenhada para ser lenta e usar muita memória, o que encarece ataques de força bruta. Vencedora da competição de hashing de senhas (2015) e padronizada na RFC 9106.

**Base64url.** Forma de escrever bytes como texto usando só letras, números, `-` e `_` (seguro em URLs). Sem o `=` de padding no burnbox.

**Bearer token.** Texto secreto enviado no cabeçalho `Authorization: Bearer ...` que prova autorização.

**Canal lateral (side channel).** Vazamento de informação por algo além do resultado direto, como o tempo de resposta ou o consumo de memória.

**Cadeia de suprimentos (supply chain).** Todas as dependências, ferramentas e etapas de build entre o código-fonte e o binário que você executa. Um ataque aí compromete o software sem tocar no seu código.

**Comparação em tempo constante.** Comparar segredos sem que o tempo dependa de quantos bytes coincidem (`crypto/subtle`). Evita descobrir um token byte a byte medindo tempo.

**CSPRNG.** Gerador de números aleatórios criptograficamente seguro. No Go: `crypto/rand`.

**CSP (Content Security Policy).** Cabeçalho que diz ao navegador quais origens de scripts/recursos são permitidas. Reduz o dano de injeção de código.

**Domain separation (separação de domínio).** Usar rótulos diferentes ao derivar chaves para cada finalidade, de modo que uma chave nunca possa ser reaproveitada em outro contexto por engano.

**ECDH / X25519.** Troca de chaves por curvas elípticas. Duas partes chegam ao mesmo segredo compartilhado trocando apenas chaves públicas. X25519 é a curva moderna e rápida. Quebrável por computador quântico (Shor).

**Fragmento (da URL).** Tudo depois do `#`. O navegador/cliente não o envia ao servidor.

**Fuzzing.** Testar um programa com entradas aleatórias e malformadas em massa para achar travamentos e falhas. No Go: `go test -fuzz`.

**Grover (algoritmo).** Algoritmo quântico que acelera busca por força bruta de forma quadrática. Reduz uma chave de 256 bits a cerca de 128 bits de segurança efetiva, o que ainda é seguro.

**HPKE (Hybrid Public Key Encryption).** Padrão (RFC 9180) para cifrar para uma chave pública, combinando um KEM, uma derivação de chaves e uma AEAD. É a base do modo destinatário.

**HKDF.** Função (RFC 5869) que, a partir de um segredo, produz chaves novas e independentes para finalidades distintas.

**Híbrido (criptografia).** Combinar um algoritmo clássico e um pós-quântico, de modo que a chave final continue segura se **apenas um** deles for quebrado.

**KEM (Key Encapsulation Mechanism).** Mecanismo em que alguém, com a chave pública do destinatário, gera um segredo compartilhado e o "encapsula" em um texto que só o dono da chave privada abre.

**ML-DSA (FIPS 204).** Assinatura digital pós-quântica, baseada em reticulados. Antigo nome: CRYSTALS-Dilithium. O burnbox não a usa.

**ML-KEM (FIPS 203).** KEM pós-quântico, baseado em reticulados, padronizado pelo NIST em 2024. Antigo nome: CRYSTALS-Kyber. O modo destinatário usa o ML-KEM-768, junto com o X25519.

**Nonce.** Valor usado uma única vez por chave em uma cifra. Repetir um nonce com a mesma chave pode destruir a segurança de algumas cifras. XChaCha20 usa nonce de 24 bytes, grande o bastante para ser aleatório.

**NIST.** Instituto americano de padrões; define padrões criptográficos adotados mundialmente.

**Oráculo.** Comportamento do sistema que revela informação a quem pergunta (ex.: respostas diferentes para "não existe" e "já usado" confirmariam que um id foi válido).

**Padding.** Preencher dados até um tamanho padrão para esconder o tamanho original.

**Poly1305.** Algoritmo de autenticação (MAC) usado junto do ChaCha20 para produzir a tag que detecta adulteração.

**PQC (criptografia pós-quântica).** Algoritmos executados em computadores comuns, desenhados para resistir a computadores quânticos.

**QKD (distribuição quântica de chaves).** Troca de chaves usando propriedades físicas de fótons. Exige hardware dedicado; **não** é o que o burnbox faz.

**Rate limiting (limite de taxa).** Restringir quantas requisições um cliente pode fazer por minuto.

**RFC.** Documentos que definem padrões da internet (ex.: RFC 9106 Argon2, RFC 9457 erros de API, RFC 5869 HKDF).

**RFC 9457 (Problem Details).** Formato padrão de mensagens de erro em JSON para APIs HTTP.

**Salt.** Valor aleatório, não secreto, misturado à derivação de chave para que a mesma senha produza chaves diferentes.

**SBOM.** Lista de todos os componentes de software de um build; ajuda a descobrir se uma dependência vulnerável está presente.

**Shor (algoritmo).** Algoritmo quântico que quebra RSA, Diffie-Hellman e curvas elípticas. É a razão da migração para PQC.

**SQLite.** Banco de dados SQL contido em um único arquivo, sem servidor separado.

**STRIDE.** Método para pensar em ameaças: falsificação, adulteração, repúdio, vazamento de informação, negação de serviço e elevação de privilégio.

**TLS 1.3.** Protocolo que protege a conexão HTTPS. O Go ≥ 1.24 negocia por padrão a troca híbrida X25519MLKEM768.

**TTL (time to live).** Tempo de vida; após ele o segredo expira e é apagado.

**Zero-knowledge (nesta documentação).** O servidor não tem como conhecer o conteúdo, pois não possui a chave. (Não confundir com "provas de conhecimento zero", um tópico criptográfico diferente.)
