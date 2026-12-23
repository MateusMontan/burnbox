# Política de segurança

## Status do projeto

O burnbox é um **MVP pré-1.0 que não passou por auditoria externa** (só por uma [revisão do próprio autor](docs/SECURITY_REVIEW.md), que cobre apenas o MVP). Não use para proteger segredos reais até existir uma release que declare o contrário explicitamente.

## Como reportar uma vulnerabilidade

**Não abra uma issue pública.** Use o canal privado:

1. No GitHub, vá em **Security → Report a vulnerability** (Private vulnerability reporting) deste repositório.
2. Se isso não funcionar, abra uma issue pública **sem detalhes técnicos** pedindo um contato privado (por exemplo: "tenho um relato de segurança"), e o mantenedor responderá com um canal.

Inclua, se possível: versão ou commit, descrição do problema, passos para reproduzir e impacto estimado. Sugestão de correção é bem-vinda, mas opcional.

## O que esperar

| Etapa | Meta |
|---|---|
| Confirmação de recebimento | em até 3 dias |
| Avaliação inicial e gravidade | em até 7 dias |
| Correção ou plano de mitigação | em até 90 dias, conforme a gravidade |
| Divulgação coordenada | após a correção, creditando quem reportou (se desejar) |

## Escopo

**Dentro do escopo:** falhas na criptografia ou na sua composição, vazamento de segredos/chaves/senhas, bypass do uso único, condições de corrida no consumo, falhas de validação da API, injeção, vazamento de informação em respostas, logs ou erros, problemas na cadeia de suprimentos (build, dependências).

**Fora do escopo:** ataques que exigem dispositivo já comprometido, engenharia social, negação de serviço volumétrica, problemas de configuração de instalações de terceiros, achados puramente teóricos sem impacto demonstrável (ainda assim agradecemos o aviso).

Veja também o [modelo de ameaças](docs/THREAT_MODEL.md), que lista o que já é limitação conhecida.

## Versões suportadas

Apenas a release mais recente recebe correções de segurança; versões anteriores não são mantidas. Se isso mudar, esta seção será atualizada.

## Boa-fé

Pesquisa feita de boa-fé, sem acessar dados de terceiros, sem degradar serviços de outras pessoas e seguindo esta política, não será alvo de ação legal por parte dos mantenedores.
