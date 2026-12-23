# Implantação com HTTPS

Este guia coloca o burnbox num servidor Linux, com certificado público automático. O [Caddy](https://caddyserver.com) recebe a internet, cuida do TLS e repassa ao `burnboxd`, que não fica exposto.

```
internet ── 443 (TLS 1.3) ──> Caddy ── rede interna ──> burnboxd ──> SQLite (volume)
```

## O que você precisa

| Item | Observação |
|---|---|
| Servidor Linux com endereço IPv4 público | Qualquer VPS. O banco precisa de disco que sobreviva a reinícios; hospedagens sem disco persistente não servem |
| Domínio ou subdomínio | Crie um registro **A** apontando para o servidor. Não crie **AAAA** (IPv6) sem antes habilitar IPv6 no Docker: os visitantes IPv6 podem aparecer com um só IP e dividir o mesmo limite de requisições |
| Portas 80 e 443 abertas | A 80 é usada para emitir o certificado e redirecionar para HTTPS |
| Docker com o plugin Compose | [Instruções oficiais](https://docs.docker.com/engine/install/) |

## Passo a passo

No servidor:

```bash
git clone https://github.com/MateusMontan/burnbox.git
cd burnbox/deploy
cp env.example .env
chmod 600 .env
```

Gere o token de criação:

```bash
openssl rand -base64 32
```

Edite o `.env` com o seu domínio e o token, e suba:

```bash
docker compose up -d --build
```

## Conferir

```bash
curl https://SEU-DOMINIO/healthz
docker compose logs caddy
```

Se o certificado não sair, o log do Caddy diz o motivo; os mais comuns são o DNS ainda não apontar para o servidor e a porta 80 bloqueada. Depois, na sua máquina (PowerShell):

```powershell
$env:BURNBOX_API_TOKEN = "o-token-do-.env"
"teste" | .\burnbox.exe create --server https://SEU-DOMINIO --trim
```

Abra o link num celular. A página deve mostrar o botão **Abrir segredo** e, ao abrir de novo o mesmo link já lido, "Este segredo não está mais disponível".

## Caminho gratuito: DuckDNS e instalador

Para um servidor Ubuntu novo, o [instalador](../deploy/instalar.sh) faz o passo a passo acima. Antes, **você** precisa de três coisas (os nomes dos menus podem mudar):

1. **Um servidor.** Exemplo: uma instância Ubuntu no nível gratuito (*Always Free*) da [Oracle Cloud](https://www.oracle.com/cloud/free/). O cadastro costuma pedir cartão para verificação. Ao criar a instância, guarde a chave SSH e anote o IP público. Confira as regras atuais do plano: instâncias gratuitas ociosas podem ser recolhidas.
2. **Portas liberadas.** No painel do provedor (na Oracle, *Security List* da rede), libere a entrada TCP nas portas 80 e 443.
3. **Um subdomínio.** Entre no [DuckDNS](https://www.duckdns.org), crie o nome e copie o seu token. Não o envie a ninguém.

Depois, conectado ao servidor por SSH:

```bash
git clone https://github.com/MateusMontan/burnbox.git
sudo ./burnbox/deploy/instalar.sh
```

Ele instala o Docker se faltar, aponta o subdomínio para o servidor, gera o token de criação, sobe a pilha e espera o certificado. Se o IP do servidor mudar, rode de novo.

### Na Google Cloud

A máquina `e2-micro` faz parte do nível gratuito, com condições que mudam: confira a [página oficial](https://docs.cloud.google.com/free/docs/free-cloud-features) antes. Ao criar a instância:

| Campo | Escolha |
|---|---|
| Região | `us-west1`, `us-central1` ou `us-east1` |
| Tipo de máquina | `e2-micro` |
| Sistema | **Ubuntu LTS** (o padrão é Debian, que o instalador não cobre) |
| Disco | **Disco permanente padrão** (*standard*), até 30 GB |
| Firewall | Marque permitir tráfego HTTP e HTTPS |

O endereço IPv4 externo pode ser cobrado, e o tráfego de saída gratuito é limitado. Crie um alerta de orçamento em Faturamento. Ao fim do período de teste os recursos param, a menos que você ative a conta paga, que passa a cobrar o que exceder o nível gratuito. O instalador cria swap porque a máquina tem 1 GB de RAM.

## Segurança do servidor

- **Token:** sem ele qualquer pessoa na internet poderia criar segredos. O compose se recusa a subir sem um.
- **IP do cliente:** o limite por IP só confia no `X-Forwarded-For` vindo do Caddy (`172.30.0.2`). Se `172.30.0.0/24` já estiver em uso, mude a faixa **e** o `BURNBOX_TRUSTED_PROXIES` juntos. Se puser outro proxy ou CDN na frente, o limite passa a enxergar o IP dele até você configurar os dois.
- **CDN e proxies que leem o tráfego:** evite. Na página web, quem controla o caminho pode alterar o código entregue ([THREAT_MODEL](THREAT_MODEL.md), T25).
- **Logs:** não ligue o log de acesso do Caddy. As URLs contêm os ids, e quem tem um id pode gastar a leitura.
- **Firewall:** portas publicadas pelo Docker costumam passar por cima do `ufw`. Se usar o firewall do provedor, libere só 22, 80 e 443.
- **Sistema:** mantenha o servidor atualizado e o SSH só com chave.

## Backup: não faça do banco

O volume `dados` guarda apenas segredos cifrados e temporários. Uma cópia dele manteria segredos já lidos, e restaurá-la os **traria de volta**, quebrando o uso único. Se o servidor se perder, envie novos segredos.

## Atualizar e parar

```bash
git pull
docker compose build --pull
docker compose pull caddy
docker compose up -d
```

`docker compose down` para tudo e mantém os dados. `docker compose down -v` **apaga** os volumes, incluindo segredos ainda não lidos.

## Testar na sua máquina antes

Com `BURNBOX_DOMAIN=localhost`, o Caddy usa um certificado próprio, que o navegador vai recusar com um aviso. Serve para conferir se a pilha sobe; não substitui o teste com domínio real.

Os demais ajustes (`BURNBOX_MAX_TTL`, `BURNBOX_RATE_PER_MIN`, `BURNBOX_WEB` etc.) entram em `environment` no `compose.yaml`.
