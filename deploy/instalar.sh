#!/usr/bin/env bash
# Instala o burnbox num servidor Ubuntu com um subdomínio do DuckDNS.
# Uso, dentro do repositório clonado:  sudo ./deploy/instalar.sh
# Pode rodar de novo: atualiza o IP no DuckDNS e mantém o token de criação.
set -euo pipefail

erro() { echo "ERRO: $*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || erro "rode com sudo"
cd "$(dirname "$0")"

if ! docker compose version >/dev/null 2>&1; then
  command -v apt-get >/dev/null || erro "só Ubuntu; em outro sistema, instale o Docker com Compose e rode de novo"
  echo "Instalando o Docker..."
  apt-get update -q
  apt-get install -y -q docker.io docker-compose-v2 curl openssl
fi

# Compilar a imagem não cabe bem em 1 GB de RAM: cria 2 GB de swap.
meminfo=${MEMINFO:-/proc/meminfo}
swapfile=${SWAPFILE:-/swapfile}
fstab=${FSTAB:-/etc/fstab}
memoria=$(awk '/^(MemTotal|SwapTotal):/ {t+=$2} END {print t+0}' "$meminfo")
if [ "$memoria" -lt 2500000 ] && [ ! -e "$swapfile" ]; then
  echo "Pouca memória: criando 2 GB de swap..."
  fallocate -l 2G "$swapfile"
  chmod 600 "$swapfile"
  mkswap "$swapfile" >/dev/null
  swapon "$swapfile"
  echo "$swapfile none swap sw 0 0" >>"$fstab"
fi

read -r -p "Subdomínio do DuckDNS (só o nome, sem .duckdns.org): " sub
[[ "$sub" =~ ^[a-z0-9-]{1,63}$ ]] || erro "use só letras minúsculas, números e hífen"
read -r -s -p "Token do DuckDNS (não aparece na tela): " duck
echo
[[ "$duck" =~ ^[A-Za-z0-9-]+$ ]] || erro "token do DuckDNS em formato inesperado"

# A URL vai pela entrada padrão para o token não aparecer na lista de processos.
resposta=$(printf 'url = "https://www.duckdns.org/update?domains=%s&token=%s&ip="\n' "$sub" "$duck" |
  curl -fsS -K -) || erro "não consegui falar com o DuckDNS"
[ "$resposta" = OK ] || erro "o DuckDNS recusou: confira o subdomínio e o token"

token=""
[ -f .env ] && token=$(sed -n 's/^BURNBOX_API_TOKEN=//p' .env)
[ -n "$token" ] || token=$(openssl rand -hex 32)
(umask 077; printf 'BURNBOX_DOMAIN=%s.duckdns.org\nBURNBOX_API_TOKEN=%s\n' "$sub" "$token" >.env)
chmod 600 .env

docker compose up -d --build

url="https://$sub.duckdns.org"
echo "Esperando o certificado..."
for _ in $(seq 30); do
  if curl -fsS --max-time 5 "$url/healthz" >/dev/null 2>&1; then
    echo "No ar: $url"
    echo "Token para criar segredos: veja com  sudo cat $PWD/.env"
    exit 0
  fi
  sleep 5
done
erro "$url ainda não responde. Confira se as portas 80 e 443 estão liberadas no painel do provedor e veja: sudo docker compose -f $PWD/compose.yaml logs caddy"
