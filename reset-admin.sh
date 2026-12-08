#!/usr/bin/env bash
# Redefine a senha do administrador do NetAnalyzer. Execute no servidor, dentro da pasta do projeto.
#
# Uso:
#   ./reset-admin.sh                    pergunta usuário e senha (Enter na senha gera uma)
#   ./reset-admin.sh --generate         gera uma senha sem perguntar nada
#   ./reset-admin.sh --user fulano      define o usuário (padrão: o do .env, ou admin)
#   ./reset-admin.sh --portainer        redefine a senha do Portainer (em vez da do painel)
#   ./reset-admin.sh --yes              não pede confirmação
#
# Painel: remove TODOS os logins e cria um único administrador. Logs, sites e configurações ficam.
# No HML, execute dentro da pasta do ambiente HML (o .env de lá define os containers).

set -euo pipefail

cd "$(dirname "$0")"

info()  { printf '\n\033[1;34m==>\033[0m %s\n' "$*"; }
fail()  { printf '\033[1;31m[erro]\033[0m %s\n' "$*" >&2; exit 1; }

GENERATE=false
PORTAINER=false
ASSUME_YES=false
NEW_USER=""
while [ $# -gt 0 ]; do
  case "$1" in
    --generate) GENERATE=true ;;
    --portainer) PORTAINER=true ;;
    --yes|-y) ASSUME_YES=true ;;
    --user) [ $# -ge 2 ] || fail "--user precisa de um nome."; NEW_USER="$2"; shift ;;
    -h|--help) sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) fail "Opção desconhecida: $1 (use --help)" ;;
  esac
  shift
done

[ -f docker-compose.yml ] || fail "docker-compose.yml não encontrado."
[ -f .env ] || fail ".env não encontrado. Faça o deploy primeiro (./deploy.sh)."

if docker info >/dev/null 2>&1; then DOCKER="docker"; else DOCKER="sudo docker"; fi
$DOCKER compose version >/dev/null 2>&1 || fail "Docker Compose não está disponível."

env_value() {
  local value
  value="$(grep -E "^$1=" .env | tail -n 1 | cut -d= -f2- | tr -d "\"'" || true)"
  printf '%s' "${value:-$2}"
}

# Grava CHAVE=valor no .env sem interpretar o valor (sem sed) e mantendo as permissões
set_env() {
  local tmp
  tmp="$(mktemp)"
  grep -vE "^$1=" .env > "$tmp" || true
  printf '%s=%s\n' "$1" "$2" >> "$tmp"
  cat "$tmp" > .env
  rm -f "$tmp"
}

confirm() {
  $ASSUME_YES && return 0
  [ -t 0 ] || fail "Sem terminal interativo: use --yes."
  local answer
  read -r -p "$1 [s/N] " answer
  case "$answer" in s|S|sim|SIM) return 0 ;; *) fail "Cancelado: nada foi alterado." ;; esac
}

# ---------------------------------------------------------------------------
# Portainer: usa o utilitário oficial, que gera e imprime uma senha nova
# ---------------------------------------------------------------------------
if $PORTAINER; then
  CID="$($DOCKER compose ps -aq portainer | head -n 1)"
  [ -n "$CID" ] || fail "Container do Portainer não encontrado."
  VOLUME="$($DOCKER inspect -f '{{range .Mounts}}{{if eq .Destination "/data"}}{{.Name}}{{end}}{{end}}' "$CID")"
  [ -n "$VOLUME" ] || fail "Volume de dados do Portainer não encontrado."
  confirm "Redefinir a senha do administrador do Portainer?"
  info "Parando o Portainer"
  $DOCKER compose stop portainer
  trap '$DOCKER compose start portainer' EXIT
  info "Gerando senha nova (anote o usuário e a senha mostrados abaixo)"
  $DOCKER run --rm -v "${VOLUME}:/data" portainer/helper-reset-password
  exit 0
fi

# ---------------------------------------------------------------------------
# Painel do NetAnalyzer
# ---------------------------------------------------------------------------
PG_USER="$(env_value POSTGRES_USER fwaudit)"
PG_DB="$(env_value POSTGRES_DB fwaudit)"
DEFAULT_USER="$(env_value NETANALYZER_ADMIN_USER admin)"
NEW_PASS=""

if [ -z "$NEW_USER" ]; then
  NEW_USER="$DEFAULT_USER"
  if [ -t 0 ] && ! $GENERATE; then
    read -r -p "Usuário administrador [${DEFAULT_USER}]: " input_user
    NEW_USER="${input_user:-$DEFAULT_USER}"
  fi
fi
[[ "$NEW_USER" =~ ^[A-Za-z0-9._@-]{3,64}$ ]] || fail "Usuário inválido: use 3 a 64 letras, números, . _ @ ou -."

if [ -t 0 ] && ! $GENERATE; then
  while true; do
    read -r -s -p "Senha nova (mín. 10 caracteres, Enter para gerar uma): " input_pass; echo
    [ -z "$input_pass" ] && break
    if [ "${#input_pass}" -lt 10 ]; then echo "A senha precisa ter pelo menos 10 caracteres."; continue; fi
    case "$input_pass" in
      *[\'\"\$\`\\\ ]*|*'#'*) echo "Evite aspas, espaço, \$, crase, barra invertida e #."; continue ;;
    esac
    read -r -s -p "Repita a senha: " input_again; echo
    [ "$input_pass" = "$input_again" ] || { echo "As senhas não conferem."; continue; }
    NEW_PASS="$input_pass"
    break
  done
fi

GENERATED=false
if [ -z "$NEW_PASS" ]; then
  NEW_PASS="$(LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 20 || true)"
  GENERATED=true
fi

psql_db() { $DOCKER compose exec -T db psql -U "$PG_USER" -d "$PG_DB" -v ON_ERROR_STOP=1 -tAc "$1"; }
psql_db "SELECT 1 FROM users LIMIT 1" >/dev/null || fail "Não consegui acessar o banco. Os containers estão no ar? (docker compose ps)"

BACKENDS="$($DOCKER compose ps -a --services | grep '^backend-' || true)"
[ -n "$BACKENDS" ] || fail "Nenhum backend encontrado."

confirm "Remover todos os logins do painel e criar o administrador '${NEW_USER}'?"

info "Atualizando o .env"
set_env NETANALYZER_ADMIN_USER "$NEW_USER"
set_env NETANALYZER_ADMIN_PASS "$NEW_PASS"
chmod 600 .env
# Variáveis exportadas no shell teriam prioridade sobre o .env
unset NETANALYZER_ADMIN_USER NETANALYZER_ADMIN_PASS

info "Parando os backends e removendo os usuários"
# shellcheck disable=SC2086
$DOCKER compose stop $BACKENDS
psql_db "DELETE FROM users" >/dev/null

info "Recriando os backends"
# shellcheck disable=SC2086
$DOCKER compose up -d --no-deps --force-recreate $BACKENDS

CREATED=false
for _ in $(seq 1 60); do
  if [ "$(psql_db 'SELECT count(*) FROM users' 2>/dev/null || echo 0)" -ge 1 ] 2>/dev/null; then CREATED=true; break; fi
  sleep 2
done

# O proxy precisa reler o endereço dos backends recriados
if [ -n "$($DOCKER compose ps -aq frontend)" ]; then $DOCKER compose restart frontend; fi

$CREATED || fail "O administrador não foi criado em 2 minutos. Veja: $DOCKER compose logs --tail 40 $(echo $BACKENDS)"

info "Pronto"
echo "  Usuário: ${NEW_USER}"
if $GENERATED; then
  echo "  Senha:   ${NEW_PASS}   (também está em .env)"
else
  echo "  Senha:   a que você digitou"
fi
