#!/usr/bin/env bash
# Deploy do NetAnalyzer em Ubuntu Server (Docker Compose).
#
# Uso, dentro da pasta do projeto:
#   ./deploy.sh            instala o que faltar, cria o .env e sobe os containers
#   ./deploy.sh --update   faz git pull antes de reconstruir e subir
#   ./deploy.sh hml        instala o ambiente de HOMOLOGAÇÃO (branch hml, portas 8443/5614/5615)
#   ./deploy.sh hml --update
#
# PRD = branch main, pasta padrão (~/NetAnalyzer-Agy). HML = outro clone (ex.: ~/NetAnalyzer-Agy-hml) na branch hml,
# com containers, volumes e portas próprios: os dois ambientes podem rodar no mesmo servidor.
#
# Pode ser executado quantas vezes for preciso: não recria o .env nem apaga dados.

set -euo pipefail

cd "$(dirname "$0")"

UPDATE=false
ENVIRONMENT=prd
for arg in "$@"; do
  case "$arg" in
    --update) UPDATE=true ;;
    hml|--hml) ENVIRONMENT=hml ;;
    prd|--prd) ENVIRONMENT=prd ;;
    -h|--help)
      sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      echo "Opção desconhecida: $arg (use --help)" >&2
      exit 1
      ;;
  esac
done

if [ "$ENVIRONMENT" = "hml" ]; then
  EXPECTED_BRANCH=hml; DEF_HTTPS=8443; DEF_SW_UDP=5614; DEF_FG_UDP=5615
  CONTAINER_PREFIX=netanalyzer-hml; ENV_LABEL="HML (homologação)"
else
  EXPECTED_BRANCH=main; DEF_HTTPS=443; DEF_SW_UDP=5514; DEF_FG_UDP=5515
  CONTAINER_PREFIX=netanalyzer; ENV_LABEL="PRD (produção)"
fi

info()  { printf '\n\033[1;34m==>\033[0m %s\n' "$*"; }
warn()  { printf '\033[1;33m[aviso]\033[0m %s\n' "$*"; }
fail()  { printf '\033[1;31m[erro]\033[0m %s\n' "$*" >&2; exit 1; }

[ -f docker-compose.yml ] || fail "docker-compose.yml não encontrado. Execute o script dentro da pasta do projeto."

if [ "$(id -u)" -eq 0 ]; then
  SUDO=""
else
  command -v sudo >/dev/null 2>&1 || fail "Este script precisa de sudo (ou execute como root)."
  SUDO="sudo"
fi

# ---------------------------------------------------------------------------
# 1. Docker
# ---------------------------------------------------------------------------
if ! command -v docker >/dev/null 2>&1; then
  info "Instalando o Docker Engine"
  if [ -r /etc/os-release ]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    [ "${ID:-}" = "ubuntu" ] || warn "Sistema detectado: ${PRETTY_NAME:-desconhecido}. O script foi feito para Ubuntu."
  fi
  $SUDO apt-get update -y
  $SUDO apt-get install -y ca-certificates curl gnupg
  $SUDO install -m 0755 -d /etc/apt/keyrings
  curl -fsSL https://download.docker.com/linux/ubuntu/gpg | $SUDO gpg --dearmor --yes -o /etc/apt/keyrings/docker.gpg
  $SUDO chmod a+r /etc/apt/keyrings/docker.gpg
  echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/ubuntu ${VERSION_CODENAME} stable" \
    | $SUDO tee /etc/apt/sources.list.d/docker.list >/dev/null
  $SUDO apt-get update -y
  $SUDO apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
  $SUDO systemctl enable --now docker
  if [ -n "$SUDO" ]; then
    $SUDO usermod -aG docker "$USER" || true
    warn "Usuário $USER adicionado ao grupo docker (vale a partir do próximo login)."
  fi
else
  info "Docker já instalado: $(docker --version)"
fi

# Usa sudo para o docker enquanto o usuário ainda não tem acesso ao socket
if docker info >/dev/null 2>&1; then
  DOCKER="docker"
else
  DOCKER="$SUDO docker"
  $DOCKER info >/dev/null 2>&1 || fail "O serviço do Docker não está respondendo (tente: sudo systemctl start docker)."
fi

$DOCKER compose version >/dev/null 2>&1 || fail "Plugin 'docker compose' ausente. Instale o pacote docker-compose-plugin."

# ---------------------------------------------------------------------------
# 2. Código
# ---------------------------------------------------------------------------
CURRENT_BRANCH="$(git rev-parse --abbrev-ref HEAD 2>/dev/null || true)"
if [ -n "$CURRENT_BRANCH" ] && [ "$CURRENT_BRANCH" != "$EXPECTED_BRANCH" ]; then
  warn "Ambiente ${ENV_LABEL} espera a branch '${EXPECTED_BRANCH}', mas esta pasta está em '${CURRENT_BRANCH}'."
  fail "Faça 'git checkout ${EXPECTED_BRANCH}' (ou use a pasta correta do ambiente) e execute de novo."
fi

if $UPDATE; then
  info "Atualizando o código (git pull)"
  git pull --ff-only
fi

# ---------------------------------------------------------------------------
# 3. Arquivo .env
# ---------------------------------------------------------------------------
random_secret() {
  # Apenas letras e números: a senha do banco entra em uma URL de conexão
  LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c "$1" || true
}

CREATED_ENV=false
if [ ! -f .env ]; then
  info "Criando o arquivo .env"
  ADMIN_USER_DEFAULT="admin"
  ADMIN_USER="$ADMIN_USER_DEFAULT"
  ADMIN_PASS=""

  if [ -t 0 ]; then
    read -r -p "Usuário administrador [${ADMIN_USER_DEFAULT}]: " input_user
    ADMIN_USER="${input_user:-$ADMIN_USER_DEFAULT}"
    while true; do
      read -r -s -p "Senha do administrador (mín. 10 caracteres, Enter para gerar uma): " input_pass
      echo
      if [ -z "$input_pass" ]; then
        break
      fi
      if [ "${#input_pass}" -lt 10 ]; then
        warn "A senha precisa ter pelo menos 10 caracteres."
        continue
      fi
      case "$input_pass" in
        *[\'\"\$\`\\\ ]*|*'#'*)
          warn "Evite aspas, espaço, \$, crase, barra invertida e # (o .env não os aceita sem escape)."
          continue
          ;;
      esac
      ADMIN_PASS="$input_pass"
      break
    done
  fi

  GENERATED_PASS=false
  if [ -z "$ADMIN_PASS" ]; then
    ADMIN_PASS="$(random_secret 20)"
    GENERATED_PASS=true
  fi

  TZ_VALUE="$(cat /etc/timezone 2>/dev/null || true)"
  [ -n "$TZ_VALUE" ] && [ "$TZ_VALUE" != "Etc/UTC" ] || TZ_VALUE="America/Sao_Paulo"

  umask 077
  cat > .env <<EOF
# Gerado por deploy.sh em $(date '+%Y-%m-%d %H:%M'). Não versione este arquivo.
POSTGRES_USER=fwaudit
POSTGRES_DB=fwaudit
POSTGRES_PASSWORD=$(random_secret 32)

# Usado apenas na primeira subida, para criar o administrador inicial.
NETANALYZER_ADMIN_USER=${ADMIN_USER}
NETANALYZER_ADMIN_PASS=${ADMIN_PASS}

TZ=${TZ_VALUE}
FRONTEND_HTTPS_PORT=${DEF_HTTPS}
SONICWALL_UDP_PORT=${DEF_SW_UDP}
FORTIGATE_UDP_PORT=${DEF_FG_UDP}

# Ambiente: isola containers, volumes e rede (HML e PRD podem coexistir no mesmo servidor).
NETANALYZER_ENV=${ENVIRONMENT}
CONTAINER_PREFIX=${CONTAINER_PREFIX}
$( [ "$ENVIRONMENT" = "hml" ] && echo "COMPOSE_PROJECT_NAME=netanalyzer-hml" )

# Chave opcional do Gemini para a aba "Análise com IA" (também configurável pela interface).
GEMINI_API_KEY=

# Janela recente em memória por firewall e teto opcional de linhas no banco (0 = sem teto).
SYSLOG_MEMORY_WINDOW=50000
SYSLOG_MAX_ROWS_PER_SITE=0
EOF
  chmod 600 .env
  CREATED_ENV=true
else
  info "Arquivo .env já existe: mantido como está"
fi

# Lê as portas efetivas do .env (sem executar o arquivo)
env_value() {
  local value
  value="$(grep -E "^$1=" .env 2>/dev/null | tail -n 1 | cut -d= -f2- | tr -d '"' || true)"
  printf '%s' "${value:-$2}"
}
# HTTPS: o painel é servido em HTTPS (certificado local gerado no primeiro start) e a porta HTTP só redireciona.
# Em instalações antigas, acrescenta as variáveis novas ao .env sem mexer no resto.
ensure_env() {
  if ! grep -qE "^$1=" .env; then
    printf '%s=%s\n' "$1" "$2" >> .env
    info "Acrescentado ao .env: $1"
  fi
}
SERVER_IPS="$(hostname -I 2>/dev/null | tr ' ' '\n' | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | paste -sd, - || true)"
SERVER_HOSTNAME="$(hostname -f 2>/dev/null || hostname 2>/dev/null || true)"
ensure_env FRONTEND_HTTPS_PORT "${DEF_HTTPS}"
ensure_env TLS_IPS "${SERVER_IPS}"
# IP público (EC2/nuvem não mostra o IP público nas interfaces): PUBLIC_IP=... força um valor
detect_public_ip() {
  if [ -n "${PUBLIC_IP:-}" ]; then printf '%s' "$PUBLIC_IP"; return; fi
  command -v curl >/dev/null 2>&1 || return 0
  local tok ip
  tok="$(curl -fsS -m 2 -X PUT http://169.254.169.254/latest/api/token -H 'X-aws-ec2-metadata-token-ttl-seconds: 60' 2>/dev/null || true)"
  ip="$(curl -fsS -m 2 ${tok:+-H "X-aws-ec2-metadata-token: $tok"} http://169.254.169.254/latest/meta-data/public-ipv4 2>/dev/null || true)"
  [ -z "$ip" ] && ip="$(curl -fsS -m 2 -H 'Metadata-Flavor: Google' http://169.254.169.254/computeMetadata/v1/instance/network-interfaces/0/access-configs/0/external-ip 2>/dev/null || true)"
  [ -z "$ip" ] && ip="$(curl -fsS -m 2 -H 'Metadata: true' 'http://169.254.169.254/metadata/instance/network/interface/0/ipv4/ipAddress/0/publicIpAddress?api-version=2021-02-01&format=text' 2>/dev/null || true)"
  printf '%s' "$ip" | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' || true
}
PUBLIC_IP_FOUND="$(detect_public_ip)"
if [ -n "$PUBLIC_IP_FOUND" ]; then
  CUR_TLS_IPS="$(grep -E '^TLS_IPS=' .env | head -1 | cut -d= -f2-)"
  case ",$CUR_TLS_IPS," in
    *",$PUBLIC_IP_FOUND,"*) ;;
    *)
      NEW_TLS_IPS="${CUR_TLS_IPS:+$CUR_TLS_IPS,}$PUBLIC_IP_FOUND"
      sed -i.bak "s/^TLS_IPS=.*/TLS_IPS=${NEW_TLS_IPS}/" .env && rm -f .env.bak
      info "IP público ${PUBLIC_IP_FOUND} incluído no certificado HTTPS (TLS_IPS)"
      ;;
  esac
fi
ensure_env TLS_HOSTNAMES "${SERVER_HOSTNAME}"
# Portainer (monitoramento dos containers): acessível de qualquer IP, usuário e senha gerados na instalação
ensure_env PORTAINER_BIND "0.0.0.0"
ensure_env PORTAINER_HTTPS_PORT "9443"
ensure_env PORTAINER_ADMIN_USER "admin"
ensure_env PORTAINER_ADMIN_PASS "$(random_secret 20)"

# ---------------------------------------------------------------------------
# Dimensionamento do PostgreSQL pela memória do servidor
# Só preenche o que ainda não existe no .env: valores definidos à mão são respeitados.
# ---------------------------------------------------------------------------
# pg-tune:start
# Memória utilizável em MB: a menor entre a do sistema e o limite do container/LXC (cgroup).
detect_ram_mb() {
  local total_kb limit
  total_kb="$(awk '/^MemTotal:/ {print $2}' /proc/meminfo 2>/dev/null || true)"
  [ -n "$total_kb" ] || return 1
  local mb=$(( total_kb / 1024 ))
  for f in /sys/fs/cgroup/memory.max /sys/fs/cgroup/memory/memory.limit_in_bytes; do
    if [ -r "$f" ]; then
      limit="$(cat "$f" 2>/dev/null || true)"
      case "$limit" in
        ''|*[!0-9]*) ;; # "max" ou vazio: sem limite
        *)
          local limit_mb=$(( limit / 1048576 ))
          if [ "$limit_mb" -gt 0 ] && [ "$limit_mb" -lt "$mb" ]; then mb="$limit_mb"; fi
          ;;
      esac
    fi
  done
  printf '%s' "$mb"
}

# $1 = RAM em MB. Imprime: shared_buffers effective_cache_size work_mem maintenance_work_mem
compute_pg_tuning() {
  local ram="$1" shared effective work maint
  shared=$(( ram / 4 ))
  [ "$shared" -lt 128 ] && shared=128
  [ "$shared" -gt 8192 ] && shared=8192
  shared=$(( shared / 64 * 64 ))
  [ "$shared" -lt 128 ] && shared=128
  effective=$(( ram * 60 / 100 ))
  [ "$effective" -lt 512 ] && effective=512
  if   [ "$ram" -lt 4096 ];  then work=16
  elif [ "$ram" -lt 8192 ];  then work=24
  elif [ "$ram" -lt 16384 ]; then work=32
  else work=48
  fi
  maint=$(( ram / 20 ))
  [ "$maint" -lt 128 ] && maint=128
  [ "$maint" -gt 1024 ] && maint=1024
  printf '%sMB %sMB %sMB %sMB' "$shared" "$effective" "$work" "$maint"
}
# pg-tune:end

if RAM_MB="$(detect_ram_mb)" && [ -n "$RAM_MB" ] && [ "$RAM_MB" -ge 512 ]; then
  read -r PG_SHARED PG_EFFECTIVE PG_WORK PG_MAINT <<<"$(compute_pg_tuning "$RAM_MB")"
  info "Memória detectada: ${RAM_MB} MB → PostgreSQL: shared_buffers=${PG_SHARED}, effective_cache_size=${PG_EFFECTIVE} (só preenche o que faltar no .env)"
  ensure_env PG_SHARED_BUFFERS "$PG_SHARED"
  ensure_env PG_EFFECTIVE_CACHE_SIZE "$PG_EFFECTIVE"
  ensure_env PG_WORK_MEM "$PG_WORK"
  ensure_env PG_MAINTENANCE_WORK_MEM "$PG_MAINT"
else
  warn "Não foi possível detectar a memória do servidor: PostgreSQL com os valores padrão do docker-compose.yml."
fi

# Consultas paralelas: metade dos núcleos por consulta (mínimo 1). Em máquinas pequenas, muitos workers disputam a CPU e a lentidão vira erro 500.
CPU_CORES="$(nproc 2>/dev/null || echo 1)"
PG_PARALLEL=$(( CPU_CORES / 2 ))
[ "$PG_PARALLEL" -lt 1 ] && PG_PARALLEL=1
ensure_env PG_PARALLEL_WORKERS "$PG_PARALLEL"


FRONTEND_HTTPS_PORT="$(env_value FRONTEND_HTTPS_PORT "${DEF_HTTPS}")"
SONICWALL_UDP_PORT="$(env_value SONICWALL_UDP_PORT "${DEF_SW_UDP}")"
FORTIGATE_UDP_PORT="$(env_value FORTIGATE_UDP_PORT "${DEF_FG_UDP}")"
CONTAINER_PREFIX="$(env_value CONTAINER_PREFIX "${CONTAINER_PREFIX}")"
PG_USER_EFFECTIVE="$(env_value POSTGRES_USER "fwaudit")"
PG_DB_EFFECTIVE="$(env_value POSTGRES_DB "fwaudit")"
PORTAINER_HTTPS_PORT="$(env_value PORTAINER_HTTPS_PORT "9443")"
PORTAINER_ADMIN_USER="$(env_value PORTAINER_ADMIN_USER "admin")"
PORTAINER_ADMIN_PASS="$(env_value PORTAINER_ADMIN_PASS "")"

# ---------------------------------------------------------------------------
# 4. Firewall do Ubuntu (somente se o UFW estiver ativo)
# ---------------------------------------------------------------------------
if command -v ufw >/dev/null 2>&1 && $SUDO ufw status 2>/dev/null | grep -q "Status: active"; then
  info "Liberando portas no UFW"
  $SUDO ufw allow "${FRONTEND_HTTPS_PORT}/tcp" comment "NetAnalyzer ${ENVIRONMENT} Web UI HTTPS" >/dev/null
  $SUDO ufw allow "${SONICWALL_UDP_PORT}/udp" comment "NetAnalyzer ${ENVIRONMENT} SonicWall Syslog" >/dev/null
  $SUDO ufw allow "${FORTIGATE_UDP_PORT}/udp" comment "NetAnalyzer ${ENVIRONMENT} FortiGate Syslog" >/dev/null
  $SUDO ufw allow "${PORTAINER_HTTPS_PORT}/tcp" comment "NetAnalyzer ${ENVIRONMENT} Portainer" >/dev/null
  echo "Portas liberadas: ${PORTAINER_HTTPS_PORT}/tcp (Portainer), ${FRONTEND_HTTPS_PORT}/tcp, ${SONICWALL_UDP_PORT}/udp, ${FORTIGATE_UDP_PORT}/udp"
else
  info "UFW inativo ou ausente: nenhuma regra de firewall alterada"
fi

# Porta HTTPS livre? (se o nosso frontend já está no ar, é ele quem a usa: tudo bem)
if [ -z "$($DOCKER compose ps -q frontend 2>/dev/null || true)" ] && command -v ss >/dev/null 2>&1; then
  if ss -ltnH "sport = :${FRONTEND_HTTPS_PORT}" 2>/dev/null | grep -q .; then
    warn "A porta ${FRONTEND_HTTPS_PORT}/tcp já está em uso neste servidor (outro serviço web?)."
    fail "Libere a porta ou defina outra em FRONTEND_HTTPS_PORT no .env (ex.: 8443) e execute ./deploy.sh de novo."
  fi
fi

# ---------------------------------------------------------------------------
# 5. Build e subida
# ---------------------------------------------------------------------------
info "Construindo as imagens e subindo os containers (pode levar alguns minutos)"
$DOCKER compose up -d --build

info "Aguardando os serviços ficarem saudáveis"
SERVICES="db backend-sonicwall backend-fortigate backend-aws frontend"
DEADLINE=$(( $(date +%s) + 240 ))
ALL_HEALTHY=false
while [ "$(date +%s)" -lt "$DEADLINE" ]; do
  ALL_HEALTHY=true
  for svc in $SERVICES; do
    cid="$($DOCKER compose ps -q "$svc" 2>/dev/null || true)"
    status="ausente"
    if [ -n "$cid" ]; then
      status="$($DOCKER inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$cid" 2>/dev/null || echo "desconhecido")"
    fi
    if [ "$status" != "healthy" ]; then
      ALL_HEALTHY=false
    fi
  done
  $ALL_HEALTHY && break
  sleep 5
done

$DOCKER compose ps

if ! $ALL_HEALTHY; then
  warn "Nem todos os serviços ficaram saudáveis em 4 minutos. Últimas linhas de log:"
  $DOCKER compose logs --tail 40 backend-sonicwall backend-fortigate backend-aws frontend || true
  fail "Deploy incompleto. Corrija o problema acima e execute ./deploy.sh novamente."
fi

# Portainer: cria o administrador com o usuário/senha do .env (só funciona na primeira vez)
PORTAINER_NOTE=""
if [ -n "$PORTAINER_ADMIN_PASS" ] && command -v curl >/dev/null 2>&1; then
  PORTAINER_CODE=""
  for _ in $(seq 1 20); do
    # Versões novas do Portainer exigem o setup token, impresso nos logs do container (cabeçalho X-Setup-Token)
    PORTAINER_TOKEN="$($DOCKER compose logs portainer 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep -o 'setup_token=[0-9a-f]*' | tail -n 1 | cut -d= -f2 || true)"
    PORTAINER_CODE="$(curl -sk -o /dev/null -w '%{http_code}' -X POST "https://127.0.0.1:${PORTAINER_HTTPS_PORT}/api/users/admin/init" \
      -H 'Content-Type: application/json' -H "X-Setup-Token: ${PORTAINER_TOKEN}" \
      -d "{\"Username\":\"${PORTAINER_ADMIN_USER}\",\"Password\":\"${PORTAINER_ADMIN_PASS}\"}" 2>/dev/null || true)"
    case "$PORTAINER_CODE" in 200|204|303|409) break ;; esac
    sleep 3
  done
  case "$PORTAINER_CODE" in
    200|204) PORTAINER_NOTE="criado agora" ;;
    303|409) PORTAINER_NOTE="administrador já existia: use a senha definida antes (a do .env pode não valer se foi trocada)" ;;
    *) PORTAINER_NOTE="não consegui criar o administrador automaticamente: crie-o na tela inicial (token: ${DOCKER} compose logs portainer | grep setup_token)" ;;
  esac
fi

# ---------------------------------------------------------------------------
# 6. Resumo
# ---------------------------------------------------------------------------
SERVER_IP="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
SERVER_IP="${PUBLIC_IP_FOUND:-${SERVER_IP:-IP_DO_SERVIDOR}}"

info "NetAnalyzer no ar — ambiente ${ENV_LABEL}"
CA_FINGERPRINT="$($DOCKER compose exec -T frontend openssl x509 -in /etc/nginx/certs/ca.crt -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2 || true)"
if [ "$FRONTEND_HTTPS_PORT" = "443" ]; then PANEL_URL="https://${SERVER_IP}"; else PANEL_URL="https://${SERVER_IP}:${FRONTEND_HTTPS_PORT}"; fi
echo "  Painel (HTTPS):    ${PANEL_URL}   (não há porta HTTP)"
echo "  Certificado:       gerado localmente. Para o navegador deixar de avisar, importe a CA UMA vez:"
echo "                     baixe ${PANEL_URL}/netanalyzer-ca.crt (aceite o aviso só para baixar) e instale como"
echo "                     'Autoridade de Certificação Raiz Confiável'"
[ -n "$CA_FINGERPRINT" ] && echo "                     Impressão digital (SHA-256) da CA: ${CA_FINGERPRINT}"
echo "  Portainer:         https://${SERVER_IP}:${PORTAINER_HTTPS_PORT}   (monitor dos containers; certificado próprio do Portainer)"
if [ -n "$PORTAINER_ADMIN_PASS" ]; then
  echo "    Usuário:         ${PORTAINER_ADMIN_USER}"
  echo "    Senha:           ${PORTAINER_ADMIN_PASS}   (${PORTAINER_NOTE:-também está em .env})"
fi
echo "  Syslog SonicWall:  ${SERVER_IP} porta UDP ${SONICWALL_UDP_PORT}"
echo "  Syslog FortiGate:  ${SERVER_IP} porta UDP ${FORTIGATE_UDP_PORT}"
if $CREATED_ENV; then
  echo "  Usuário:           ${ADMIN_USER}"
  if $GENERATED_PASS; then
    echo "  Senha gerada:      ${ADMIN_PASS}"
    echo "  (anote agora; ela também está em .env, e pode ser trocada pelo painel)"
  else
    echo "  Senha:             a que você digitou"
  fi
fi
echo
echo "  Atualizar depois:  ./deploy.sh $( [ "$ENVIRONMENT" = "hml" ] && echo "hml " )--update"
echo "  Ver logs:          ${DOCKER} compose logs -f"
echo "  Backup do banco:   ${DOCKER} exec -t ${CONTAINER_PREFIX}-db pg_dump -U ${PG_USER_EFFECTIVE} ${PG_DB_EFFECTIVE} > backup-netanalyzer-\$(date +%F).sql"
echo
warn "O painel usa HTTPS com certificado local (CA própria): importe a CA nos navegadores dos administradores e mantenha o acesso restrito à rede interna ou VPN. O Portainer (porta ${PORTAINER_HTTPS_PORT}) aceita qualquer IP: restrinja no firewall/security group às redes de administração."
