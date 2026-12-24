#!/bin/sh
# Generic MIRV Agent bootstrap script. Contains no registration secret.
# The registration key is supplied at runtime via --key and is never placed
# in a URL, command line passed to the installed agent, or world-readable file.
set -eu
umask 077

usage() {
  cat >&2 <<'EOF'
Usage: install.sh --url SERVER_URL --key MIRVK_KEY [--org UUID] [--department UUID] [--location UUID] [--format binary|deb|rpm]

Downloads the signed manifest and the requested artifact for this host,
verifies the artifact SHA-256 and size, installs it, and enrolls the agent.
The key is a secret shown once; do not log, publish or share it.
EOF
}

server_url=""
registration_key=""
org_id=""
department_id=""
location_id=""
format=""

while [ $# -gt 0 ]; do
  case "$1" in
    --url) [ $# -ge 2 ] || { usage; exit 2; }; server_url=$2; shift 2 ;;
    --key) [ $# -ge 2 ] || { usage; exit 2; }; registration_key=$2; shift 2 ;;
    --org) [ $# -ge 2 ] || { usage; exit 2; }; org_id=$2; shift 2 ;;
    --department) [ $# -ge 2 ] || { usage; exit 2; }; department_id=$2; shift 2 ;;
    --location) [ $# -ge 2 ] || { usage; exit 2; }; location_id=$2; shift 2 ;;
    --format) [ $# -ge 2 ] || { usage; exit 2; }; format=$2; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument" >&2; usage; exit 2 ;;
  esac
done

if [ -z "$server_url" ] || [ -z "$registration_key" ]; then
  usage
  exit 2
fi

validate_token() {
  case "$1" in
    *"'"*|*'"'*|*' '*|*'
'*) return 1 ;;
  esac
  printf '%s' "$1" | grep -Eq '^[A-Za-z0-9._~:/@-]+$'
}
if ! validate_token "$server_url" || ! printf '%s' "$registration_key" | grep -Eq '^mirvk_[A-Za-z0-9_-]{16,}$'; then
  echo "Invalid --url or --key value" >&2
  exit 2
fi
for id in "$org_id" "$department_id" "$location_id"; do
  if [ -n "$id" ] && ! printf '%s' "$id" | grep -Eq '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'; then
    echo "Invalid organization binding UUID" >&2
    exit 2
  fi
done
server_url=${server_url%/}
case "$server_url" in
  https://*) ;;
  http://127.0.0.1|http://127.0.0.1:*|http://localhost|http://localhost:*) ;;
  *) echo "HTTPS server URL is required (HTTP allowed only for loopback development)" >&2; exit 2 ;;
esac

os_name=$(uname -s | tr '[:upper:]' '[:lower:]')
case "$os_name" in
  linux) ;;
  *) echo "This bootstrap script supports Linux; use install.ps1 on Windows" >&2; exit 2 ;;
esac
arch_name=$(uname -m)
case "$arch_name" in
  x86_64|amd64) arch_name=amd64 ;;
  aarch64|arm64) arch_name=arm64 ;;
  *) echo "Unsupported CPU architecture" >&2; exit 2 ;;
esac
case "$format" in
  ""|binary) format=binary ;;
  deb|rpm) ;;
  *) echo "Unsupported --format (expected binary, deb or rpm)" >&2; exit 2 ;;
esac

if command -v curl >/dev/null 2>&1; then
  fetch() { curl -fsSL --max-time 300 --retry 2 -o "$2" "$1"; }
elif command -v wget >/dev/null 2>&1; then
  fetch() { wget -q -T 300 -O "$2" "$1"; }
else
  echo "curl or wget is required" >&2
  exit 2
fi

tmp_dir=$(mktemp -d "${TMPDIR:-/tmp}/mirv-agent-bootstrap.XXXXXX")
config_file=""
cleanup() {
  [ -z "$config_file" ] || rm -f "$config_file" 2>/dev/null || true
  rm -f "$tmp_dir/enrollment.json" 2>/dev/null || true
  rm -rf "$tmp_dir"
}
trap cleanup EXIT HUP INT TERM

fetch "$server_url/api/v1/mirv-agent/artifacts/manifest.json" "$tmp_dir/manifest.json"
releases=$(tr -d ' \t\r\n' < "$tmp_dir/manifest.json" | sed 's/.*"releases":\[//; s/\].*//; s/},{/}\n{/g')
jget() { printf '%s' "$1" | sed -n 's/.*"'"$2"'":"\([^"]*\)".*/\1/p' | head -n 1; }
jnum() { printf '%s' "$1" | sed -n 's/.*"'"$2"'":\([0-9][0-9]*\).*/\1/p' | head -n 1; }

selected_version=""
selected_artifact=""
selected_sha=""
selected_size=""
selected_min=""
selected_key=""
selected_sig=""
old_ifs=$IFS
IFS='
'
for obj in $releases; do
  IFS=$old_ifs
  obj_os=$(jget "$obj" os)
  obj_arch=$(jget "$obj" arch)
  obj_artifact=$(jget "$obj" artifact)
  if [ "$obj_os" != "$os_name" ] || [ "$obj_arch" != "$arch_name" ]; then
    IFS='
'
    continue
  fi
  case "$format" in
    deb) case "$obj_artifact" in *.deb) ;; *) IFS='
'; continue ;; esac ;;
    rpm) case "$obj_artifact" in *.rpm) ;; *) IFS='
'; continue ;; esac ;;
    binary) case "$obj_artifact" in *.deb|*.rpm|*.msi|*.exe) IFS='
'; continue ;; esac ;;
  esac
  selected_version=$(jget "$obj" version)
  selected_artifact=$obj_artifact
  selected_sha=$(jget "$obj" sha256)
  selected_size=$(jnum "$obj" size)
  selected_min=$(jget "$obj" min_version)
  selected_key=$(jget "$obj" key_id)
  selected_sig=$(jget "$obj" signature)
  IFS='
'
  break
done
IFS=$old_ifs

if [ -z "$selected_artifact" ] || ! printf '%s' "$selected_version" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$' || ! printf '%s' "$selected_artifact" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$' || ! printf '%s' "$selected_sha" | grep -Eq '^[0-9a-f]{64}$'; then
  echo "No matching artifact is published in the signed manifest" >&2
  exit 1
fi

artifact_file="$tmp_dir/$selected_artifact"
fetch "$server_url/api/v1/mirv-agent/artifacts/$selected_version/$selected_artifact" "$artifact_file"
actual_size=$(wc -c < "$artifact_file" | tr -d ' ')
if [ -n "$selected_size" ] && [ "$actual_size" != "$selected_size" ]; then
  echo "Artifact size verification failed" >&2
  exit 1
fi
if command -v sha256sum >/dev/null 2>&1; then
  actual_sha=$(sha256sum "$artifact_file" | awk '{print $1}')
elif command -v shasum >/dev/null 2>&1; then
  actual_sha=$(shasum -a 256 "$artifact_file" | awk '{print $1}')
else
  actual_sha=$(openssl dgst -sha256 "$artifact_file" | sed -n 's/.*= //p')
fi
if [ "$actual_sha" != "$selected_sha" ]; then
  echo "Artifact SHA-256 verification failed" >&2
  exit 1
fi

if [ "$(id -u)" -ne 0 ]; then
  echo "This installer must run as root" >&2
  exit 2
fi

install_dir=/opt/mirv-agent
agent_config_dir=/etc/mirv-agent
state_dir=/var/lib/mirv-agent
agent_user=mirv-agent

if ! getent group "$agent_user" >/dev/null 2>&1; then
  groupadd --system "$agent_user"
fi
if ! id -u "$agent_user" >/dev/null 2>&1; then
  useradd --system --gid "$agent_user" --home-dir "$state_dir" --shell /usr/sbin/nologin "$agent_user"
fi
install -d -m 0755 -o root -g root "$install_dir"
install -d -m 0700 -o "$agent_user" -g "$agent_user" "$agent_config_dir" "$state_dir"

case "$format" in
  binary)
    install -m 0755 -o root -g root "$artifact_file" "$install_dir/mirv-agent"
    agent_bin="$install_dir/mirv-agent"
    ;;
  deb)
    dpkg -i "$artifact_file"
    agent_bin="$install_dir/mirv-agent"
    [ -x "$agent_bin" ] || agent_bin=$(command -v mirv-agent)
    ;;
  rpm)
    rpm -Uvh "$artifact_file"
    agent_bin="$install_dir/mirv-agent"
    [ -x "$agent_bin" ] || agent_bin=$(command -v mirv-agent)
    ;;
esac

# Install the product service and the fixed root privileged update watcher.
# The path/service pair watches the atomic handoff marker rather than the
# request file, so an incomplete handoff can never be observed.
install -d -m 0755 /etc/systemd/system
cat > /etc/systemd/system/mirv-agent.service <<'UNIT'
[Unit]
Description=MIRV Agent
Documentation=https://github.com/mirivlad/MIRV
After=network-online.target
Wants=network-online.target
ConditionPathExists=/etc/mirv-agent/config.json

[Service]
Type=simple
User=mirv-agent
Group=mirv-agent
ExecStart=/opt/mirv-agent/mirv-agent run --config /etc/mirv-agent/config.json
Restart=on-failure
RestartSec=10s
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/mirv-agent /etc/mirv-agent
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
LockPersonality=true
MemoryDenyWriteExecute=true

[Install]
WantedBy=multi-user.target
UNIT
cat > /etc/systemd/system/mirv-agent-update.path <<'UNIT'
[Unit]
Description=Watch for a MIRV Agent update handoff

[Path]
PathExists=/var/lib/mirv-agent/update-handoff
Unit=mirv-agent-update.service

[Install]
WantedBy=multi-user.target
UNIT
cat > /etc/systemd/system/mirv-agent-update.service <<'UNIT'
[Unit]
Description=Apply a verified MIRV Agent update
After=network-online.target
Wants=network-online.target
ConditionPathExists=/var/lib/mirv-agent/update-handoff

[Service]
Type=oneshot
User=root
Group=root
WorkingDirectory=/var/lib/mirv-agent
ExecStart=/bin/sh -c 'if [ ! -x /opt/mirv-agent/mirv-agent ] && [ -x /opt/mirv-agent/mirv-agent.previous ]; then cp /opt/mirv-agent/mirv-agent.previous /opt/mirv-agent/mirv-agent.recover && chmod 0755 /opt/mirv-agent/mirv-agent.recover && mv -f /opt/mirv-agent/mirv-agent.recover /opt/mirv-agent/mirv-agent; fi; exec /opt/mirv-agent/mirv-agent apply-update --config /etc/mirv-agent/config.json --request /var/lib/mirv-agent/update-request.json --installed /opt/mirv-agent/mirv-agent'
UMask=0077
NoNewPrivileges=true
PrivateDevices=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
ReadWritePaths=/opt/mirv-agent /var/lib/mirv-agent
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_UNIX
LockPersonality=true
MemoryDenyWriteExecute=true
TimeoutStartSec=420
UNIT

cat > /etc/init.d/mirv-agent <<'INIT'
#!/bin/sh
### BEGIN INIT INFO
# Provides:          mirv-agent
# Required-Start:    $network $local_fs
# Required-Stop:     $network $local_fs
# Default-Start:     2 3 4 5
# Default-Stop:      0 1 6
# Short-Description: MIRV Agent
# Description:       Outbound HTTPS inventory agent for MIRV.
### END INIT INFO

NAME=mirv-agent
DAEMON=/opt/mirv-agent/mirv-agent
CONFIG=/etc/mirv-agent/config.json
PIDFILE=/run/mirv-agent.pid
USER=mirv-agent

[ -x "$DAEMON" ] || exit 0

start() {
  if [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; then
    return 0
  fi
  if command -v start-stop-daemon >/dev/null 2>&1; then
    start-stop-daemon --start --background --make-pidfile --pidfile "$PIDFILE" \
      --chuid "$USER" --exec "$DAEMON" -- run --config "$CONFIG"
  else
    su -s /bin/sh "$USER" -c "'$DAEMON' run --config '$CONFIG' >/dev/null 2>&1 &"
    echo $! > "$PIDFILE"
  fi
}

stop() {
  if [ -f "$PIDFILE" ]; then
    pid=$(cat "$PIDFILE")
    kill "$pid" 2>/dev/null || true
    attempts=0
    while kill -0 "$pid" 2>/dev/null && [ "$attempts" -lt 30 ]; do
      sleep 1
      attempts=$((attempts + 1))
    done
    rm -f "$PIDFILE"
  fi
}

status() {
  if [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; then
    echo "$NAME is running"
    return 0
  fi
  echo "$NAME is not running"
  return 3
}

case "$1" in
  start) start ;;
  stop) stop ;;
  restart) stop; start ;;
  status) status ;;
  *) echo "Usage: $0 {start|stop|restart|status}" >&2; exit 2 ;;
esac
INIT
cat > /etc/init.d/mirv-agent-updater <<'INIT'
#!/bin/sh
### BEGIN INIT INFO
# Provides:          mirv-agent-updater
# Required-Start:    $network $local_fs mirv-agent
# Required-Stop:     $network $local_fs
# Default-Start:     2 3 4 5
# Default-Stop:      0 1 6
# Short-Description: MIRV Agent privileged update watcher
# Description:       Watches the fixed local update handoff and runs the
#                    privileged verifier/replacement helper as root.
### END INIT INFO

PATH=/sbin:/usr/sbin:/bin:/usr/bin
NAME=mirv-agent-updater
SELF=/etc/init.d/mirv-agent-updater
DAEMON=/opt/mirv-agent/mirv-agent
CONFIG=/etc/mirv-agent/config.json
REQUEST=/var/lib/mirv-agent/update-request.json
MARKER=/var/lib/mirv-agent/update-handoff
PIDFILE=/run/mirv-agent-updater.pid

[ -x "$DAEMON" ] || [ -x "$DAEMON.previous" ] || exit 0

is_running() {
  [ -f "$PIDFILE" ] || return 1
  pid=$(cat "$PIDFILE" 2>/dev/null || true)
  [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null
}

recover_daemon() {
  if [ ! -x "$DAEMON" ] && [ -x "$DAEMON.previous" ]; then
    cp "$DAEMON.previous" "$DAEMON.recover" && chmod 0755 "$DAEMON.recover" && mv -f "$DAEMON.recover" "$DAEMON"
  fi
}

watch() {
  while :; do
    if [ -f "$MARKER" ]; then
      recover_daemon
      if [ -x "$DAEMON" ]; then
        "$DAEMON" apply-update --config "$CONFIG" --request "$REQUEST" --installed "$DAEMON" || true
      fi
    fi
    sleep 2
  done
}

start() {
  is_running && return 0
  if command -v start-stop-daemon >/dev/null 2>&1; then
    start-stop-daemon --start --background --make-pidfile --pidfile "$PIDFILE" \
      --startas "$SELF" -- watch
  else
    "$SELF" watch >/dev/null 2>&1 &
    echo $! > "$PIDFILE"
  fi
  sleep 1
  is_running
}

stop() {
  if is_running; then
    pid=$(cat "$PIDFILE")
    if command -v start-stop-daemon >/dev/null 2>&1; then
      start-stop-daemon --stop --quiet --retry=TERM/10/KILL/5 --pidfile "$PIDFILE" || true
    else
      kill "$pid" 2>/dev/null || true
    fi
  fi
  rm -f "$PIDFILE"
}

status() {
  if is_running; then
    echo "$NAME is running"
    return 0
  fi
  echo "$NAME is not running"
  return 3
}

case "$1" in
  start) start ;;
  stop) stop ;;
  restart|force-reload) stop; start ;;
  status) status ;;
  watch) watch ;;
  *) echo "Usage: $0 {start|stop|restart|force-reload|status}" >&2; exit 2 ;;
esac
INIT
chmod 0755 /etc/init.d/mirv-agent /etc/init.d/mirv-agent-updater

# Build a mode-0600 enrollment file without passing the key on the agent's
# command line or logging it. The agent verifies the Ed25519 signature and
# removes the enrollment file after successful enrollment.
enrollment="$tmp_dir/enrollment.json"
{
  printf '{"server_url":"%s","key":"%s","os":"%s","arch":"%s"' "$server_url" "$registration_key" "$os_name" "$arch_name"
  [ -z "$org_id" ] || printf ',"org_id":"%s"' "$org_id"
  [ -z "$department_id" ] || printf ',"department_id":"%s"' "$department_id"
  [ -z "$location_id" ] || printf ',"location_id":"%s"' "$location_id"
  printf ',"artifact":"%s","version":"%s","min_version":"%s","key_id":"%s","signature":"%s","sha256":"%s","size":%s}\n' \
    "$selected_artifact" "$selected_version" "$selected_min" "$selected_key" "$selected_sig" "$selected_sha" "$actual_size"
} > "$enrollment"
chmod 600 "$enrollment"

config_file="$agent_config_dir/enroll.json"
install -m 0600 -o "$agent_user" -g "$agent_user" "$enrollment" "$config_file"
rm -f "$enrollment"
if command -v runuser >/dev/null 2>&1; then
  runuser -u "$agent_user" -- "$agent_bin" enroll --config "$config_file"
else
  su -s /bin/sh "$agent_user" -c "'$agent_bin' enroll --config '$config_file'"
fi
rm -f "$config_file"
config_file=""

uses_systemd=0
if [ "$(cat /proc/1/comm 2>/dev/null || true)" = "systemd" ] && command -v systemctl >/dev/null 2>&1; then
  uses_systemd=1
fi
if [ "$uses_systemd" -eq 1 ]; then
  systemctl daemon-reload
  systemctl enable mirv-agent.service mirv-agent-update.path >/dev/null 2>&1 || true
  systemctl start mirv-agent.service
  systemctl restart mirv-agent-update.path
else
  if command -v update-rc.d >/dev/null 2>&1; then
    update-rc.d mirv-agent defaults >/dev/null 2>&1 || true
    update-rc.d mirv-agent-updater defaults >/dev/null 2>&1 || true
  fi
  /etc/init.d/mirv-agent start
  /etc/init.d/mirv-agent-updater start
fi
echo "MIRV Agent installed and enrolled"
