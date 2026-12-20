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
cleanup() {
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

# Build a mode-0600 enrollment file without passing the key on the agent's
# command line or logging it. The agent verifies the Ed25519 signature and
# removes the enrollment file after successful enrollment.
enrollment="$tmp_dir/enrollment.json"
{
  printf '{"server_url":"%s","key":"%s","os":"%s","arch":"%s"' "$server_url" "$registration_key" "$os_name" "$arch_name"
  [ -z "$org_id" ] || printf ',"org_id":"%s"' "$org_id"
  [ -z "$department_id" ] || printf ',"department_id":"%s"' "$department_id"
  [ -z "$location_id" ] || printf ',"location_id":"%s"' "$location_id"
  printf ',"version":"%s","min_version":"%s","key_id":"%s","signature":"%s","sha256":"%s","size":%s}\n' \
    "$selected_version" "$selected_min" "$selected_key" "$selected_sig" "$selected_sha" "$actual_size"
} > "$enrollment"
chmod 600 "$enrollment"

agent_config_dir=${MIRV_AGENT_CONFIG_DIR:-/etc/mirv-agent}
install -d -m 0700 "$agent_config_dir"
config_file="$agent_config_dir/enroll.json"
install -m 0600 "$enrollment" "$config_file"
rm -f "$enrollment"

case "$format" in
  binary)
    install -m 0755 "$artifact_file" /usr/local/bin/mirv-agent
    /usr/local/bin/mirv-agent enroll --config "$config_file"
    ;;
  deb)
    dpkg -i "$artifact_file"
    mirv-agent enroll --config "$config_file"
    ;;
  rpm)
    rpm -Uvh "$artifact_file"
    mirv-agent enroll --config "$config_file"
    ;;
esac
rm -f "$config_file"
echo "MIRV Agent installed and enrolled"
