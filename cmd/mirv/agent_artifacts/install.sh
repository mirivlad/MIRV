#!/bin/sh
# Generic MIRV Agent bootstrap script. Contains no registration secret.
# The registration key is supplied at runtime via --key and is written only to
# a mode-0600 enrollment file, never to a URL, log or agent command line.
set -eu
umask 077
LC_ALL=C

usage() {
  cat >&2 <<'EOF'
Usage: install.sh --url SERVER_URL --key MIRVK_KEY [--org UUID] [--department UUID] [--location UUID] [--format binary|deb|rpm]
       install.sh --uninstall [--preserve-credentials|--revoke-credentials]
         (--revoke-credentials removes local credentials/state only; an
          administrator must revoke the server credential separately)

Downloads the signed manifest and the requested artifact for this host,
verifies the trusted Ed25519 manifest signature before downloading or running
the artifact, verifies the artifact SHA-256 and size, installs it, and enrolls
the agent. The key is a secret shown once; do not log, publish or share it.
EOF
}

# Trusted Ed25519 verification keys are embedded in this script. They are never
# read from the manifest or another unverified response. Rotate by releasing a
# new script with the new key id while keeping an overlap entry.
mirv_agent_trusted_keys() {
  cat <<'MIRV_AGENT_TRUSTED_KEYS'
mirv-agent-2026-01 qoDi6R+CA8+RUxiRGx3XFOcNhPFxTq/SCOhKGyrqE7k=
MIRV_AGENT_TRUSTED_KEYS
}

fail() {
  echo "MIRV Agent installation failed: $1" >&2
  exit 1
}

server_url=""
registration_key=""
org_id=""
department_id=""
location_id=""
format=""
uninstall=0
credentials="preserve"

while [ $# -gt 0 ]; do
  case "$1" in
    --url) [ $# -ge 2 ] || { usage; exit 2; }; server_url=$2; shift 2 ;;
    --key) [ $# -ge 2 ] || { usage; exit 2; }; registration_key=$2; shift 2 ;;
    --org) [ $# -ge 2 ] || { usage; exit 2; }; org_id=$2; shift 2 ;;
    --department) [ $# -ge 2 ] || { usage; exit 2; }; department_id=$2; shift 2 ;;
    --location) [ $# -ge 2 ] || { usage; exit 2; }; location_id=$2; shift 2 ;;
    --format) [ $# -ge 2 ] || { usage; exit 2; }; format=$2; shift 2 ;;
    --uninstall) uninstall=1; shift ;;
    --preserve-credentials) credentials=preserve; shift ;;
    --revoke-credentials) credentials=revoke; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument" >&2; usage; exit 2 ;;
  esac
done

if [ "$(id -u)" -ne 0 ]; then
  fail "this installer must run as root"
fi

if [ "$uninstall" -eq 1 ]; then
  agent_bin=/opt/mirv-agent/mirv-agent
  if [ -x "$agent_bin" ]; then
    "$agent_bin" uninstall --credentials "$credentials" --remove-binary || fail "uninstall failed"
  else
    if command -v systemctl >/dev/null 2>&1; then
      systemctl disable --now mirv-agent.service mirv-agent-update.path >/dev/null 2>&1 || true
      systemctl stop mirv-agent-update.service >/dev/null 2>&1 || true
    fi
    if [ -x /etc/init.d/mirv-agent-updater ]; then
      /etc/init.d/mirv-agent-updater stop >/dev/null 2>&1 || fail "stop update watcher failed"
    fi
    if [ -x /etc/init.d/mirv-agent ]; then
      /etc/init.d/mirv-agent stop >/dev/null 2>&1 || fail "stop service failed"
    fi
    rm -f /etc/systemd/system/mirv-agent.service \
      /etc/systemd/system/mirv-agent-update.path \
      /etc/systemd/system/mirv-agent-update.service \
      /etc/init.d/mirv-agent /etc/init.d/mirv-agent-updater
    if command -v systemctl >/dev/null 2>&1; then
      systemctl daemon-reload >/dev/null 2>&1 || true
    fi
    if [ "$credentials" = revoke ]; then
      rm -f /etc/mirv-agent/config.json
      rm -f /var/lib/mirv-agent/queue.json /var/lib/mirv-agent/health.json \
        /var/lib/mirv-agent/last-collection.json /var/lib/mirv-agent/snapshot-delivery.json \
        /var/lib/mirv-agent/update-state.json /var/lib/mirv-agent/update-request.json \
        /var/lib/mirv-agent/update-handoff /var/lib/mirv-agent/update-staged \
        /var/lib/mirv-agent/update-helper
    fi
  fi
  if [ "$credentials" = revoke ]; then
    echo "MIRV Agent uninstalled (local credentials removed; server credential requires administrator revocation)"
  else
    echo "MIRV Agent uninstalled (local credentials preserved)"
  fi
  exit 0
fi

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

if ! command -v openssl >/dev/null 2>&1 && ! command -v python3 >/dev/null 2>&1; then
  fail "openssl or python3 is required to verify the signed artifact manifest"
fi
if command -v curl >/dev/null 2>&1; then
  fetch() { curl -fsSL --max-time 300 --retry 2 -o "$2" "$1"; }
elif command -v wget >/dev/null 2>&1; then
  fetch() { wget -q -T 300 -O "$2" "$1"; }
else
  fail "curl or wget is required"
fi

tmp_dir=$(mktemp -d "${TMPDIR:-/tmp}/mirv-agent-bootstrap.XXXXXX")
cleanup() { rm -rf "$tmp_dir"; }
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
selected_os=""
selected_arch=""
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
  selected_os=$obj_os
  selected_arch=$obj_arch
  IFS='
'
  break
done
IFS=$old_ifs

if [ -z "$selected_artifact" ] || \
  ! printf '%s' "$selected_version" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$' || \
  ! printf '%s' "$selected_artifact" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$' || \
  ! printf '%s' "$selected_sha" | grep -Eq '^[0-9a-f]{64}$' || \
  ! printf '%s' "$selected_size" | grep -Eq '^[1-9][0-9]*$' || \
  ! printf '%s' "$selected_min" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$' || \
  ! printf '%s' "$selected_key" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$' || \
  [ -z "$selected_sig" ]; then
  fail "no valid matching artifact is published in the signed manifest"
fi

# Verify the Ed25519 signature over the canonical versioned manifest payload
# using only the trusted keys embedded above. This happens before the
# privileged installer downloads or executes the artifact.
key_b64=$(mirv_agent_trusted_keys | awk -v id="$selected_key" '$1 == id { print $2; exit }')
if [ -z "$key_b64" ]; then
  fail "artifact manifest is signed by an untrusted key"
fi
printf '%s' "$selected_sig" | grep -Eq '^[A-Za-z0-9+/]+=*$' || fail "invalid manifest signature encoding"
printf '%s' "$key_b64" | grep -Eq '^[A-Za-z0-9+/]+=*$' || fail "invalid trusted key encoding"

{
  printf '%s\n' 'mirv-agent-update-manifest-v1'
  for field in "$selected_version" "$selected_artifact" "$selected_os" "$selected_arch" \
    "$selected_sha" "$selected_size" "$selected_min" "$selected_key"; do
    printf '%s:%s\n' "${#field}" "$field"
  done
} > "$tmp_dir/manifest.payload"
printf '%s' "$selected_sig" | base64 -d > "$tmp_dir/manifest.sig" 2>/dev/null || fail "invalid manifest signature encoding"
printf '%s' "$key_b64" | base64 -d > "$tmp_dir/public.raw" 2>/dev/null || fail "invalid trusted key encoding"
if [ "$(wc -c < "$tmp_dir/public.raw" | tr -d ' ')" != "32" ]; then
  fail "invalid trusted key length"
fi
{
  printf '\060\052\060\005\006\003\053\145\160\003\041\000'
  cat "$tmp_dir/public.raw"
} > "$tmp_dir/public.der"
verify_python_ed25519() {
  python3 - "$1" "$2" "$3" <<'PYTHON'
import hashlib, sys

payload = open(sys.argv[1], "rb").read()
public = open(sys.argv[2], "rb").read()
signature = open(sys.argv[3], "rb").read()
if len(public) != 32 or len(signature) != 64:
    sys.exit(1)
p = 2 ** 255 - 19
order = 2 ** 252 + 27742317777372353535851937790883648493
curve_d = -121665 * pow(121666, p - 2, p) % p
sqrt_i = pow(2, (p - 1) // 4, p)
base_x = 15112221349535400772501151409588531511454012693041857206046113283949847762202
base_y = 46316835694926478169428394003475163141307993866256225615783033603165251855960
base = (base_x, base_y, 1, base_x * base_y % p)

def add(point_p, point_q):
    a = (point_p[1] - point_p[0]) * (point_q[1] - point_q[0]) % p
    b = (point_p[1] + point_p[0]) * (point_q[1] + point_q[0]) % p
    c = 2 * point_p[3] * point_q[3] * curve_d % p
    d = 2 * point_p[2] * point_q[2] % p
    e = (b - a) % p
    f = (d - c) % p
    g = (d + c) % p
    h = (b + a) % p
    return (e * f % p, g * h % p, f * g % p, e * h % p)

def multiply(scalar, point):
    result = (0, 1, 1, 0)
    addend = point
    while scalar:
        if scalar & 1:
            result = add(result, addend)
        addend = add(addend, addend)
        scalar >>= 1
    return result

def decode(encoded):
    if len(encoded) != 32:
        return None
    value = bytearray(encoded)
    sign = (value[31] >> 7) & 1
    value[31] &= 0x7f
    y = int.from_bytes(value, "little")
    if y >= p:
        return None
    y2 = y * y % p
    u = (y2 - 1) % p
    v = (curve_d * y2 + 1) % p
    x2 = u * pow(v, p - 2, p) % p
    if x2 == 0:
        if sign:
            return None
        x = 0
    else:
        x = pow(x2, (p + 3) // 8, p)
        if (x * x - x2) % p != 0:
            x = x * sqrt_i % p
        if (x * x - x2) % p != 0:
            return None
        if (x & 1) != sign:
            x = p - x
    return (x, y, 1, x * y % p)

r_bytes = signature[:32]
s = int.from_bytes(signature[32:], "little")
if s >= order:
    sys.exit(1)
point_a = decode(public)
point_r = decode(r_bytes)
if point_a is None or point_r is None:
    sys.exit(1)
challenge = int.from_bytes(hashlib.sha512(r_bytes + public + payload).digest(), "little") % order
left = multiply(s, base)
right = add(point_r, multiply(challenge, point_a))
valid = ((left[0] * right[2] - right[0] * left[2]) % p == 0 and
         (left[1] * right[2] - right[1] * left[2]) % p == 0)
sys.exit(0 if valid else 1)
PYTHON
}
verified=0
if command -v openssl >/dev/null 2>&1 && openssl pkeyutl -verify -pubin -inkey "$tmp_dir/public.der" \
  -keyform DER -rawin -in "$tmp_dir/manifest.payload" -sigfile "$tmp_dir/manifest.sig" >/dev/null 2>&1; then
  verified=1
elif command -v python3 >/dev/null 2>&1 && verify_python_ed25519 "$tmp_dir/manifest.payload" "$tmp_dir/public.raw" "$tmp_dir/manifest.sig"; then
  verified=1
fi
if [ "$verified" -ne 1 ]; then
  fail "artifact manifest signature verification failed"
fi

artifact_file="$tmp_dir/$selected_artifact"
fetch "$server_url/api/v1/mirv-agent/artifacts/$selected_version/$selected_artifact" "$artifact_file"
actual_size=$(wc -c < "$artifact_file" | tr -d ' ')
if [ "$actual_size" != "$selected_size" ]; then
  fail "artifact size verification failed"
fi
if command -v sha256sum >/dev/null 2>&1; then
  actual_sha=$(sha256sum "$artifact_file" | awk '{print $1}')
elif command -v shasum >/dev/null 2>&1; then
  actual_sha=$(shasum -a 256 "$artifact_file" | awk '{print $1}')
else
  actual_sha=$(openssl dgst -sha256 "$artifact_file" | sed -n 's/.*= //p')
fi
if [ "$actual_sha" != "$selected_sha" ]; then
  fail "artifact SHA-256 verification failed"
fi

agent_config_dir=/etc/mirv-agent
config_exists=0
[ ! -f "$agent_config_dir/config.json" ] || config_exists=1

enrollment="$tmp_dir/bootstrap.json"
if [ "$config_exists" -eq 0 ]; then
  {
    printf '{"server_url":"%s","key":"%s","os":"%s","arch":"%s"' "$server_url" "$registration_key" "$os_name" "$arch_name"
    [ -z "$org_id" ] || printf ',"org_id":"%s"' "$org_id"
    [ -z "$department_id" ] || printf ',"department_id":"%s"' "$department_id"
    [ -z "$location_id" ] || printf ',"location_id":"%s"' "$location_id"
    printf ',"artifact":"%s","version":"%s","min_version":"%s","key_id":"%s","signature":"%s","sha256":"%s","size":%s}\n' \
      "$selected_artifact" "$selected_version" "$selected_min" "$selected_key" "$selected_sig" "$selected_sha" "$actual_size"
  } > "$enrollment"
  chmod 600 "$enrollment"
fi

case "$format" in
  binary)
    install -d -m 0755 -o root -g root /opt/mirv-agent
    install -m 0755 -o root -g root "$artifact_file" /opt/mirv-agent/mirv-agent.new
    mv -f /opt/mirv-agent/mirv-agent.new /opt/mirv-agent/mirv-agent
    if [ "$config_exists" -eq 0 ]; then
      /opt/mirv-agent/mirv-agent install --bootstrap "$enrollment" || fail "agent install/enroll failed"
    else
      /opt/mirv-agent/mirv-agent install || fail "agent upgrade failed"
    fi
    ;;
  deb)
    if [ "$config_exists" -eq 0 ]; then
      install -d -m 0700 -o root -g root "$agent_config_dir"
      install -m 0600 -o root -g root "$enrollment" "$agent_config_dir/bootstrap.json"
    fi
    dpkg -i "$artifact_file" >/dev/null || fail "DEB package installation failed"
    ;;
  rpm)
    if [ "$config_exists" -eq 0 ]; then
      install -d -m 0700 -o root -g root "$agent_config_dir"
      install -m 0600 -o root -g root "$enrollment" "$agent_config_dir/bootstrap.json"
    fi
    rpm -Uvh "$artifact_file" >/dev/null || fail "RPM package installation failed"
    ;;
esac
echo "MIRV Agent installed and enrolled"
