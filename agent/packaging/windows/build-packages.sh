#!/bin/sh
# Build MIRV Agent Windows installers (single EXE with modern+legacy payloads
# and separate modern/legacy MSI packages). Catalog embedding into the server
# image is performed by the release workflow (#300).
set -eu
umask 022

usage() {
  cat >&2 <<'EOF'
Usage: build-packages.sh --version VERSION --output DIR --modern BINARY --legacy BINARY [--formats exe,msi]
EOF
  exit 2
}

version=""
output=""
modern=""
legacy=""
formats="exe,msi"
while [ $# -gt 0 ]; do
  case "$1" in
    --version) version=$2; shift 2 ;;
    --output) output=$2; shift 2 ;;
    --modern) modern=$2; shift 2 ;;
    --legacy) legacy=$2; shift 2 ;;
    --formats) formats=$2; shift 2 ;;
    -h|--help) usage ;;
    *) echo "Unknown argument: $1" >&2; usage ;;
  esac
done
[ -n "$version" ] && [ -n "$output" ] && [ -n "$modern" ] && [ -n "$legacy" ] || usage
[ -f "$modern" ] || { echo "missing modern Windows binary: $modern" >&2; exit 1; }
[ -f "$legacy" ] || { echo "missing legacy Windows binary: $legacy" >&2; exit 1; }
mkdir -p "$output"
work=$(mktemp -d "${TMPDIR:-/tmp}/mirv-agent-windows-packages.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
placeholder="$work/bootstrap-placeholder.json"
marker='MIRV-BOOTSTRAP-PLACEHOLDER-V1'
{ printf '%s' "$marker"; dd if=/dev/zero bs=1 count=$((768-${#marker})) 2>/dev/null | tr '\0' ' '; } > "$placeholder"
[ "$(wc -c < "$placeholder" | tr -d ' ')" = 768 ] || { echo "invalid bootstrap placeholder size" >&2; exit 1; }
msi_marker='MIRV-BOOTSTRAP-BASE64-PLACEHOLDER-V1'
msi_pad=$((1024 - ${#msi_marker}))
msi_placeholder=$(printf '%s%*s' "$msi_marker" "$msi_pad" '' | tr ' ' 'A')
[ "${#msi_placeholder}" = 1024 ] || { echo "invalid MSI bootstrap placeholder size" >&2; exit 1; }

modern_sha=$(sha256sum "$modern" | awk '{print $1}')
legacy_sha=$(sha256sum "$legacy" | awk '{print $1}')
modern_size=$(wc -c < "$modern" | tr -d ' ')
legacy_size=$(wc -c < "$legacy" | tr -d ' ')

case ",$formats," in
  *,exe,*)
    payload="$work/payload"
    mkdir -p "$payload"
    cp "$modern" "$payload/mirv-agent-windows-amd64.exe"
    cp "$legacy" "$payload/mirv-agent-windows-legacy-amd64.exe"
    if ! command -v makensis >/dev/null 2>&1; then
      echo "makensis is required to build the Windows EXE installer" >&2
      exit 1
    fi
    out="$output/mirv-agent-setup-${version}-x64.exe"
    makensis -V2 \
      "-DPAYLOAD_DIR=$payload" \
      "-DOUTPUT_FILE=$out" \
      "-DEXPECTED_VERSION=$version" \
      "-DPLACEHOLDER_FILE=$placeholder" \
      "-DMODERN_SHA256=$modern_sha" "-DMODERN_SIZE=$modern_size" \
      "-DLEGACY_SHA256=$legacy_sha" "-DLEGACY_SIZE=$legacy_size" \
      "$script_dir/installer.nsi"
    echo "$out"
    ;;
esac

case ",$formats," in
  *,msi,*)
    if ! command -v wixl >/dev/null 2>&1 || ! command -v msiinfo >/dev/null 2>&1 || ! command -v msibuild >/dev/null 2>&1; then
      echo "wixl and msitools are required to build Windows MSI installers" >&2
      exit 1
    fi
    msi_version=$(printf '%s' "$version" | sed 's/[^0-9.].*$//; s/^[.]*//')
    case "$msi_version" in
      *.*.*) ;;
      *.*) msi_version="${msi_version}.0" ;;
      *) msi_version="${msi_version:-0}.0.0" ;;
    esac
    for channel in modern legacy; do
      if [ "$channel" = modern ]; then
        binary=$modern
        out="$output/mirv-agent-${version}-x64.msi"
      else
        binary=$legacy
        out="$output/mirv-agent-${version}-legacy-x64.msi"
      fi
      msi_dir="$work/msi-$channel"
      mkdir -p "$msi_dir"
      cp "$binary" "$msi_dir/mirv-agent.exe"
      cp "$script_dir/installer.wxs" "$msi_dir/installer.wxs"
      wixl -a x64 -v \
        -D "MsiVersion=$msi_version" \
        -D "AgentBinary=mirv-agent.exe" \
        -D "EmbeddedBootstrap=$msi_placeholder" \
        -o "$out" \
        "$msi_dir/installer.wxs"
      # wixl emits only the automatic WIX_* secure properties. Add the
      # installer properties used by deferred custom actions so managed
      # elevation passes them to the server without exposing KEY in logs.
      msiinfo export "$out" Property > "$msi_dir/Property.idt"
      tr -d '\r' < "$msi_dir/Property.idt" |
        awk -F '\t' 'BEGIN { OFS = "\t" }
          $1 == "SecureCustomProperties" {
            $2 = "WIX_DOWNGRADE_DETECTED;WIX_UPGRADE_DETECTED;URL;KEY;ORG;DEPARTMENT;LOCATION;BOOTSTRAP;EMBEDDED_BOOTSTRAP;REVOKE;CREDENTIALS"
          }
          { print }' |
        sed 's/$/\r/' > "$msi_dir/Property.fixed.idt"
      mv "$msi_dir/Property.fixed.idt" "$msi_dir/Property.idt"
      msibuild "$out" -i "$msi_dir/Property.idt"
      msiinfo export "$out" Property | tr -d '\r' | grep -q '^SecureCustomProperties	WIX_DOWNGRADE_DETECTED;WIX_UPGRADE_DETECTED;URL;KEY;ORG;DEPARTMENT;LOCATION;BOOTSTRAP;EMBEDDED_BOOTSTRAP;REVOKE;CREDENTIALS$' ||
        { echo "failed to secure MSI installer properties" >&2; exit 1; }
      echo "$out"
    done
    ;;
esac
