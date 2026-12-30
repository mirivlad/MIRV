#!/bin/sh
# Build MIRV Agent Linux DEB and RPM packages from reproducible agent binaries.
# Service templates are embedded in the agent binary (agent/packaging/linux),
# so packages do not duplicate or ship a second copy.
set -eu
umask 022

usage() {
  cat >&2 <<'EOF'
Usage: build-packages.sh --version VERSION --output DIR --amd64 BINARY --arm64 BINARY [--formats deb,rpm]
EOF
  exit 2
}

version=""
output=""
amd64=""
arm64=""
formats="deb,rpm"
while [ $# -gt 0 ]; do
  case "$1" in
    --version) version=$2; shift 2 ;;
    --output) output=$2; shift 2 ;;
    --amd64) amd64=$2; shift 2 ;;
    --arm64) arm64=$2; shift 2 ;;
    --formats) formats=$2; shift 2 ;;
    -h|--help) usage ;;
    *) echo "Unknown argument: $1" >&2; usage ;;
  esac
done

[ -n "$version" ] && [ -n "$output" ] && [ -n "$amd64" ] && [ -n "$arm64" ] || usage
[ -f "$amd64" ] || { echo "missing amd64 binary: $amd64" >&2; exit 1; }
[ -f "$arm64" ] || { echo "missing arm64 binary: $arm64" >&2; exit 1; }
case "$version" in
  [0-9]*) ;;
  *) echo "version must start with a digit" >&2; exit 1 ;;
esac
mkdir -p "$output"
work=$(mktemp -d "${TMPDIR:-/tmp}/mirv-agent-packages.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
placeholder="$work/embedded-bootstrap.json"
marker='MIRV-BOOTSTRAP-PLACEHOLDER-V1'
{ printf '%s' "$marker"; dd if=/dev/zero bs=1 count=$((768-${#marker})) 2>/dev/null | tr '\0' ' '; } > "$placeholder"
[ "$(wc -c < "$placeholder" | tr -d ' ')" = 768 ] || { echo "invalid bootstrap placeholder size" >&2; exit 1; }
chmod 0600 "$placeholder"

write_scripts() {
  dir=$1
  mkdir -p "$dir"
  cat > "$dir/postinst" <<'SCRIPT'
#!/bin/sh
set -eu
AGENT=/opt/mirv-agent/mirv-agent
[ -x "$AGENT" ] || exit 0
if [ -f /etc/mirv-agent/bootstrap.json ]; then
  "$AGENT" install --bootstrap /etc/mirv-agent/bootstrap.json
elif [ -f /etc/mirv-agent/embedded-bootstrap.json ] && ! grep -q '^MIRV-BOOTSTRAP-PLACEHOLDER-V1' /etc/mirv-agent/embedded-bootstrap.json; then
  "$AGENT" install --bootstrap /etc/mirv-agent/embedded-bootstrap.json
else
  "$AGENT" install
fi
rm -f /etc/mirv-agent/embedded-bootstrap.json
SCRIPT
  cat > "$dir/prerm" <<'SCRIPT'
#!/bin/sh
set -eu
AGENT=/opt/mirv-agent/mirv-agent
if [ -x "$AGENT" ]; then
  "$AGENT" uninstall --credentials preserve
fi
SCRIPT
  cat > "$dir/postrm" <<'SCRIPT'
#!/bin/sh
set -eu
if [ "${1:-}" = "purge" ]; then
  rm -f /etc/systemd/system/mirv-agent.service \
    /etc/systemd/system/mirv-agent-update.path \
    /etc/systemd/system/mirv-agent-update.service \
    /etc/systemd/system/mirv-agent-smbios.path \
    /etc/systemd/system/mirv-agent-smbios.service \
    /etc/init.d/mirv-agent /etc/init.d/mirv-agent-updater /etc/init.d/mirv-agent-smbios
  if command -v systemctl >/dev/null 2>&1; then
    systemctl disable --now mirv-agent.service mirv-agent-update.path mirv-agent-smbios.path >/dev/null 2>&1 || true
    systemctl daemon-reload >/dev/null 2>&1 || true
  fi
  rm -rf /etc/mirv-agent /var/lib/mirv-agent /run/mirv-agent-smbios
  if id -u mirv-agent >/dev/null 2>&1; then
    userdel mirv-agent >/dev/null 2>&1 || true
  fi
  if getent group mirv-agent >/dev/null 2>&1; then
    groupdel mirv-agent >/dev/null 2>&1 || true
  fi
fi
SCRIPT
  chmod 0755 "$dir/postinst" "$dir/prerm" "$dir/postrm"
}

build_deb() {
  arch=$1
  binary=$2
  deb_arch=$3
  root="$work/deb-$deb_arch"
  mkdir -p "$root/DEBIAN" "$root/opt/mirv-agent" "$root/etc/mirv-agent"
  install -m 0755 "$binary" "$root/opt/mirv-agent/mirv-agent"
  install -m 0600 "$placeholder" "$root/etc/mirv-agent/embedded-bootstrap.json"
  write_scripts "$root/DEBIAN"
  cat > "$root/DEBIAN/control" <<EOF
Package: mirv-agent
Version: $version
Section: admin
Priority: optional
Architecture: $deb_arch
Maintainer: MIRV <noreply@mirv.invalid>
Depends: ca-certificates
Description: MIRV Agent - outbound inventory agent
 Independent MIRV inventory agent with no inbound listeners.
EOF
  out="$output/mirv-agent_${version}_${deb_arch}.deb"
  if command -v dpkg-deb >/dev/null 2>&1; then
    dpkg-deb -Zgzip --build --root-owner-group "$root" "$out" >/dev/null
  else
    echo "dpkg-deb is required to build DEB packages" >&2
    exit 1
  fi
  echo "$out"
}

build_rpm() {
  arch=$1
  binary=$2
  rpm_arch=$3
  case "$version" in
    *-*)
      rpm_version=${version%%-*}
      rpm_release="${version#*-}.1"
      ;;
    *)
      rpm_version=$version
      rpm_release=1
      ;;
  esac
  top="$work/rpm-$rpm_arch"
  mkdir -p "$top/BUILD" "$top/RPMS" "$top/SOURCES" "$top/SPECS" "$top/SRPMS" "$top/root/opt/mirv-agent" "$top/root/etc/mirv-agent"
  install -m 0755 "$binary" "$top/root/opt/mirv-agent/mirv-agent"
  install -m 0600 "$placeholder" "$top/root/etc/mirv-agent/embedded-bootstrap.json"
  write_scripts "$top/scripts"
  cat > "$top/SPECS/mirv-agent.spec" <<EOF
Name: mirv-agent
Version: $rpm_version
Release: $rpm_release
Summary: MIRV Agent - outbound inventory agent
License: AGPL-3.0-or-later
Requires: ca-certificates
AutoReqProv: no

%description
Independent MIRV inventory agent with no inbound listeners.

%prep

%build

%install
mkdir -p %{buildroot}/opt/mirv-agent %{buildroot}/etc/mirv-agent
install -m 0755 $top/root/opt/mirv-agent/mirv-agent %{buildroot}/opt/mirv-agent/mirv-agent
install -m 0600 $top/root/etc/mirv-agent/embedded-bootstrap.json %{buildroot}/etc/mirv-agent/embedded-bootstrap.json

%post
if [ -x /opt/mirv-agent/mirv-agent ]; then
  if [ -f /etc/mirv-agent/bootstrap.json ]; then
    /opt/mirv-agent/mirv-agent install --bootstrap /etc/mirv-agent/bootstrap.json
  elif [ -f /etc/mirv-agent/embedded-bootstrap.json ] && ! grep -q '^MIRV-BOOTSTRAP-PLACEHOLDER-V1' /etc/mirv-agent/embedded-bootstrap.json; then
    /opt/mirv-agent/mirv-agent install --bootstrap /etc/mirv-agent/embedded-bootstrap.json
  else
    /opt/mirv-agent/mirv-agent install
  fi
  rm -f /etc/mirv-agent/embedded-bootstrap.json
fi

%preun
if [ "\$1" -eq 0 ] && [ -x /opt/mirv-agent/mirv-agent ]; then
  policy="\${MIRV_AGENT_UNINSTALL_CREDENTIALS:-preserve}"
  if [ "\$policy" = "revoke" ]; then
    /opt/mirv-agent/mirv-agent uninstall --credentials revoke
    rm -rf /etc/mirv-agent /var/lib/mirv-agent
  else
    /opt/mirv-agent/mirv-agent uninstall --credentials preserve
  fi
fi

%postun
if [ "\$1" -eq 0 ]; then
  rm -f /etc/systemd/system/mirv-agent.service \
    /etc/systemd/system/mirv-agent-update.path \
    /etc/systemd/system/mirv-agent-update.service \
    /etc/systemd/system/mirv-agent-smbios.path \
    /etc/systemd/system/mirv-agent-smbios.service \
    /etc/init.d/mirv-agent /etc/init.d/mirv-agent-updater /etc/init.d/mirv-agent-smbios
  if command -v systemctl >/dev/null 2>&1; then
    systemctl disable --now mirv-agent.service mirv-agent-update.path mirv-agent-smbios.path >/dev/null 2>&1 || true
    systemctl daemon-reload >/dev/null 2>&1 || true
  fi
  rm -rf /run/mirv-agent-smbios
  if [ "\${MIRV_AGENT_UNINSTALL_CREDENTIALS:-preserve}" = "revoke" ]; then
    rm -rf /etc/mirv-agent /var/lib/mirv-agent
  fi
fi

%files
/opt/mirv-agent/mirv-agent
/etc/mirv-agent/embedded-bootstrap.json
EOF
  if ! command -v rpmbuild >/dev/null 2>&1; then
    echo "rpmbuild is required to build RPM packages" >&2
    exit 1
  fi
  rpmbuild --target "$rpm_arch" --define "_topdir $top" --define "_binary_payload w9.gzdio" --define "__os_install_post %{nil}" --define "__strip /bin/true" \
    -bb "$top/SPECS/mirv-agent.spec" >/dev/null 2>&1 || {
      echo "rpmbuild failed for $rpm_arch" >&2
      exit 1
    }
  built=$(find "$top/RPMS" -name 'mirv-agent-*.rpm' | head -n 1)
  [ -n "$built" ] || { echo "rpmbuild did not produce a package" >&2; exit 1; }
  out="$output/$(basename "$built")"
  cp "$built" "$out"
  echo "$out"
}

case ",$formats," in
  *,deb,*) build_deb amd64 "$amd64" amd64; build_deb arm64 "$arm64" arm64 ;;
esac
case ",$formats," in
  *,rpm,*) build_rpm amd64 "$amd64" x86_64; build_rpm arm64 "$arm64" aarch64 ;;
esac
