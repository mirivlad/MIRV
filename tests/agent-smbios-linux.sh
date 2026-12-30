#!/usr/bin/env bash
# TMS #381: isolated unprivileged Linux agent + privileged oneshot SMBIOS
# helper stand. Uses a synthetic DMI fixture mounted over /sys/firmware/dmi/tables
# in a disposable container; never reads or changes the host DMI or services.
set -euo pipefail
cd "$(dirname "$0")/.."
repo=$PWD
work=".work/agent-smbios-e2e-$$"
container="mirv-smbios-e2e-$$"
mkdir -p "$work/fixture"
cleanup() {
  docker rm -f "$container" >/dev/null 2>&1 || true
  rm -rf "$repo/$work"
}
trap cleanup EXIT HUP INT TERM
fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "PASS: $*"; }

AGENT_IMAGE=${AGENT_IMAGE:-golang:1.26.12-bookworm@sha256:d82c8c8dab5c865232fec0667bc1d1e7796800739ec1cac0c9ba88dd744adeb0}
mkdir -p .work/agent-smbios-gocache .work/agent-smbios-gomodcache
docker run --rm -u "$(id -u):$(id -g)" \
  -e HOME=/work/.work -e GOCACHE=/work/.work/agent-smbios-gocache -e GOMODCACHE=/work/.work/agent-smbios-gomodcache \
  -v "$repo:/work" -w /work/agent "$AGENT_IMAGE" sh -ec '
    CGO_ENABLED=0 go build -trimpath -buildvcs=false \
      -ldflags "-s -w -X github.com/mirivlad/MIRV/agent/internal/buildinfo.Version=0.5.6 -X github.com/mirivlad/MIRV/agent/internal/buildinfo.Commit=test -X github.com/mirivlad/MIRV/agent/internal/buildinfo.BuildTime=2026-01-01T00:00:00Z -X github.com/mirivlad/MIRV/agent/internal/buildinfo.Artifact=mirv-agent-linux-amd64" \
      -o /work/'"$work"'/mirv-agent ./cmd/mirv-agent
  ' || fail "agent build failed"

python3 - "$repo/$work/fixture/DMI" <<'PY'
import struct, sys

def structure(stype, handle, fields, *strings):
    length = 4 + len(fields)
    out = bytearray([stype, length, handle & 0xff, (handle >> 8) & 0xff]) + fields
    for s in strings:
        out += s.encode() + b"\0"
    out += b"\0"
    return bytes(out)

def dimm(handle, size_code, extended, locator, strings):
    f = bytearray(0x24)
    struct.pack_into("<H", f, 0x08, size_code)
    f[0x0C] = 1 if locator else 0
    f[0x0E] = 0x22  # DDR5
    struct.pack_into("<H", f, 0x11, 4800)
    struct.pack_into("<I", f, 0x18, extended)
    return structure(17, handle, bytes(f), *strings)

table = bytearray()
table += structure(0, 0, bytearray(0x0e))  # no strings -> double NUL
table += dimm(1, 8192, 0, "DIMM_A1", ["DIMM_A1"])
table += dimm(2, 0x9000, 0, "DIMM_A2", ["DIMM_A2"])  # 4096 KiB
table += dimm(3, 0x7fff, 65536, "DIMM_B1", ["DIMM_B1"])  # extended 64 GiB
table += dimm(4, 0, 0, "DIMM_EMPTY", ["DIMM_EMPTY"])  # empty slot
table += structure(127, 0xffff, bytearray())
open(sys.argv[1], "wb").write(table)
PY
chmod 0400 "$work/fixture/DMI"

cat > "$repo/$work/stand.sh" <<'CONTAINER'
set -eu
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
install -d -m 0755 /opt/mirv-agent
install -m 0755 /tmp/mirv-agent /opt/mirv-agent/mirv-agent
/opt/mirv-agent/mirv-agent install --no-start
test -f /etc/systemd/system/mirv-agent-smbios.service
test -f /etc/systemd/system/mirv-agent-smbios.path
test -x /etc/init.d/mirv-agent-smbios
test ! -e /etc/mirv-agent/config.json
/etc/init.d/mirv-agent-smbios start
# The collector subcommand refuses to run as the unprivileged agent.
su -s /bin/sh mirv-agent -c '/opt/mirv-agent/mirv-agent smbios-collect >/dev/null 2>&1' && exit 1 || true
# Real unprivileged collection reaches the root helper through the fixed
# request/result files.
su -s /bin/sh mirv-agent -c '/opt/mirv-agent/mirv-agent collect' > /tmp/snap-ok.json
python3 - <<'PY'
import json
s = json.load(open("/tmp/snap-ok.json"))
mem = s["sections"]["memory"]
mods = mem["modules"]
assert len(mods) == 3, mods
assert [m["locator"] for m in mods] == ["DIMM_A1", "DIMM_A2", "DIMM_B1"], mods
assert mods[0]["size_bytes"] == 8192 * 1024 * 1024, mods[0]
assert mods[1]["size_bytes"] == 4096 * 1024, mods[1]
assert mods[2]["size_bytes"] == 65536 * 1024 * 1024, mods[2]
assert all("manufacturer" not in m and "serial_number" not in m for m in mods), mods
assert not any(w.get("code") == "collector.smbios_unavailable" for w in s.get("warnings", [])), s.get("warnings")
PY
[ "$(stat -c '%a:%U:%G' /run/mirv-agent-smbios)" = '750:root:mirv-agent' ]
[ "$(stat -c '%a:%U:%G' /run/mirv-agent-smbios/result.json)" = '640:root:mirv-agent' ]
su -s /bin/sh mirv-agent -c 'test ! -w /run/mirv-agent-smbios/result.json && test ! -w /run/mirv-agent-smbios'
# Stopping the helper makes the next collection fail honestly and fresh (the
# old result nonce cannot satisfy the new request).
/etc/init.d/mirv-agent-smbios stop
su -s /bin/sh mirv-agent -c '/opt/mirv-agent/mirv-agent collect' > /tmp/snap-unavailable.json
python3 - <<'PY'
import json
s = json.load(open("/tmp/snap-unavailable.json"))
assert s["sections"]["memory"]["modules"] == [], s["sections"]["memory"]
assert any(w.get("code") == "collector.smbios_unavailable" for w in s.get("warnings", [])), s.get("warnings")
PY
# Starting it again produces fresh modules on the next collection.
/etc/init.d/mirv-agent-smbios start
su -s /bin/sh mirv-agent -c '/opt/mirv-agent/mirv-agent collect' > /tmp/snap-fresh.json
python3 - <<'PY'
import json
s = json.load(open("/tmp/snap-fresh.json"))
assert len(s["sections"]["memory"]["modules"]) == 3, s["sections"]["memory"]
PY
# Simulate the older 0.5.5 self-update layout where only the fixed root
# update watcher exists: SMBIOS requests must still work through the fallback
# protected state-directory result without dedicated SMBIOS units.
mkdir -p /etc/mirv-agent
cat > /etc/mirv-agent/config.json <<'JSON'
{"server_url":"http://127.0.0.1:1","agent_id":"11111111-1111-4111-8111-111111111111","org_id":"22222222-2222-4222-8222-222222222222","credential":"mirva_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","queue_path":"/var/lib/mirv-agent/queue.json","config_revision":1,"verify_tls":true,"enabled":true,"log_level":"info"}
JSON
chown mirv-agent:mirv-agent /etc/mirv-agent/config.json
chmod 0600 /etc/mirv-agent/config.json
/etc/init.d/mirv-agent-smbios stop
rm -f /etc/init.d/mirv-agent-smbios /etc/systemd/system/mirv-agent-smbios.path /etc/systemd/system/mirv-agent-smbios.service
rm -f /run/mirv-agent-smbios/result.json
/etc/init.d/mirv-agent-updater start
su -s /bin/sh mirv-agent -c '/opt/mirv-agent/mirv-agent collect' > /tmp/snap-fallback.json
python3 - <<'PY'
import json
s = json.load(open("/tmp/snap-fallback.json"))
assert len(s["sections"]["memory"]["modules"]) == 3, s["sections"]["memory"]
assert not any(w.get("code") == "collector.smbios_unavailable" for w in s.get("warnings", [])), s.get("warnings")
PY
[ "$(stat -c '%a:%U:%G' /var/lib/mirv-agent/smbios-result.json)" = '640:root:mirv-agent' ]
[ ! -e /var/lib/mirv-agent/update-handoff ]
/etc/init.d/mirv-agent-updater stop
/opt/mirv-agent/mirv-agent uninstall --credentials preserve
test ! -e /etc/systemd/system/mirv-agent-smbios.service
test ! -e /etc/systemd/system/mirv-agent-smbios.path
test ! -e /etc/init.d/mirv-agent-smbios
test ! -e /run/mirv-agent-smbios
test ! -e /var/lib/mirv-agent/smbios-result.json
echo "smbios stand passed"
CONTAINER
chmod 0755 "$repo/$work/stand.sh"
docker run -d --name "$container" --privileged --network none \
  -v "$repo/$work/fixture:/sys/firmware/dmi/tables:ro" \
  -v "$repo/$work/mirv-agent:/tmp/mirv-agent:ro" \
  -v "$repo/$work/stand.sh:/tmp/stand.sh:ro" \
  "$AGENT_IMAGE" sleep infinity >/dev/null
if ! docker exec "$container" sh /tmp/stand.sh 2>&1 | tee "$repo/$work/run.log"; then
  tail -100 "$repo/$work/run.log" >&2
  fail "unprivileged Linux SMBIOS stand failed"
fi
grep -q 'smbios stand passed' "$repo/$work/run.log" || fail "smbios stand incomplete"
pass "real unprivileged Linux agent + root oneshot SMBIOS helper, freshness/failure diagnostics, permissions and uninstall cleanup"
