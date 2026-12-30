#!/usr/bin/env bash
# TMS #381: verify the real published-line agent upgrade path
# 0.5.2 -> 0.5.5 -> 0.5.6 in an isolated container: self-update preserves
# registration/credentials and 0.5.6 acquires the privileged SMBIOS helper
# automatically (including the SysV host-integration refresh path).
set -euo pipefail
cd "$(dirname "$0")/.."
repo=$PWD
work=".work/agent-upgrade-056-$$"
container="mirv-upgrade-056-$$"
mkdir -p "$work/fixture"
cleanup() {
  if [[ "${MIRV_KEEP_WORK:-0}" != 1 ]]; then
    docker rm -f "$container" >/dev/null 2>&1 || true
    rm -rf "$repo/$work"
  fi
}
trap cleanup EXIT HUP INT TERM
fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "PASS: $*"; }

AGENT_IMAGE=${AGENT_IMAGE:-golang:1.26.12-bookworm@sha256:d82c8c8dab5c865232fec0667bc1d1e7796800739ec1cac0c9ba88dd744adeb0}
for tag in v0.5.2 v0.5.5; do
  git rev-parse -q --verify "refs/tags/$tag" >/dev/null || fail "required git tag $tag is missing (fetch tags/full history)"
done
mkdir -p .work/gocache .work/gomodcache "$work/old052" "$work/old055" "$work/0.5.2" "$work/0.5.5" "$work/0.5.6"
git archive v0.5.2 agent | tar -x -C "$work/old052"
git archive v0.5.5 agent | tar -x -C "$work/old055"

build_agent_from() {
  src_agent=$1 version=$2 out=$3
  docker run --rm -u "$(id -u):$(id -g)" \
    -e HOME=/work/.work -e GOCACHE=/work/.work/gocache -e GOMODCACHE=/work/.work/gomodcache \
    -v "$repo:/work" -w "/work/$src_agent" "$AGENT_IMAGE" sh -ec '
      CGO_ENABLED=0 go build -trimpath -buildvcs=false \
        -ldflags "-s -w -X github.com/mirivlad/MIRV/agent/internal/buildinfo.Version='"$version"' -X github.com/mirivlad/MIRV/agent/internal/buildinfo.Commit=test -X github.com/mirivlad/MIRV/agent/internal/buildinfo.BuildTime=2026-01-01T00:00:00Z -X github.com/mirivlad/MIRV/agent/internal/buildinfo.Artifact=mirv-agent-linux-amd64" \
        -o "/work/'"$out"'" ./cmd/mirv-agent
    '
}
build_agent_from "$work/old052/agent" 0.5.2 "$work/0.5.2/mirv-agent-linux-amd64"
build_agent_from "$work/old055/agent" 0.5.5 "$work/0.5.5/mirv-agent-linux-amd64"
build_agent_from "agent" 0.5.6 "$work/0.5.6/mirv-agent-linux-amd64"

python3 - "$repo/$work/fixture/DMI" <<'PY'
import struct, sys
def structure(stype, handle, fields, *strings):
    out = bytearray([stype, 4 + len(fields), handle & 0xff, (handle >> 8) & 0xff]) + fields
    for s in strings:
        out += s.encode() + b"\0"
    out += b"\0"
    return bytes(out)
def dimm(handle, size, locator):
    f = bytearray(0x24)
    struct.pack_into("<H", f, 0x08, size)
    f[0x0c] = 1
    f[0x0e] = 0x22
    struct.pack_into("<H", f, 0x11, 4800)
    return structure(17, handle, bytes(f), locator)
table = bytearray()
table += structure(0, 0, bytearray(0x0e))
table += dimm(1, 16384, "DIMM_A1")
table += dimm(2, 16384, "DIMM_B1")
table += dimm(3, 0, "DIMM_EMPTY")
table += structure(127, 0xffff, bytearray())
open(sys.argv[1], "wb").write(table)
PY
chmod 0400 "$work/fixture/DMI"

python3 - "$repo/$work" <<'PY'
import hashlib, json, os, sys
root = sys.argv[1]
releases = []
for version in ("0.5.2", "0.5.5", "0.5.6"):
    path = os.path.join(root, version, "mirv-agent-linux-amd64")
    data = open(path, "rb").read()
    releases.append({"version": version, "artifact": "mirv-agent-linux-amd64",
                     "os": "linux", "arch": "amd64",
                     "sha256": hashlib.sha256(data).hexdigest(), "size": len(data),
                     "min_version": "0.5.0", "published_at": "2026-01-01T00:00:00Z"})
json.dump({"schema_version": 1, "releases": releases},
          open(os.path.join(root, "manifest.json"), "w"), separators=(",", ":"))
PY

cat > "$repo/$work/stand.sh" <<'CONTAINER'
set -eu

export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
apt-get update -qq >/dev/null
apt-get install -y -qq --no-install-recommends curl python3 ca-certificates passwd init-system-helpers procps >/dev/null
W=/work/WORKDIR
KEY=mirvk_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
start_server() {
  update_version=$1
  rm -f /tmp/port
  if [ -n "${PORT:-}" ]; then
    python3 /work/tests/mirv-agent-fake-server.py --artifacts "$W" --port "$PORT" --port-file /tmp/port \
      --update-version "$update_version" --update-artifact mirv-agent-linux-amd64 >/tmp/fake.log 2>&1 &
  else
    python3 /work/tests/mirv-agent-fake-server.py --artifacts "$W" --port-file /tmp/port \
      --update-version "$update_version" --update-artifact mirv-agent-linux-amd64 >/tmp/fake.log 2>&1 &
  fi
  FAKE=$!
  for i in $(seq 1 80); do [ -s /tmp/port ] && break; sleep 0.1; done
  PORT=$(cat /tmp/port)
}
wait_condition() {
  desc=$1; shift
  for i in $(seq 1 160); do
    if "$@"; then return 0; fi
    sleep 0.5
  done
  echo "timeout waiting for $desc" >&2
  cat /tmp/fake.log >&2 || true
  curl -fsS "http://127.0.0.1:${PORT:-0}/__state" >&2 || true
  echo >&2
  cat /tmp/once.log >&2 || true
  cat /var/lib/mirv-agent/health.json >&2 || true
  echo >&2
  ps -ef >&2 || true
  return 1
}
start_server 0.5.5
sh /work/cmd/mirv/agent_artifacts/install.sh --url "http://127.0.0.1:$PORT" --key "$KEY" --format binary >/tmp/install.log
wait_condition "v0.5.2 snapshot" sh -c "curl -fsS http://127.0.0.1:$PORT/__state | grep -q '\"snapshots\": 1'"
[ "$(/opt/mirv-agent/mirv-agent version | awk '{print $1}')" = "0.5.2" ]
CRED_BEFORE=$(grep -o 'mirva_[A-Za-z0-9_-]*' /etc/mirv-agent/config.json | head -n 1)
AGENT_BEFORE=$(grep -o '"agent_id":"[^"]*"' /etc/mirv-agent/config.json | head -n 1)
wait_condition "update 0.5.2->0.5.5" sh -c "curl -fsS http://127.0.0.1:$PORT/__state | grep -q '\"update_reported\": true'"
[ "$(/opt/mirv-agent/mirv-agent version | awk '{print $1}')" = "0.5.5" ]
grep -q '"state":"succeeded"' /var/lib/mirv-agent/update-state.json
[ "$(grep -o 'mirva_[A-Za-z0-9_-]*' /etc/mirv-agent/config.json | head -n 1)" = "$CRED_BEFORE" ]
[ "$(grep -o '"agent_id":"[^"]*"' /etc/mirv-agent/config.json | head -n 1)" = "$AGENT_BEFORE" ]
# Advance the same fake server to the next authorized update release so the
# existing agent credential remains valid, then trigger a fresh snapshot.
curl -fsS "http://127.0.0.1:$PORT/__set-update/0.5.6" >/dev/null
su -s /bin/sh mirv-agent -c '/opt/mirv-agent/mirv-agent once --config /etc/mirv-agent/config.json --require-delivery' >/tmp/once.log 2>&1 || true
wait_condition "update 0.5.5->0.5.6" sh -c "curl -fsS http://127.0.0.1:$PORT/__state | grep -q '\"update_reported\": true'"
[ "$(/opt/mirv-agent/mirv-agent version | awk '{print $1}')" = "0.5.6" ]
# The new 0.5.6 agent triggers host-integration refresh through the old
# updater watcher; wait for the new SysV SMBIOS helper script and service.
wait_condition "SMBIOS host integration" test -x /etc/init.d/mirv-agent-smbios
[ -f /etc/systemd/system/mirv-agent-smbios.service ]
grep -q '"state":"succeeded"' /var/lib/mirv-agent/update-state.json
[ "$(grep -o 'mirva_[A-Za-z0-9_-]*' /etc/mirv-agent/config.json | head -n 1)" = "$CRED_BEFORE" ]
[ "$(grep -o '"agent_id":"[^"]*"' /etc/mirv-agent/config.json | head -n 1)" = "$AGENT_BEFORE" ]
python3 - <<'PY'
import json
cfg = json.load(open('/etc/mirv-agent/config.json'))
assert cfg['agent_id'] and cfg['credential'].startswith('mirva_')
PY
# Real unprivileged collection after upgrade uses the newly installed helper.
su -s /bin/sh mirv-agent -c '/opt/mirv-agent/mirv-agent once --config /etc/mirv-agent/config.json' >/tmp/collect.log 2>&1 || true
su -s /bin/sh mirv-agent -c '/opt/mirv-agent/mirv-agent collect' > /tmp/snap-upgrade.json
python3 - <<'PY'
import json
s = json.load(open('/tmp/snap-upgrade.json'))
mods = s['sections']['memory']['modules']
assert [m['locator'] for m in mods] == ['DIMM_A1', 'DIMM_B1'], mods
assert not any(w.get('code') == 'collector.smbios_unavailable' for w in s.get('warnings', [])), s.get('warnings')
PY
ps -eo user:20,args | grep -Eq '^mirv-agent +/opt/mirv-agent/mirv-agent run'
kill "$FAKE" || true
echo "upgrade 0.5.2->0.5.5->0.5.6 passed"
CONTAINER
sed -i "s#WORKDIR#$work#g" "$repo/$work/stand.sh"
chmod 0755 "$repo/$work/stand.sh"
if ! docker run --rm --name "$container" --privileged \
  -v "$repo:/work" \
  -v "$repo/$work/fixture:/sys/firmware/dmi/tables:ro" \
  -v "$repo/$work/stand.sh:/tmp/stand.sh:ro" \
  "$AGENT_IMAGE" sh /tmp/stand.sh 2>&1 | tee "$repo/$work/run.log"; then
  tail -120 "$repo/$work/run.log" >&2
  fail "agent upgrade 0.5.2->0.5.5->0.5.6 failed"
fi
grep -q 'upgrade 0.5.2->0.5.5->0.5.6 passed' "$repo/$work/run.log" || fail "agent upgrade log incomplete"
pass "real 0.5.2 -> 0.5.5 -> 0.5.6 self-update preserved registration and installed/activated the privileged SMBIOS helper"
