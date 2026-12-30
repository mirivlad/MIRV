#!/usr/bin/env bash
# End-to-end smoke for preconfigured agent packages served by MIRV (TMS #352).
# Requires MIRV_TEST_IMAGE to be an image with embedded release artifacts.
set -euo pipefail
cd "$(dirname "$0")/.."
repo=$PWD
image=${MIRV_TEST_IMAGE:?MIRV_TEST_IMAGE is required}
if [[ -z "${MIRV_EXPECT_VERSION:-}" ]]; then
  MIRV_EXPECT_VERSION=$(docker image inspect "$image" --format '{{index .Config.Labels "org.opencontainers.image.version"}}')
fi
version=${MIRV_EXPECT_VERSION#v}
[[ -n "$version" && "$version" != "<no value>" ]] || { echo "FAIL: release version label is required" >&2; exit 1; }
project="mirv-pkg-smoke-$$"
work=".work/agent-packages-smoke-$$"
helper_base="mirv-pkg-helper-base-$$"
helper_build="${helper_base}-build"
export MIRV_IMAGE="$image"
export MIRV_DB_PASSWORD="$(openssl rand -hex 24)"
export MIRV_DB_OWNER_PASSWORD="$(openssl rand -hex 24)"
export MIRV_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
export MIRV_PUBLIC_ORIGIN="http://127.0.0.1:$MIRV_PORT"
export MIRV_BIND=127.0.0.1
export MIRV_ADMIN_PW="$(openssl rand -hex 24)"
dc=(docker compose -p "$project" -f compose.yaml)
owner_sql() {
  "${dc[@]}" exec -T -e PGPASSWORD="$MIRV_DB_OWNER_PASSWORD" db psql -X -h 127.0.0.1 -U mirv_owner -d mirv -v ON_ERROR_STOP=1 -At "$@"
}
containers=("$helper_build")
cleanup() {
  for name in "${containers[@]}"; do docker rm -f "$name" >/dev/null 2>&1 || true; done
  "${dc[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
  docker image rm -f "$helper_base" >/dev/null 2>&1 || true
  rm -rf "$repo/$work"
}
trap cleanup EXIT HUP INT TERM
fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "PASS: $*"; }

AGENT_IMAGE=${AGENT_IMAGE:-golang:1.26.12-bookworm@sha256:d82c8c8dab5c865232fec0667bc1d1e7796800739ec1cac0c9ba88dd744adeb0}
"${dc[@]}" up --no-build --pull never -d --wait --wait-timeout 120
printf '{"username":"rootadmin","password":"%s"}' "$MIRV_ADMIN_PW" | "${dc[@]}" run --rm --no-deps -T migrate bootstrap >/dev/null
mkdir -p "$work/packages"

python3 - "$MIRV_PUBLIC_ORIGIN" "$MIRV_ADMIN_PW" "$work" "$version" <<'PY' || fail "package download API checks failed"
import json, os, sys, urllib.error, urllib.request, http.cookiejar, uuid
base, pw, work, expected_version = sys.argv[1:]
jar = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
def req(path, method='GET', payload=None, csrf=False, raw=False):
    headers, data = {}, None
    if payload is not None:
        data = json.dumps(payload).encode()
        headers['Content-Type'] = 'application/json'
    if csrf:
        headers.update({'Origin': base, 'X-MIRV-CSRF': '1'})
    request = urllib.request.Request(base + path, data=data, headers=headers, method=method)
    try:
        with op.open(request, timeout=120) as response:
            body = response.read()
            return response.status, (body if raw else json.loads(body)), dict(response.headers)
    except urllib.error.HTTPError as error:
        return error.code, error.read(), dict(error.headers)
assert req('/api/v1/auth/login', 'POST', {'username': 'rootadmin', 'password': pw}, csrf=True)[0] == 200
status, org, _ = req('/api/v1/organizations', 'POST', {'name': 'Package smoke ' + uuid.uuid4().hex[:6], 'request_key': 'org-' + uuid.uuid4().hex[:10]}, csrf=True)
assert status == 200
status, key, _ = req('/api/v1/agents/registration-keys', 'POST', {'scope': 'org', 'org_id': org['id'], 'label': 'package key', 'binding': {}, 'request_key': 'key-' + uuid.uuid4().hex[:10]}, csrf=True)
assert status == 200 and key['secret'].startswith('mirvk_')
secret = key['secret']
status, options, _ = req('/api/v1/mirv-agent/install-options')
assert status == 200 and options['version'] == expected_version and options['server_url'] == base
expected = {'linux-deb-amd64', 'linux-deb-arm64', 'linux-rpm-amd64', 'linux-rpm-arm64', 'windows-exe', 'windows-msi-modern', 'windows-msi-legacy'}
downloads = {d['id']: d for d in options['downloads']}
assert set(downloads) == expected and all(d['available'] for d in options['downloads'])
ext = {'deb': '.deb', 'rpm': '.rpm', 'exe': '.exe', 'msi': '.msi'}
for variant, item in downloads.items():
    assert 'key' not in item['href'].lower() and 'mode=' not in item['href']
    status, body, headers = req(item['href'], raw=True)
    assert status == 200, (variant, status, body[:120])
    assert headers.get('Cache-Control') == 'no-store'
    assert 'pending' in headers.get('Content-Disposition', '') and 'mirv-agent-' + expected_version in headers.get('Content-Disposition', '')
    open(os.path.join(work, 'packages', 'keyless-' + variant + ext[item['format']]), 'wb').write(body)
for variant in sorted(expected):
    status, body, headers = req('/api/v1/agents/install-packages', 'POST', {'variant': variant, 'key': secret, 'org_id': org['id']}, csrf=True, raw=True)
    assert status == 200, (variant, status, body[:120])
    assert headers.get('Cache-Control') == 'no-store'
    assert secret not in json.dumps(headers) and secret not in headers.get('Content-Disposition', '')
    open(os.path.join(work, 'packages', 'auto-' + variant + ext[variant.split('-')[1]]), 'wb').write(body)
status, body, _ = req('/api/v1/agents/install-packages', 'POST', {'variant': 'linux-deb-amd64', 'key': 'mirvk_' + 'A' * 43, 'org_id': org['id']}, csrf=True)
assert status == 401 and json.loads(body)['error'] == 'invalid_registration_key', (status, body)
status, org2, _ = req('/api/v1/organizations', 'POST', {'name': 'Package smoke B ' + uuid.uuid4().hex[:6], 'request_key': 'orgb-' + uuid.uuid4().hex[:10]}, csrf=True)
assert status == 200
status, body, _ = req('/api/v1/agents/install-packages', 'POST', {'variant': 'linux-deb-amd64', 'key': secret, 'org_id': org2['id']}, csrf=True)
assert status == 400 and json.loads(body)['error'] == 'invalid_input', (status, body)
status, body, headers = req('/api/v1/agents/install-packages', 'POST', {'variant': 'linux-deb-amd64', 'key': secret}, csrf=True, raw=True)
assert status == 200 and headers.get('Cache-Control') == 'no-store' and secret not in json.dumps(headers) and secret not in headers.get('Content-Disposition', ''), (status, headers)
status, inst, _ = req('/api/v1/agents/registration-keys', 'POST', {'scope': 'instance', 'label': 'instance package key', 'binding': {}, 'request_key': 'inst-' + uuid.uuid4().hex[:10]}, csrf=True)
assert status == 200 and inst['secret'].startswith('mirvk_')
status, body, _ = req('/api/v1/agents/install-packages', 'POST', {'variant': 'linux-deb-amd64', 'key': inst['secret']}, csrf=True)
assert status == 400 and json.loads(body)['error'] == 'organization_required', (status, body)
status, body, headers = req('/api/v1/agents/install-packages', 'POST', {'variant': 'linux-deb-amd64', 'key': inst['secret'], 'org_id': org['id']}, csrf=True, raw=True)
assert status == 200 and headers.get('Cache-Control') == 'no-store' and inst['secret'] not in json.dumps(headers), (status, headers)
status, revoked, _ = req('/api/v1/agents/registration-keys', 'POST', {'scope': 'org', 'org_id': org['id'], 'label': 'revoked package key', 'binding': {}, 'request_key': 'rev-' + uuid.uuid4().hex[:10]}, csrf=True)
assert status == 200
status, _, _ = req('/api/v1/agents/registration-keys/' + revoked['id'] + '/revoke', 'POST', {'request_key': 'revr-' + uuid.uuid4().hex[:10]}, csrf=True)
assert status == 200
status, body, _ = req('/api/v1/agents/install-packages', 'POST', {'variant': 'linux-deb-amd64', 'key': revoked['secret']}, csrf=True)
assert status == 401 and json.loads(body)['error'] == 'invalid_registration_key', (status, body)
status, expired, _ = req('/api/v1/agents/registration-keys', 'POST', {'scope': 'org', 'org_id': org['id'], 'label': 'expired package key', 'binding': {}, 'expires_at': '2020-01-01T00:00:00Z', 'request_key': 'exp-' + uuid.uuid4().hex[:12]}, csrf=True)
assert status == 200
status, body, _ = req('/api/v1/agents/install-packages', 'POST', {'variant': 'linux-deb-amd64', 'key': expired['secret']}, csrf=True)
assert status == 401 and json.loads(body)['error'] == 'invalid_registration_key', (status, body)
status, exhausted, _ = req('/api/v1/agents/registration-keys', 'POST', {'scope': 'org', 'org_id': org['id'], 'label': 'exhausted package key', 'binding': {}, 'max_uses': 1, 'request_key': 'exh-' + uuid.uuid4().hex[:12]}, csrf=True)
assert status == 200
enroll_body = json.dumps({'schema_version': 1, 'registration_key': exhausted['secret'],
    'binding': {'org_id': org['id'], 'department_id': None, 'location_id': None},
    'hostname': 'pkg-key-consumer-' + uuid.uuid4().hex[:8], 'os': 'linux', 'arch': 'amd64',
    'agent_version': expected_version, 'capabilities': ['snapshot_v1', 'offline_collect', 'self_update_v1'],
    'nonce': 'nonce' + uuid.uuid4().hex}).encode()
enroll_req = urllib.request.Request(base + '/api/v1/mirv-agent/enroll', data=enroll_body,
    headers={'Content-Type': 'application/json'}, method='POST')
with urllib.request.build_opener().open(enroll_req, timeout=30) as response:
    assert response.status == 201
status, body, _ = req('/api/v1/agents/install-packages', 'POST', {'variant': 'linux-deb-amd64', 'key': exhausted['secret']}, csrf=True)
assert status == 401 and json.loads(body)['error'] == 'invalid_registration_key', (status, body)
import struct, zlib
for exe_path in (os.path.join(work, 'packages', 'keyless-windows-exe.exe'), os.path.join(work, 'packages', 'auto-windows-exe.exe')):
    raw = open(exe_path, 'rb').read()
    signature = bytes.fromhex('efbeadde') + b'NullsoftInst'
    start = 0
    valid = False
    while True:
        at = raw.find(signature, start)
        if at < 4:
            break
        header = at - 4
        flags = struct.unpack_from('<I', raw, header)[0]
        following = struct.unpack_from('<I', raw, at + 20)[0]
        if flags & ~0xf == 0 and flags & 4 == 0 and header + following == len(raw):
            assert zlib.crc32(raw[512:-4]) & 0xffffffff == struct.unpack_from('<I', raw, len(raw) - 4)[0], 'NSIS CRC mismatch'
            valid = True
            break
        start = at + 1
    assert valid, 'NSIS header/CRC not found'
    assert b'MIRV-BOOTSTRAP-PLACEHOLDER-V1' not in raw
json.dump({'org': org['id'], 'secret': secret, 'base': base, 'pw': pw}, open(os.path.join(work, 'info.json'), 'w'))
print('PASS: install options and keyless/auto packages downloaded with no-store headers')
PY

# Build a reusable helper image with package tools once; all test containers are disposable.
docker run --name "$helper_build" "$AGENT_IMAGE" sh -ec 'apt-get update -qq >/dev/null && apt-get install -y -qq --no-install-recommends ca-certificates passwd init-system-helpers procps dpkg rpm cpio p7zip-full msitools >/dev/null' || fail "helper image build failed"
docker commit "$helper_build" "$helper_base" >/dev/null
docker rm -f "$helper_build" >/dev/null 2>&1 || true

# Windows packages: extract the patched bootstrap from EXE and MSI.
cat > "$work/verify-windows.sh" <<'SCRIPT'
set -eu
base_url=$1
secret=$2
check() { printf '%s' "$1" | grep -q "$2" || { echo "missing $2"; exit 1; }; }
for file in keyless-windows-exe.exe auto-windows-exe.exe; do
  rm -rf /tmp/exeout
  mkdir -p /tmp/exeout
  7z x -y -o/tmp/exeout "/work/$WORKDIR/packages/$file" >/dev/null
  boot=$(find /tmp/exeout -name bootstrap.json -exec cat {} \;)
  check "$boot" "\"server_url\":\"$base_url\""
  if [ "$file" = auto-windows-exe.exe ]; then check "$boot" "\"key\":\"$secret\""; else ! printf '%s' "$boot" | grep -q '"key"'; fi
done
for file in keyless-windows-msi-modern.msi keyless-windows-msi-legacy.msi auto-windows-msi-modern.msi auto-windows-msi-legacy.msi; do
  boot=$(msiinfo export "/work/$WORKDIR/packages/$file" Property | tr -d '\r' | awk -F '\t' '$1=="EMBEDDED_BOOTSTRAP"{print $2}' | base64 -d)
  check "$boot" "\"server_url\":\"$base_url\""
  case "$file" in auto-*) check "$boot" "\"key\":\"$secret\"" ;; *) ! printf '%s' "$boot" | grep -q '"key"' ;; esac
done
rm -rf /tmp/exeout
SCRIPT
secret=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["secret"])' "$work/info.json")
docker run --rm --network none -e WORKDIR="$work" -v "$repo:/work:ro" "$helper_base" sh "/work/$work/verify-windows.sh" "$MIRV_PUBLIC_ORIGIN" "$secret" || fail "Windows configured packages are invalid"
pass "Windows EXE/MSI keyless and auto packages embed the server URL and optional key"

# ARM64 packages contain the configured bootstrap and correct architecture metadata.
docker run --rm --network none -e WORKDIR="$work" -e VERSION="$version" -v "$repo:/work:ro" "$helper_base" sh -ec '
set -eu
W=/work/$WORKDIR/packages
for arch in arm64; do
  dpkg-deb --field "$W/keyless-linux-deb-$arch.deb" Architecture | grep -qx "$arch"
  dpkg-deb --field "$W/keyless-linux-deb-$arch.deb" Version | grep -qx "$VERSION"
  rm -rf /tmp/armdeb && dpkg-deb -x "$W/keyless-linux-deb-$arch.deb" /tmp/armdeb
  grep -q "\"arch\":\"$arch\"" /tmp/armdeb/etc/mirv-agent/embedded-bootstrap.json
  rm -rf /tmp/armdeb
done
rpm -qp --qf "%{ARCH} %{VERSION}\n" "$W/keyless-linux-rpm-arm64.rpm" | grep -qx "aarch64 $VERSION"
rpm2cpio "$W/keyless-linux-rpm-arm64.rpm" | cpio -i --to-stdout ./etc/mirv-agent/embedded-bootstrap.json 2>/dev/null | grep -q "\"arch\":\"arm64\""
' || fail "arm64 package metadata/bootstrap check failed"
pass "arm64 DEB/RPM packages carry configured bootstrap and architecture metadata"

wait_inventory() {
  python3 - "$MIRV_PUBLIC_ORIGIN" "$MIRV_ADMIN_PW" "$work/info.json" "$1" "$2" "$3" <<'PY'
import json, sys, time, urllib.request, urllib.error, http.cookiejar, uuid
base, pw, info_path, mode, agent_file, manual = sys.argv[1:]
info = json.load(open(info_path))
jar = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
def req(path, method='GET', payload=None, csrf=False):
    headers, data = {}, None
    if payload is not None:
        data = json.dumps(payload).encode(); headers['Content-Type'] = 'application/json'
    if csrf:
        headers.update({'Origin': base, 'X-MIRV-CSRF': '1'})
    request = urllib.request.Request(base + path, data=data, headers=headers, method=method)
    with op.open(request, timeout=30) as response:
        return json.loads(response.read())
req('/api/v1/auth/login', 'POST', {'username': 'rootadmin', 'password': pw}, csrf=True)
if mode == 'approve':
    pending = req('/api/v1/agents/enrollments?offset=0')
    assert len(pending) == 1, pending
    approved = req('/api/v1/agents/enrollments/' + pending[0]['id'] + '/approve', 'POST', {'org_id': info['org'], 'request_key': 'approve-' + uuid.uuid4().hex[:10]}, csrf=True)
    agent_id = approved['agent_id']
    assert not req('/api/v1/agents/enrollments?offset=0')
elif mode == 'auto':
    before = {a['id'] for a in req('/api/v1/agents?org_id=' + info['org'])}
    open(agent_file, 'w').write('\n'.join(before))
    sys.exit(0)
elif mode == 'find':
    before = set(open(agent_file).read().split())
    chosen = None
    for candidate in req('/api/v1/agents?org_id=' + info['org']):
        if candidate['id'] not in before:
            chosen = candidate['id']
            break
    assert chosen, 'new auto-registered agent not found'
    agent_id = chosen
else:
    agent_id = open(agent_file).read().strip()
deadline = time.time() + 90
while time.time() < deadline:
    detail = req('/api/v1/agents/' + agent_id)
    # A scheduler tick may materialize the next pending scheduled request at any
    # time; the first successful inventory is therefore exposed separately from
    # the latest (possibly pending) request.
    inv = detail.get('latest_successful_inventory_request') or {}
    if detail.get('last_inventory_at') and inv.get('state') == 'succeeded':
        assert detail.get('latest_snapshot'), detail
        assert inv.get('snapshot_sample_id'), detail
        assert inv.get('result_linked') is True, detail
        assert isinstance(detail.get('latest_inventory_linked_assets'), list)
        assert isinstance(detail.get('latest_inventory_discovered'), list)
        if manual == 'manual':
            path = '/api/v1/agents/' + agent_id + '/requests'
            created = req(path, 'POST', {'kind': 'inventory', 'reason': 'manual', 'payload': {}, 'request_key': 'manual-' + uuid.uuid4().hex[:10]}, csrf=True)
            request_id = created['request_id']
            manual_deadline = time.time() + 180
            while time.time() < manual_deadline:
                fresh = req('/api/v1/agents/' + agent_id)
                successful = fresh.get('latest_successful_inventory_request') or {}
                if successful.get('id') == request_id and successful.get('state') == 'succeeded':
                    assert successful.get('result_linked') is True, fresh
                    print('inventory and manual run succeeded for', agent_id)
                    open(agent_file, 'w').write(agent_id)
                    sys.exit(0)
                time.sleep(1)
            raise SystemExit('timeout waiting manual inventory: ' + json.dumps(successful))
        print('inventory succeeded for', agent_id)
        open(agent_file, 'w').write(agent_id)
        sys.exit(0)
    time.sleep(1)
raise SystemExit('timeout waiting inventory: ' + json.dumps(detail))
PY
}

# 1. Keyless DEB install, pending approval, automatic service enrollment and manual run.
helper="mirv-pkg-deb-keyless-$$"; containers+=("$helper")
docker run -d --name "$helper" --network host -v "$repo:/work:ro" -w /work "$helper_base" sleep 900 >/dev/null
docker exec "$helper" sh -ec 'apt-get install -y /work/'"$work"'/packages/keyless-linux-deb-amd64.deb >/tmp/i.log 2>&1 || { cat /tmp/i.log; exit 1; }; test -f /etc/mirv-agent/pending-enrollment.json; test -f /etc/mirv-agent/identity.json; test ! -e /etc/mirv-agent/config.json; test ! -e /etc/mirv-agent/embedded-bootstrap.json; test ! -e /etc/mirv-agent/bootstrap.json; pgrep -f "^/opt/mirv-agent/mirv-agent run" >/dev/null; test "$(ps -o user= -p "$(pgrep -f "^/opt/mirv-agent/mirv-agent run" | head -n1)" | tr -d " ")" = mirv-agent' || fail "keyless DEB installation did not leave pending service state"
wait_inventory approve "$work/keyless-agent.txt" manual || fail "keyless DEB approval/inventory failed"
docker exec "$helper" sh -ec 'test -f /etc/mirv-agent/config.json; test ! -e /etc/mirv-agent/pending-enrollment.json; test "$(stat -c %a /etc/mirv-agent/config.json)" = 600; test "$(stat -c %U /etc/mirv-agent/config.json)" = mirv-agent; test "$(stat -c %a /etc/mirv-agent/identity.json)" = 600; pgrep -f "^/opt/mirv-agent/mirv-agent run" >/dev/null' || fail "keyless DEB post-approval state invalid"
docker rm -f "$helper" >/dev/null 2>&1 || true
pass "keyless DEB install: service starts pending, admin approval enrolls, inventory and manual run succeed"

# 2. Auto-key DEB install, immediate enrollment and key not left in URL/config/logs.
helper="mirv-pkg-deb-auto-$$"; containers+=("$helper")
docker run -d --name "$helper" --network host -v "$repo:/work:ro" -w /work "$helper_base" sleep 900 >/dev/null
wait_inventory auto "$work/auto-before.txt" no-manual
docker exec "$helper" sh -ec 'apt-get install -y /work/'"$work"'/packages/auto-linux-deb-amd64.deb >/tmp/i.log 2>&1 || { cat /tmp/i.log; exit 1; }; test -f /etc/mirv-agent/config.json; test ! -e /etc/mirv-agent/embedded-bootstrap.json; test ! -e /etc/mirv-agent/bootstrap.json; test ! -e /etc/mirv-agent/pending-enrollment.json; test "$(stat -c %a /etc/mirv-agent/config.json)" = 600; ! grep -R "mirvk_" /etc/mirv-agent >/dev/null; pgrep -f "^/opt/mirv-agent/mirv-agent run" >/dev/null' || fail "auto-key DEB installation state invalid"
wait_inventory find "$work/auto-before.txt" no-manual || { docker exec "$helper" sh -ec 'cat /var/lib/mirv-agent/health.json 2>/dev/null || true; ls -l /etc/mirv-agent /var/lib/mirv-agent 2>/dev/null || true' || true; fail "auto-key DEB enrollment/inventory failed"; }
docker exec "$helper" sh -ec 'pgrep -af "^/opt/mirv-agent/mirv-agent run" | grep -q "mirvk_" && exit 1 || exit 0' || fail "registration key present in process arguments"
docker rm -f "$helper" >/dev/null 2>&1 || true
pass "auto-key DEB install: registration succeeds immediately, key not retained and inventory succeeds"

# 3. Keyless RPM install, pending approval and inventory.
helper="mirv-pkg-rpm-keyless-$$"; containers+=("$helper")
docker run -d --name "$helper" --network host -v "$repo:/work:ro" -w /work "$helper_base" sleep 900 >/dev/null
docker exec -e VERSION="$version" "$helper" sh -ec 'rpm -ivh --nodeps /work/'"$work"'/packages/keyless-linux-rpm-amd64.rpm >/tmp/i.log 2>&1 || { cat /tmp/i.log; exit 1; }; test -f /etc/mirv-agent/pending-enrollment.json; test -f /etc/mirv-agent/identity.json; test ! -e /etc/mirv-agent/config.json; test ! -e /etc/mirv-agent/embedded-bootstrap.json; pgrep -f "^/opt/mirv-agent/mirv-agent run" >/dev/null; rpm -q --qf "%{VERSION}" mirv-agent | grep -qx "$VERSION"' || fail "keyless RPM installation did not leave pending service state"
wait_inventory approve "$work/rpm-agent.txt" no-manual || fail "keyless RPM approval/inventory failed"
docker exec "$helper" sh -ec 'test -f /etc/mirv-agent/config.json; test ! -e /etc/mirv-agent/pending-enrollment.json; test "$(stat -c %a /etc/mirv-agent/config.json)" = 600; test "$(stat -c %U /etc/mirv-agent/config.json)" = mirv-agent; pgrep -f "^/opt/mirv-agent/mirv-agent run" >/dev/null' || fail "keyless RPM post-approval state invalid"
docker rm -f "$helper" >/dev/null 2>&1 || true
pass "keyless RPM install: service starts pending, approval enrolls, inventory and manual run succeed"

# 4. A transient 429 during the first keyless enrollment preserves protected
# pending state and service, survives a restart, and retries automatically.
helper="mirv-pkg-deb-retry-$$"; containers+=("$helper")
owner_sql <<'SQL'
DELETE FROM mirv_agent.enrollments WHERE hostname LIKE 'retry-cap-%';
INSERT INTO mirv_agent.enrollments(identity_digest,public_key,hostname,os,arch,agent_version,capabilities,status,last_request_at,updated_at,created_at)
SELECT sha256(decode(md5('retry-cap-a'||i)||md5('retry-cap-b'||i),'hex')),
 decode(md5('retry-cap-a'||i)||md5('retry-cap-b'||i),'hex'),
 'retry-cap-'||lpad(i::text,3,'0'),'linux','amd64','0.5.2','["snapshot_v1"]'::jsonb,'pending',
 clock_timestamp(),clock_timestamp(),clock_timestamp()
FROM generate_series(1,GREATEST(0,500-(SELECT count(*) FROM mirv_agent.enrollments WHERE status='pending'))) i;
SQL
retry_pending=$(owner_sql -c "SELECT count(*) FROM mirv_agent.enrollments WHERE status='pending'")
test "$retry_pending" = 500 || fail "retry fixture pending count is $retry_pending, want 500"
docker run -d --init --name "$helper" --hostname "retry-agent-$$" --network host -v "$repo:/work:ro" -w /work "$helper_base" sleep 900 >/dev/null || fail "retry helper container failed"
docker exec "$helper" sh -ec 'apt-get install -y /work/'"$work"'/packages/keyless-linux-deb-amd64.deb >/tmp/i.log 2>&1 || { cat /tmp/i.log; exit 1; }; test -f /etc/mirv-agent/pending-enrollment.json; test -f /etc/mirv-agent/identity.json; test ! -e /etc/mirv-agent/config.json; test ! -e /etc/mirv-agent/embedded-bootstrap.json; pgrep -f "^/opt/mirv-agent/mirv-agent run" >/dev/null; test "$(stat -c %a /etc/mirv-agent/pending-enrollment.json)" = 600; test "$(stat -c %U /etc/mirv-agent/pending-enrollment.json)" = mirv-agent; test "$(stat -c %a /etc/mirv-agent/identity.json)" = 600' || fail "keyless 429 DEB installation did not preserve pending service state"
agent_host=$(docker exec "$helper" hostname)
identity_hash=$(docker exec "$helper" sha256sum /etc/mirv-agent/identity.json | awk '{print $1}')
pending_before=$(docker exec "$helper" cat /etc/mirv-agent/pending-enrollment.json)
retry_rows=$(owner_sql -c "SELECT count(*) FROM mirv_agent.enrollments WHERE hostname='$agent_host'")
test "$retry_rows" = 0 || fail "unexpected enrollment row before retry: host=$agent_host count=$retry_rows"
challenges_before=$(owner_sql -c "SELECT count(*) FROM mirv_agent.enroll_challenges") || fail "challenge count query failed"
python3 - "$pending_before" <<'PY'
import json, sys, time
from datetime import datetime
state = json.loads(sys.argv[1])
assert state.get("schema_version") == 1, state
retry_at = datetime.fromisoformat(state["retry_at"].replace("Z", "+00:00"))
assert retry_at.timestamp() > time.time() - 1, state
PY
docker exec "$helper" /etc/init.d/mirv-agent restart >/dev/null || { docker exec "$helper" cat /etc/mirv-agent/pending-enrollment.json 2>/dev/null || true; fail "keyless 429 service restart failed"; }
sleep 1
docker exec "$helper" sh -ec 'pgrep -f "^/opt/mirv-agent/mirv-agent run" >/dev/null' || fail "keyless 429 service not running after restart"
test "$(docker exec "$helper" sha256sum /etc/mirv-agent/identity.json | awk '{print $1}')" = "$identity_hash" || fail "identity changed across restart"
test "$(docker exec "$helper" cat /etc/mirv-agent/pending-enrollment.json)" = "$pending_before" || fail "pending state changed before retry_at"
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.enroll_challenges")" = "$challenges_before" || fail "service retried before retry_at"
python3 - "$pending_before" <<'PY'
import json, sys, time
from datetime import datetime
state = json.loads(sys.argv[1])
retry_at = datetime.fromisoformat(state["retry_at"].replace("Z", "+00:00"))
delay = retry_at.timestamp() - time.time() - 2
if delay > 0:
    time.sleep(delay)
PY
owner_sql -c "DELETE FROM mirv_agent.enrollments WHERE hostname LIKE 'retry-cap-%'"
pending_created=0
for i in $(seq 1 30); do
  if [ "$(owner_sql -c "SELECT count(*) FROM mirv_agent.enrollments WHERE hostname='$agent_host' AND status='pending'")" = 1 ]; then pending_created=1; break; fi
  sleep 1
done
test "$pending_created" = 1 || { docker exec "$helper" cat /etc/mirv-agent/pending-enrollment.json 2>/dev/null || true; fail "keyless retry did not register pending identity after Retry-After"; }
test "$(docker exec "$helper" sha256sum /etc/mirv-agent/identity.json | awk '{print $1}')" = "$identity_hash" || fail "identity changed across retry"
retry_after_rows=$(owner_sql -c "SELECT count(*) FROM mirv_agent.enrollments WHERE hostname='$agent_host'")
test "$retry_after_rows" = 1 || fail "retry pending row count=$retry_after_rows host=$agent_host"
wait_inventory approve "$work/retry-agent.txt" no-manual || fail "keyless 429 retry approval/inventory failed"
docker exec "$helper" sh -ec 'test -f /etc/mirv-agent/config.json; test ! -e /etc/mirv-agent/pending-enrollment.json; test "$(stat -c %a /etc/mirv-agent/config.json)" = 600; test "$(stat -c %U /etc/mirv-agent/config.json)" = mirv-agent; pgrep -f "^/opt/mirv-agent/mirv-agent run" >/dev/null' || fail "keyless 429 post-approval state invalid"
test "$(docker exec "$helper" sha256sum /etc/mirv-agent/identity.json | awk '{print $1}')" = "$identity_hash" || fail "identity changed across approval"
retry_final_enrollments=$(owner_sql -c "SELECT count(*) FROM mirv_agent.enrollments WHERE hostname='$agent_host'")
test "$retry_final_enrollments" = 1 || fail "final enrollment row count=$retry_final_enrollments host=$agent_host"
retry_final_approved=$(owner_sql -c "SELECT count(*) FROM mirv_agent.enrollments WHERE hostname='$agent_host' AND status='approved'")
test "$retry_final_approved" = 1 || fail "final approved enrollment count=$retry_final_approved host=$agent_host"
retry_final_agents=$(owner_sql -c "SELECT count(*) FROM mirv_agent.agents WHERE hostname='$agent_host'")
test "$retry_final_agents" = 1 || fail "final agent count=$retry_final_agents host=$agent_host"
docker rm -f "$helper" >/dev/null 2>&1 || true
pass "keyless retry DEB install: initial 429 saved pending state, survived restart and auto-enrolled after Retry-After"

echo "PASS: MIRV Agent configured package e2e smoke"
