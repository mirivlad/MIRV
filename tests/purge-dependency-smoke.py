import json
import os
import http.cookiejar
import urllib.request
import urllib.error

base = os.environ["MIRV_TEST_BASE"]
origin = os.environ["MIRV_PUBLIC_ORIGIN"]
client = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

def request(path, expected, payload=None, csrf=True):
    headers = {}
    data = None
    if payload is not None:
        data = json.dumps(payload).encode()
        headers["Content-Type"] = "application/json"
        if csrf:
            headers.update({"Origin": origin, "X-MIRV-CSRF": "1"})
    req = urllib.request.Request(base + path, data=data, headers=headers)
    try:
        response = client.open(req, timeout=15)
    except urllib.error.HTTPError as exc:
        response = exc
    with response:
        result = json.load(response)
        assert response.status == expected, (path, response.status, result)
        return result

login = "/api/v1/auth/login"
org = "/api/v1/organizations"
request(login, 200, {"username":"rootadmin","password":os.environ["MIRV_TEST_ADMIN_PASSWORD"]})
target=next(o for o in request(org,200) if o["name"]=="Test organization")
endpoint=org+"/"+target["id"]
request(endpoint+"/change",200,{"action":"archive"})
for mode in ("detach","delete"):
    assert request(endpoint+"/purge",409,{"mode":mode,"confirmation":target["id"]})["error"]=="organization_dependencies"
    assert any(o["id"]==target["id"] and o["archived_at"] is not None for o in request(org,200))
request(endpoint+"/change",200,{"action":"restore"})
request("/api/v1/auth/logout",200,{})
print("PASS: unknown dependent module blocks both purge modes without losing organization")
