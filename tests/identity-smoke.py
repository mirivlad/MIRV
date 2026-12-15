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
me = "/api/v1/auth/me"
org = "/api/v1/organizations"
request(me, 401)
request(org, 401)
form = {"username": "rootadmin", "password": os.environ["MIRV_TEST_ADMIN_PASSWORD"]}
request(login, 403, form, csrf=False)
request(login, 401, {"username": "rootadmin", "password": "incorrect test password"})
request(login, 401, {"username": "missing-test-user", "password": "incorrect test password"})
request(login, 200, form)
assert request(me, 200)["username"] == "rootadmin"
assert request(org, 200) == []
form = {"name": "Test organization", "request_key": "test-create-1"}
request(org, 403, form, csrf=False)
created = request(org, 200, form)
assert request(org, 200, form) == created
request(org, 409, {"name": "Different name", "request_key": "test-create-1"})
assert request(org, 200) == [created]
request("/api/v1/auth/logout", 200, {})
request(me, 401)
print("PASS: local login, CSRF, organizations, idempotency and logout")
