"""HTTP regression for preserved 026 snapshots and exact retries on 027."""
import http.cookiejar
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

phase, state = sys.argv[1:]
state = Path(state)
origin = os.environ["MIRV_PUBLIC_ORIGIN"]
client = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))


def req(path, expected, payload=None):
    data = None if payload is None else json.dumps(payload).encode()
    headers = {"Content-Type": "application/json", "Origin": origin, "X-MIRV-CSRF": "1"}
    request = urllib.request.Request(origin + "/api/v1" + path, data=data, headers=headers)
    try:
        response = client.open(request, timeout=15)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        result = json.load(response)
        assert response.status == expected, (path, response.status, result)
        return result


req("/auth/login", 200, {"username": "rootadmin", "password": os.environ["MIRV_TEST_ADMIN_PASSWORD"]})
if phase == "before":
    org = req("/organizations", 200, {"name": "Legacy disposition", "request_key": "upgrade-org"})["id"]
    asset = req("/inventory/write", 200, {"org_id": org, "version": 0, "action": "create",
                                        "request_key": "upgrade-create", "fields": {"name": "Legacy component", "kind": "component"}})
    payload = {"org_id": org, "id": asset["id"], "version": 1, "request_key": "upgrade-dispose", "action": "dispose",
               "fields": {"disposition": "sold", "date": "2026-12-17", "recipient": "Synthetic buyer", "document": "Legacy reference"}}
    result = req("/inventory/lifecycle", 200, payload)
    history = req("/inventory/assets/" + asset["id"] + "/history", 200)
    assert history[0]["snapshot"]["event"]["document"] == "Legacy reference"
    state.write_text(json.dumps({"payload": payload, "result": result, "history": history}))
    print("PASS: 026 legacy disposition created")
elif phase == "after":
    prior = json.loads(state.read_text())
    payload = prior["payload"]
    history_path = "/inventory/assets/" + payload["id"] + "/history"
    assert req(history_path, 200) == prior["history"]
    assert req("/inventory/lifecycle", 200, payload) == prior["result"]
    assert req(history_path, 200) == prior["history"]
    req("/inventory/lifecycle", 409, {**payload, "fields": {**payload["fields"], "document": "Different reference"}})
    req("/inventory/lifecycle", 400, {**payload, "request_key": "new-legacy-request"})
    assert req(history_path, 200) == prior["history"]
    print("PASS: 027 preserves immutable history and exact legacy retry, refuses new document requests")
else:
    raise ValueError(phase)
