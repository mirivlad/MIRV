#!/usr/bin/env python3
"""Minimal loopback MIRV Agent API test server.

Serves an unsigned artifact catalog and artifact files from --artifacts,
accepts enrollment, delivers inventory and optional update requests, records
request results and snapshot uploads. Used only by smoke tests; no production
code.
"""
import argparse
import base64
import http.server
import json
import os
import sys
import threading
import time
import urllib.parse
import uuid

LOCK = threading.Lock()
STATE = {
    "enroll": 0,
    "config": 0,
    "results": 0,
    "snapshots": 0,
    "artifact_downloads": 0,
    "manifest_downloads": 0,
    "credential": None,
    "pending": None,
    "snapshot_sample": None,
    "requests": [],
    "active_update": None,
    "update_downloads": 0,
    "update_reported": False,
    "last_result": None,
}


def new_uuid():
    return str(uuid.uuid4())


def new_credential():
    return "mirva_" + base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("=")


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "mirv-agent-fake/1"

    def log_message(self, fmt, *args):
        pass

    def send_json(self, status, value):
        raw = json.dumps(value).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def read_body(self, limit=20 * 1024 * 1024):
        length = int(self.headers.get("Content-Length", "0"))
        if length < 0 or length > limit:
            raise ValueError("body too large")
        return self.rfile.read(length)

    def authorized(self):
        header = self.headers.get("Authorization", "")
        return STATE["credential"] is not None and header == "Bearer " + STATE["credential"]

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        if path == "/__state":
            with LOCK:
                self.send_json(200, dict(STATE))
            return
        if path.startswith("/__set-update/"):
            version = path[len("/__set-update/"):]
            manifest = json.load(open(os.path.join(self.server.artifacts, "manifest.json"), encoding="utf-8"))
            release = next((r for r in manifest.get("releases", [])
                            if r.get("version") == version and r.get("artifact") == self.server.update_artifact), None)
            if release is None:
                self.send_json(404, {"error": "not_found"})
                return
            with LOCK:
                self.server.update_payload = {key: release[key] for key in
                                              ("version", "artifact", "os", "arch", "sha256", "size", "min_version")}
                self.server.update_version = version
                STATE["active_update"] = None
                STATE["update_reported"] = False
            self.send_json(200, {"update_version": version})
            return
        if path == "/api/v1/mirv-agent/artifacts/manifest.json":
            with LOCK:
                STATE["manifest_downloads"] += 1
            self.serve_file("manifest.json")
            return
        if path.startswith("/api/v1/mirv-agent/artifacts/"):
            name = path[len("/api/v1/mirv-agent/artifacts/"):]
            if "/" in name:
                version, artifact = name.split("/", 1)
                if version and artifact and "/" not in artifact and artifact != "manifest.json":
                    with LOCK:
                        STATE["artifact_downloads"] += 1
                    self.serve_file(os.path.join(version, artifact))
                    return
            self.send_json(404, {"error": "not_found"})
            return
        if path.startswith("/api/v1/mirv-agent/updates/"):
            if not self.authorized():
                self.send_json(401, {"error": "invalid_credential"})
                return
            parts = path[len("/api/v1/mirv-agent/updates/"):].split("/")
            if len(parts) != 2 or "/" in parts[1]:
                self.send_json(404, {"error": "not_found"})
                return
            request_id, artifact = parts
            with LOCK:
                active = STATE["active_update"]
                if (active is None or active["request_id"] != request_id or
                        artifact != self.server.update_artifact or not self.server.update_version):
                    self.send_json(404, {"error": "not_found"})
                    return
                STATE["update_downloads"] += 1
            self.serve_file(os.path.join(self.server.update_version, artifact))
            return
        if path == "/api/v1/mirv-agent/config":
            if not self.authorized():
                self.send_json(401, {"error": "invalid_credential"})
                return
            with LOCK:
                STATE["config"] += 1
                requests = []
                if STATE["pending"] is not None:
                    requests.append(STATE["pending"])
                    STATE["requests"].append(STATE["pending"])
                    STATE["pending"] = None
                if STATE["active_update"] is not None and not STATE["update_reported"]:
                    requests.append(STATE["active_update"])
            self.send_json(200, {
                "config_revision": 1,
                "server_time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "schedule": None,
                "requests": requests,
                "limits": {"poll_seconds": 1, "snapshot_bytes": 4194304, "result_bytes": 65536},
            })
            return
        self.send_json(404, {"error": "not_found"})

    def serve_file(self, relative):
        root = os.path.realpath(self.server.artifacts)
        target = os.path.realpath(os.path.join(root, relative))
        if not target.startswith(root + os.sep) or not os.path.isfile(target):
            self.send_json(404, {"error": "not_found"})
            return
        with open(target, "rb") as handle:
            data = handle.read()
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        try:
            body = self.read_body()
        except ValueError:
            self.send_json(413, {"error": "payload_too_large"})
            return
        if path == "/api/v1/mirv-agent/enroll":
            try:
                data = json.loads(body)
            except Exception:
                self.send_json(400, {"error": "invalid_input"})
                return
            if data.get("schema_version") != 1 or not str(data.get("registration_key", "")).startswith("mirvk_"):
                self.send_json(401, {"error": "invalid_registration_key"})
                return
            with LOCK:
                STATE["enroll"] += 1
                credential = new_credential()
                STATE["credential"] = credential
                STATE["pending"] = {
                    "request_id": new_uuid(),
                    "kind": "inventory",
                    "reason": "enroll",
                    "payload": {},
                }
                agent_id = new_uuid()
                org_id = (data.get("binding") or {}).get("org_id") or new_uuid()
            self.send_json(201, {
                "agent_id": agent_id,
                "org_id": org_id,
                "credential": credential,
                "credential_id": new_uuid(),
                "config_revision": 1,
                "server_time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "schedule": None,
                "limits": {"poll_seconds": 1, "snapshot_bytes": 4194304, "result_bytes": 65536},
                "capabilities": ["snapshot_v1", "offline_collect", "self_update_v1"],
            })
            return
        if path.startswith("/api/v1/mirv-agent/requests/") and path.endswith("/result"):
            if not self.authorized():
                self.send_json(401, {"error": "invalid_credential"})
                return
            request_id = path[len("/api/v1/mirv-agent/requests/"):-len("/result")].strip("/")
            try:
                result_payload = json.loads(body)
            except Exception:
                result_payload = None
            with LOCK:
                STATE["results"] += 1
                STATE["last_result"] = result_payload
                if STATE["active_update"] is not None and STATE["active_update"]["request_id"] == request_id:
                    STATE["update_reported"] = True
            self.send_json(200, {"replayed": False, "state": "succeeded"})
            return
        if path == "/api/v1/mirv-agent/snapshots":
            if not self.authorized():
                self.send_json(401, {"error": "invalid_credential"})
                return
            try:
                data = json.loads(body)
            except Exception:
                self.send_json(400, {"error": "invalid_input"})
                return
            sample_id = data.get("sample_id")
            with LOCK:
                STATE["snapshots"] += 1
                STATE["snapshot_sample"] = sample_id
                if (self.server.update_payload is not None and STATE["active_update"] is None
                        and not STATE["update_reported"]):
                    STATE["active_update"] = {
                        "request_id": new_uuid(),
                        "kind": "update",
                        "reason": "manual",
                        "payload": self.server.update_payload,
                    }
            self.send_json(201, {"sample_id": sample_id, "status": "accepted"})
            return
        if path == "/api/v1/mirv-agent/diagnostics":
            if not self.authorized():
                self.send_json(401, {"error": "invalid_credential"})
                return
            self.send_json(200, {"status": "accepted"})
            return
        self.send_json(404, {"error": "not_found"})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--listen", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--artifacts", required=True)
    parser.add_argument("--port-file", default="")
    parser.add_argument("--update-version", default="")
    parser.add_argument("--update-artifact", default="")
    args = parser.parse_args()
    if bool(args.update_version) != bool(args.update_artifact):
        parser.error("--update-version and --update-artifact must be used together")
    server = http.server.ThreadingHTTPServer((args.listen, args.port), Handler)
    server.artifacts = args.artifacts
    server.update_version = args.update_version
    server.update_artifact = args.update_artifact
    server.update_payload = None
    if args.update_version:
        manifest = json.load(open(os.path.join(args.artifacts, "manifest.json"), encoding="utf-8"))
        for release in manifest.get("releases", []):
            if release.get("version") == args.update_version and release.get("artifact") == args.update_artifact:
                server.update_payload = {key: release[key] for key in
                                         ("version", "artifact", "os", "arch", "sha256", "size", "min_version")}
                break
        if server.update_payload is None:
            raise SystemExit("update release not found in manifest")
    if args.port_file:
        with open(args.port_file, "w") as handle:
            handle.write(str(server.server_address[1]))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
