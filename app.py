#!/usr/bin/env python3
"""free-home-line PaaS validation app.

Runs a URnetwork SDK Device pinned to Canada and exposes:
  GET /                 -> health check
  GET /exit?token=...   -> exit IP info fetched through the Device

Environment:
  URNETWORK_CLIENT_JWT   scoped client JWT (secret)
  URNETWORK_INSTANCE_ID  persisted instance UUID
  CHECK_TOKEN            shared secret protecting /exit
  PORT                   HTTP port (PaaS provides)
"""
import base64
import ctypes as C
import json
import os
import select
import threading
import time
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from urnetwork import Device, Handle, raw

CANADA_LOCATION_ID = "018bab1d-7c56-ce30-3029-b57965555c68"
CHECK_TOKEN = os.environ.get("CHECK_TOKEN", "")
PROXY_PASSWORD = os.environ.get("PROXY_PASSWORD", "")

_device = None
_stack = None
_lock = threading.Lock()
_exit_cache = {"at": 0, "data": None}


def take_string(pointer):
    if not pointer:
        return None
    try:
        return C.string_at(pointer).decode("utf-8")
    finally:
        raw.urnet_free_string(pointer)


def start_device():
    global _device, _stack
    jwt = os.environ.get("URNETWORK_CLIENT_JWT") or (
        os.environ["URNETWORK_CLIENT_JWT_1"] + os.environ["URNETWORK_CLIENT_JWT_2"]
    )
    instance = os.environ["URNETWORK_INSTANCE_ID"]
    stack = ExitStack()
    manager = stack.enter_context(Handle(raw.urnet_new_network_space_manager_no_storage()))
    stack.callback(raw.urnet_network_space_manager_close, manager.handle)
    space = stack.enter_context(
        Handle(
            raw.urnet_network_space_manager_update_network_space_values(
                manager.handle,
                b'{"host_name":"ur.network","env_name":"main"}',
                b'{"migration_host_name":"bringyour.com"}',
            )
        )
    )
    api = stack.enter_context(Handle(raw.urnet_network_space_get_api(space.handle)))
    raw.urnet_api_set_by_jwt(api.handle, jwt.encode())
    error = C.c_void_p()
    handle = raw.urnet_new_device_local_with_defaults(
        space.handle,
        jwt.encode(),
        b"free-home-line paas",
        b"linux",
        b"1",
        instance.encode(),
        False,
        C.byref(error),
    )
    message = take_string(error.value)
    if message:
        raise OSError(message)
    device = stack.enter_context(Device(handle))
    location = json.dumps(
        {"connect_location_id": {"location_id": CANADA_LOCATION_ID}}
    ).encode()
    raw.urnet_device_set_connect_location(device.handle, location)
    _stack = stack
    _device = device
    print("device started, location=Canada", flush=True)


def fetch_exit():
    now = time.time()
    if _exit_cache["data"] and now - _exit_cache["at"] < 60:
        return _exit_cache["data"]
    with _lock:
        conn = _device.dial_tls(
            "tcp", "api.bringyour.com:443",
            server_name="api.bringyour.com", next_protos=["http/1.1"],
            timeout_millis=45000,
        )
        try:
            conn.set_deadline(int(time.time() * 1000) + 45000)
            conn.write(
                b"GET /my-ip-info HTTP/1.1\r\nHost: api.bringyour.com\r\n"
                b"Connection: close\r\n\r\n"
            )
            chunks = []
            while True:
                result = conn.read()
                if result.data:
                    chunks.append(result.data)
                if result.eof:
                    break
        finally:
            conn.close()
    body = b"".join(chunks).split(b"\r\n\r\n", 1)[-1].decode("utf-8", "replace")
    data = json.loads(body)
    _exit_cache.update(at=now, data=data)
    return data


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _json(self, code, obj):
        payload = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_CONNECT(self):
        # HTTP CONNECT proxy entry (Clash type: http, tls: true).
        # Authenticated; egress goes through the URnetwork Device.
        auth = self.headers.get("Proxy-Authorization", "")
        ok = False
        if PROXY_PASSWORD and auth.startswith("Basic "):
            try:
                decoded = base64.b64decode(auth[6:]).decode()
                ok = decoded == f"shira:{PROXY_PASSWORD}"
            except Exception:
                ok = False
        if not ok:
            self.send_response(407)
            self.send_header("Proxy-Authenticate", 'Basic realm="free-home-line"')
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        target = self.path
        if ":" not in target:
            target += ":443"
        try:
            conn = _device.dial("tcp", target, timeout_millis=45000)
        except Exception:
            self.send_response(502)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_response(200, "Connection Established")
        self.end_headers()
        client = self.connection
        client.setblocking(False)

        def pump_to_device():
            try:
                while True:
                    ready, _, _ = select.select([client], [], [], 120)
                    if not ready:
                        break
                    data = client.recv(65536)
                    if not data:
                        break
                    conn.write(data)
            except Exception:
                pass
            finally:
                try:
                    conn.close_write()
                except Exception:
                    pass

        thread = threading.Thread(target=pump_to_device, daemon=True)
        thread.start()
        try:
            while True:
                result = conn.read()
                if result.data:
                    client.sendall(result.data)
                if result.eof:
                    break
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except Exception:
                pass
            try:
                client.close()
            except Exception:
                pass

    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path == "/":
            self._json(200, {"ok": True, "service": "free-home-line-validation"})
        elif parts.path == "/exit":
            token = parse_qs(parts.query).get("token", [""])[0]
            if not CHECK_TOKEN or token != CHECK_TOKEN:
                self._json(403, {"error": "forbidden"})
                return
            try:
                self._json(200, fetch_exit())
            except Exception as exc:
                self._json(502, {"error": type(exc).__name__, "message": str(exc)[:300]})
        else:
            self._json(404, {"error": "not found"})


if __name__ == "__main__":
    start_device()
    port = int(os.environ.get("PORT", "10000"))
    print(f"listening on 0.0.0.0:{port}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()
