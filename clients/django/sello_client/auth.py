# HTTP to supabase/auth with the standard library, recorded in http.jsonl, and
# the history.jsonl line of the contract (§5). Both the PKCE views and the
# run_schedule command use it, so sello judges them with the same checker as
# the raw client.
import base64
import datetime
import hashlib
import json
import secrets
import threading
import urllib.error
import urllib.request


def stamp():
    """The wall clock as RFC 3339 in UTC with microseconds."""
    return datetime.datetime.now(datetime.UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


def new_verifier():
    """A fresh PKCE code verifier of 43 characters (RFC 7636 §4.1)."""
    return base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode()


def challenge(verifier):
    """The S256 code challenge of verifier (RFC 7636 §4.2)."""
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


class Recorder:
    """Sends requests and appends every exchange to http.jsonl. Ids continue
    after the lines already in the file."""

    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()
        with open(path, "a+", encoding="utf-8") as f:
            f.seek(0)
            self.last_id = sum(1 for line in f if line.strip())

    def do(self, client, method, url, headers, body=b""):
        """Returns (id, status, body) of one exchange; raises on a transport
        error after recording it."""
        with self.lock:
            self.last_id += 1
            rid = self.last_id
        req = urllib.request.Request(url, data=body or None, method=method, headers=headers)
        t_start = stamp()
        status, resp_headers, resp_body, error = 0, None, b"", None
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                status, resp_headers, resp_body = resp.status, resp.headers, resp.read()
        except urllib.error.HTTPError as e:
            status, resp_headers, resp_body = e.code, e.headers, e.read()
        except OSError as e:
            error = str(e)
        line = {
            "id": rid, "client": client, "t_start": t_start, "t_end": stamp(), "method": method, "url": url,
            "req_headers": {k: [v] for k, v in headers.items()}, "req_body": body.decode(), "status": status,
            "resp_headers": header_map(resp_headers), "resp_body": resp_body.decode(errors="replace"), "error": error,
        }
        with self.lock, open(self.path, "a", encoding="utf-8") as f:
            f.write(json.dumps(line) + "\n")
        if error is not None:
            raise OSError(f"{method} {url}: {error}")
        return rid, status, resp_body


def header_map(headers):
    if headers is None:
        return None
    out = {}
    for k, v in headers.items():
        out.setdefault(k, []).append(v)
    return out


def result(status, body):
    """The observed result of an op from its last response: the refresh token
    from the body and session_id and aal from the access token."""
    try:
        data = json.loads(body)
    except ValueError:
        data = {}
    if not isinstance(data, dict):
        data = {}
    res = {"ok": 200 <= status < 300, "status": status, "error_code": data.get("error_code") or "",
           "refresh_token": data.get("refresh_token") or "", "session_id": "", "aal": ""}
    parts = (data.get("access_token") or "").split(".")
    if len(parts) == 3:
        try:
            claims = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
            res["session_id"], res["aal"] = claims.get("session_id", ""), claims.get("aal", "")
        except ValueError:
            pass
    return res


def history_line(op, client, kind, phase, args, t_invoke, t_complete, http, res):
    """One line of history.jsonl (contract §5)."""
    return {"op": op, "client": client, "kind": kind, "phase": phase, "args": args, "t_invoke": t_invoke,
            "t_complete": t_complete, "http": http, "result": res}


def append_history(path, line):
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(line) + "\n")

