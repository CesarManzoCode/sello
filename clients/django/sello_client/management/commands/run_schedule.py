# run_schedule executes a schedule.json written by sello (the program that the
# Go generator builds from the seed) with the standard library from Django
# and writes history.jsonl and http.jsonl in the format of the contract (§5).
# It runs the scenarios of C20: logins, refreshes, logouts and password
# changes, plus the noise logins and refreshes. Steps of a group start
# together after a barrier, each after its offset; groups run in order.
import json
import os
import threading
import time
import urllib.parse

from django.core.management.base import BaseCommand, CommandError

from sello_client import auth

SETUP_CLIENT = "c0"


class Command(BaseCommand):
    help = "Execute a sello schedule.json and write history.jsonl in the run directory."

    def add_arguments(self, parser):
        parser.add_argument("schedule")
        parser.add_argument("dir")

    def handle(self, *args, **options):
        with open(options["schedule"], encoding="utf-8") as f:
            s = json.load(f)
        directory = options["dir"]
        http = os.path.join(directory, "http.jsonl")
        open(http, "w").close()
        runner = Runner(s, auth.Recorder(http))
        runner.run()
        path = os.path.join(directory, "history.jsonl")
        open(path, "w").close()
        for line in sorted(runner.lines, key=lambda l: l["op"]):
            auth.append_history(path, line)


class Runner:
    def __init__(self, s, rec):
        self.s, self.rec = s, rec
        self.outs = {}  # op -> {"presented", "refresh", "access", "session"}
        self.lines = []
        self.lock = threading.Lock()

    def call(self, client, method, path, bearer, body):
        headers = {}
        data = b""
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        if bearer:
            headers["Authorization"] = "Bearer " + bearer
        return self.rec.do(client, method, self.s["url"] + path, headers, data)

    def run(self):
        for u in (self.s["victim"], self.s["noise"]):
            _, status, body = self.call(SETUP_CLIENT, "POST", "/admin/users", self.s["admin_key"],
                                        {"email": u["email"], "password": u["password"], "email_confirm": True})
            if status != 200:
                raise CommandError(f"POST /admin/users {u['email']}: status {status}: {body.decode()}")
        for g in self.s["groups"]:
            if g["wait_ms"] > 0:
                time.sleep(g["wait_ms"] / 1000)
            barrier = threading.Barrier(len(g["steps"]))
            errors = []

            def go(st):
                barrier.wait()
                if st["offset_ms"] > 0:
                    time.sleep(st["offset_ms"] / 1000)
                try:
                    self.step(st)
                except Exception as e:
                    errors.append(e)

            threads = [threading.Thread(target=go, args=(st,)) for st in g["steps"]]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            if errors:
                raise CommandError(str(errors[0]))

    def token(self, ref):
        o = self.outs[ref["op"]]
        if (ref["returned"] or o["presented"] == "") and o["refresh"] != "":
            return o["refresh"]
        return o["presented"]

    def step(self, st):
        kind = st["noise_op"] if st["kind"] == "noise" else st["kind"]
        args = {}
        out = {"presented": "", "refresh": "", "access": "", "session": ""}
        sess = self.outs.get(st["session"], {})
        client = st["client"]
        t_invoke = auth.stamp()
        if kind == "login":
            u = self.s["noise"] if st["kind"] == "noise" else self.s["victim"]
            args["email"] = u["email"]
            rid, status, body = self.call(client, "POST", "/token?grant_type=password", "",
                                          {"email": u["email"], "password": u["password"]})
        elif kind == "refresh":
            out["presented"] = self.token(st["token"])
            args["refresh_token"] = out["presented"]
            rid, status, body = self.call(client, "POST", "/token?grant_type=refresh_token", "",
                                          {"refresh_token": out["presented"]})
        elif kind == "logout":
            if st["scope"] not in ("global", "local", "others"):
                raise CommandError(f"op {st['op']}: scope {st['scope']}")
            args["session_id"], args["scope"] = sess["session"], st["scope"]
            rid, status, body = self.call(client, "POST", "/logout?" + urllib.parse.urlencode({"scope": st["scope"]}),
                                          sess["access"], None)
        elif kind == "password":
            args["session_id"] = sess["session"]
            rid, status, body = self.call(client, "PUT", "/user", sess["access"], {"password": self.s["new_password"]})
        else:
            raise CommandError(f"op {st['op']}: unsupported kind {st['kind']}")
        t_complete = auth.stamp()
        res = auth.result(status, body)
        if kind == "login" and not res["ok"]:
            raise CommandError(f"op {st['op']} ({client} login): status {status}: {body.decode()}")
        try:
            out["access"] = json.loads(body).get("access_token", "")
        except (ValueError, AttributeError):
            pass
        out["refresh"], out["session"] = res["refresh_token"], res["session_id"]
        with self.lock:
            self.outs[st["op"]] = out
            self.lines.append(auth.history_line(st["op"], client, st["kind"], st["phase"], args, t_invoke, t_complete,
                                                [rid], res))
