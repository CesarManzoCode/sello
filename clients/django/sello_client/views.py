# The PKCE flow as a client of the supabase/auth OAuth server, completed on
# the server: start keeps the verifier and state in the session and redirects
# to /oauth/authorize with the S256 challenge; callback checks the state and
# redeems the code at /oauth/token, and writes the code_exchange line of
# history.jsonl. sello approves the consent through the API in between, as
# internal/oauthdrv does, and delivers redirect_url to callback.
import base64
import os
import secrets
import urllib.parse

from django.conf import settings
from django.http import HttpResponseBadRequest, HttpResponseRedirect, JsonResponse

from . import auth


def start(request):
    """GET /start?op=&client=&phase=&email= names the history line that the
    callback writes."""
    verifier = auth.new_verifier()
    state = secrets.token_urlsafe(16)
    request.session["pkce"] = {"verifier": verifier, "state": state, "op": int(request.GET["op"]),
                               "client": request.GET["client"], "phase": request.GET["phase"],
                               "email": request.GET["email"]}
    q = urllib.parse.urlencode({"client_id": settings.OAUTH_CLIENT_ID, "redirect_uri": settings.OAUTH_REDIRECT_URI,
                                "response_type": "code", "code_challenge": auth.challenge(verifier),
                                "code_challenge_method": "S256", "state": state})
    return HttpResponseRedirect(f"{settings.AUTH_URL}/oauth/authorize?{q}")


def callback(request):
    flow = request.session.pop("pkce", None)
    if flow is None or request.GET.get("state") != flow["state"] or not request.GET.get("code"):
        return HttpResponseBadRequest("state or code mismatch")
    code = request.GET["code"]
    rec = auth.Recorder(os.path.join(settings.HISTORY_DIR, "http.jsonl"))
    basic = base64.b64encode(f"{settings.OAUTH_CLIENT_ID}:{settings.OAUTH_CLIENT_SECRET}".encode()).decode()
    form = urllib.parse.urlencode({"grant_type": "authorization_code", "code": code,
                                   "redirect_uri": settings.OAUTH_REDIRECT_URI, "code_verifier": flow["verifier"]})
    t_invoke = auth.stamp()
    rid, status, body = rec.do(flow["client"], "POST", f"{settings.AUTH_URL}/oauth/token",
                               {"Content-Type": "application/x-www-form-urlencoded", "Authorization": "Basic " + basic},
                               form.encode())
    t_complete = auth.stamp()
    res = auth.result(status, body)
    auth.append_history(os.path.join(settings.HISTORY_DIR, "history.jsonl"),
                        auth.history_line(flow["op"], flow["client"], "code_exchange", flow["phase"],
                                          {"email": flow["email"], "code": code}, t_invoke, t_complete, [rid], res))
    return JsonResponse(res)
