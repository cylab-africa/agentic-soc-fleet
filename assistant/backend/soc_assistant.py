#!/usr/bin/env python3
"""SIEM AI Assistant backend (the soc-assistant service).

Serves the React web UI and a small JSON API over HTTPS on the LAN.

Analysts sign in with their Elastic username and password. The password is
used once: the backend asks Elasticsearch to grant an API key on the
analyst's behalf (POST /_security/api_key/grant), which carries a snapshot of
the analyst's own privileges and expires with the session. Every SIEM query
(Elasticsearch and Kibana) then runs with that key, so an analyst sees only
what Elastic already lets them see. The password is never stored, and the
key is held in memory only: a restart signs everyone out.

The backend's own credential (ASSISTANT_GRANT_KEY_FILE) holds only the
grant_api_key cluster privilege. It cannot read any data.

Local fleet data (fleet.db, the report spool, the SIEM AI investigator's
memory files) is shown to any signed-in analyst. It is opened read-only:
fleet.db with SQLite mode=ro, files with open(..., "r"). The memory files are
read directly, not through siem_common.memory_context(), because that call
rotates the memory file, which is a write.

The assistant itself changes no alert, case, queue, ledger or memory. Its one
write is a run request: an authorized analyst can ask for the SIEM AI
investigator to run now (Run analysis). The request is a small JSON file in
PIPELINE_RUNS_DIR/requests; a separate systemd service (siem-ai-run, started
by a path unit) runs the investigator's scripts under the investigator's own
account and writes the output back. The assistant never executes them.

Chat: each question runs in its own chat_worker.py process, started here with
the analyst's session key on its stdin. The worker imports the investigator's
read-only query tools from a root-owned copy with no .env, so it holds no
credential but the analyst's. Questions, answers and query results stay in
this process's memory for the session only.

Settings: the SIEM AI investigator's .env is read and changed only by
settings_agent.py (siem-ai-settings.service, the investigator's account),
through request files in SETTINGS_DIR. Analysts with the Elastic cluster
privilege "all" (superusers) may change settings; others read them. API keys
are never shown, only whether they are set.

Analyst writes (phase 3), each previewed in the web UI before it is sent:
- analyst notes for the AI investigator, through the settings service
  (settings_agent.py, the investigator's account);
- investigation directives to an enrolled node, through operator-directive.js,
  which queues the directive and records the analyst in the ledger;
- comments on, and closing of, AI cases, with the analyst's own Elastic key.
Notes and directives need ASSISTANT_RUN_PRIVILEGES (the analyst could close
alerts); case writes need whatever Kibana requires of the analyst's key.
Remediation (contain or release a host, block an IP address, kill a process,
disable a service) needs the Elastic application privilege
agentic-fleet:remediate (role agentic-fleet-remediator; superusers hold it).

Standard library only (Python 3.9+). Configuration comes from the environment
(systemd EnvironmentFile), or from --env FILE for testing.
"""

import argparse
import contextlib
import hashlib
import ipaddress
import json
import logging
import mimetypes
import os
import re
import secrets
import sqlite3
import ssl
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import qr
import totp

log = logging.getLogger("soc-assistant")

# ------------------------------------------------------------------ config

def load_env_file(path):
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


class Config:
    def __init__(self):
        e = os.environ.get
        self.bind = e("ASSISTANT_BIND", "0.0.0.0")
        self.port = int(e("ASSISTANT_PORT", "8443"))
        self.tls_cert = e("ASSISTANT_TLS_CERT", "")
        self.tls_key = e("ASSISTANT_TLS_KEY", "")
        self.static_dir = e("ASSISTANT_STATIC_DIR",
                            os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "web", "dist"))
        self.elastic_url = e("ELASTIC_URL", "").rstrip("/")
        self.kibana_url = e("KIBANA_URL", "").rstrip("/")
        self.kibana_space = e("KIBANA_SPACE", "")
        self.ca_cert = e("ELASTIC_CA_CERT", "")
        self.tls_insecure = e("ELASTIC_TLS_INSECURE", "") == "1"
        self.grant_key_file = e("ASSISTANT_GRANT_KEY_FILE", "/etc/agentic-fleet/assistant/grant.apikey")
        # Index privileges an analyst must hold to sign in: "pattern:priv,pattern:priv"
        self.required = [p.rsplit(":", 1) for p in
                         e("ASSISTANT_REQUIRED_PRIVILEGES", ".alerts-security.alerts-*:read").split(",")
                         if ":" in p]
        self.idle_min = int(e("ASSISTANT_SESSION_IDLE_MIN", "30"))
        self.max_hours = int(e("ASSISTANT_SESSION_MAX_HOURS", "8"))
        self.investigator_dir = e("INVESTIGATOR_DIR", "/opt/siem_ai_investigator")
        self.correlation_index = e("CORRELATION_INDEX", "siem-host-correlations")
        self.investigation_index = e("INVESTIGATION_INDEX", "siem-host-investigations")
        self.case_tag = e("CASE_TAG", "ai-investigation")
        self.state_db = e("STATE_DB", "/var/lib/agentic-fleet/state/fleet.db")
        self.case_tasks = e("CASE_TASKS", "/var/lib/agentic-fleet/state/case-tasks.json")
        self.report_spool = e("REPORT_SPOOL", "/var/lib/agentic-fleet/reports")
        # Read-only: the fleet networks and the firewall state (agentic-fleet-firewall)
        self.orchestrator_env = e("ORCHESTRATOR_ENV_FILE", "/etc/agentic-fleet/orchestrator.env")
        self.firewall_status = e("FIREWALL_STATUS_FILE", "/etc/agentic-fleet/firewall-status.json")
        self.ufw_conf = e("UFW_CONF", "/etc/ufw/ufw.conf")
        # On-demand runs of the investigator (see pipeline_runner.py)
        self.runs_dir = e("PIPELINE_RUNS_DIR", "/var/lib/agentic-fleet/assistant-runs")
        # Cases analysts opened from node reports (task ID -> case), written by this service
        self.report_cases = e("REPORT_CASES_FILE", os.path.join(self.runs_dir, "report-cases.json"))
        # Index privileges an analyst must hold to start a run (it closes alerts)
        # Settings tab (settings_agent.py)
        self.settings_dir = e("SETTINGS_DIR", "/var/lib/agentic-fleet/assistant-settings")
        self.settings_admin_cluster = [x.strip() for x in
                                       e("ASSISTANT_SETTINGS_ADMIN_CLUSTER_PRIVILEGES", "all").split(",") if x.strip()]
        # Operator directives (operator-directive.js, fleet installs only)
        self.node_bin = e("FLEET_NODE_BIN", "/usr/bin/node")
        self.directive_tool = e("OPERATOR_DIRECTIVE_TOOL",
                                os.path.join(e("HOME", "/"), "agentic-fleet/registration/operator-directive.js"))
        # Remediation (remediate-mint.js, fleet installs only)
        self.remediation_dir = e("REMEDIATION_DIR", "/var/lib/agentic-fleet/remediation")
        self.remediation_policy = e("REMEDIATION_POLICY", "/opt/agentic-fleet-mint/node/policy.json")
        self.remediation_env = e("REMEDIATION_ENV_FILE", "/etc/agentic-fleet/remediation.env")
        # Two-factor sign-in (totp.py). On or off is an administrator's choice
        # in the Settings tab, kept in this file (default on).
        self.totp_file = e("ASSISTANT_TOTP_FILE", "/var/lib/agentic-fleet/assistant-2fa/totp.json")
        # Node installer packages the orchestrator bundle carried, for download
        # from the AI Fleet tab (root-owned, read-only to the assistant)
        self.downloads_dir = e("ASSISTANT_DOWNLOADS_DIR", "/opt/soc-assistant/downloads")
        # The secret nodes present to enroll (owned by the service account, which
        # the assistant and the registration server run as)
        self.enrollment_secret_file = e("FLEET_ENROLLMENT_SECRET_FILE", "/etc/agentic-fleet/enrollment.secret")
        # Chat (chat_worker.py)
        self.chat_python = e("CHAT_PYTHON", "/usr/bin/python3")
        self.chat_worker = os.path.join(os.path.dirname(os.path.abspath(__file__)), "chat_worker.py")
        self.chat_lib = e("CHAT_LIB_DIR", "/opt/soc-assistant/investigator")
        self.chat_env = e("CHAT_ENV_FILE", "/etc/agentic-fleet/assistant/chat.env")
        self.chat_max_concurrent = int(e("CHAT_MAX_CONCURRENT", "2"))
        self.chat_timeout_min = int(e("CHAT_TIMEOUT_MIN", "10"))
        self.chat_steps = int(e("CHAT_MAX_STEPS", "6"))
        self.chat_tool_calls = int(e("CHAT_MAX_TOOL_CALLS", "15"))
        self.run_required = [p.rsplit(":", 1) for p in
                             e("ASSISTANT_RUN_PRIVILEGES", ".alerts-security.alerts-*:write").split(",")
                             if ":" in p]

    def validate(self):
        missing = [n for n, v in (("ELASTIC_URL", self.elastic_url), ("KIBANA_URL", self.kibana_url),
                                  ("ASSISTANT_TLS_CERT", self.tls_cert), ("ASSISTANT_TLS_KEY", self.tls_key))
                   if not v]
        if missing:
            raise SystemExit(f"soc-assistant: set {', '.join(missing)}")
        for url, name in ((self.elastic_url, "ELASTIC_URL"), (self.kibana_url, "KIBANA_URL")):
            host = urllib.parse.urlparse(url).hostname or ""
            if url.startswith("http://") and host not in ("localhost", "127.0.0.1", "::1"):
                raise SystemExit(f"soc-assistant: {name} uses plain HTTP to {host}; analyst "
                                 "credentials would cross the network unencrypted. Use https://.")
        if not self.required:
            raise SystemExit("soc-assistant: ASSISTANT_REQUIRED_PRIVILEGES lists no index privilege")


CFG = None
GRANT_KEY = None
ES_CTX = None


def utcnow():
    return datetime.now(timezone.utc)


def iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(v):
    """An ISO 8601 timestamp as an aware UTC datetime, or None."""
    if not v:
        return None
    try:
        t = datetime.fromisoformat(str(v).strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)

# ------------------------------------------------------------------ Elastic

class Upstream(Exception):
    def __init__(self, status, detail=""):
        super().__init__(f"HTTP {status}")
        self.status, self.detail = status, detail


def call(base, method, path, auth, body=None, query=None, timeout=30):
    """One JSON request to Elasticsearch or Kibana. Returns the parsed body;
    raises Upstream on a non-2xx status or a connection error."""
    url = base + path
    if query:
        url += "?" + urllib.parse.urlencode(query, doseq=True)
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Authorization": auth, "kbn-xsrf": "true", "Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout,
                                    context=ES_CTX if url.startswith("https") else None) as r:
            raw = r.read()
            return json.loads(raw) if raw else None
    except urllib.error.HTTPError as exc:
        raw = exc.read()[:500].decode("utf-8", "replace")
        raise Upstream(exc.code, raw) from None
    except (urllib.error.URLError, TimeoutError, ssl.SSLError, OSError) as exc:
        raise Upstream(502, str(getattr(exc, "reason", exc))[:300]) from None


def es(method, path, key, **kw):
    return call(CFG.elastic_url, method, path, f"ApiKey {key}", **kw)


def kibana(method, path, key, **kw):
    prefix = f"/s/{urllib.parse.quote(CFG.kibana_space)}" if CFG.kibana_space else ""
    return call(CFG.kibana_url, method, prefix + path, f"ApiKey {key}", **kw)

# ------------------------------------------------------------------ sessions

class Session:
    # mfa: "ok", or the second sign-in step still owed: "verify" (enter a code)
    # or "enroll" (set up a device). Until "ok", only that step and sign-out work.
    __slots__ = ("sid", "username", "full_name", "key", "key_id", "created", "last_seen", "expires", "can_run",
                 "chats", "is_admin", "can_remediate", "mfa", "mfa_until")


TOTP = None             # totp.Store, set at start
MFA_STEP_TIME = timedelta(minutes=10)   # time to finish the second sign-in step


SESSIONS = {}
SESSIONS_LOCK = threading.Lock()
FAILURES = {}           # (kind, value) -> [timestamps], login rate limiting
FAIL_LIMIT, FAIL_WINDOW = 5, 600


def rate_limited(ip, username):
    now = time.time()
    with SESSIONS_LOCK:
        for k in (("ip", ip), ("user", username.lower())):
            FAILURES[k] = [t for t in FAILURES.get(k, []) if now - t < FAIL_WINDOW]
            if len(FAILURES[k]) >= FAIL_LIMIT * (4 if k[0] == "ip" else 1):
                return True
    return False


def record_failure(ip, username):
    now = time.time()
    with SESSIONS_LOCK:
        for k in (("ip", ip), ("user", username.lower())):
            FAILURES.setdefault(k, []).append(now)


def end_session(s, why):
    """Stop the session's chat, then invalidate its key."""
    cancel_chats(s.sid)
    invalidate_key(s, why)


def invalidate_key(s, why):
    """Best effort: the key invalidates itself (needs manage_own_api_key in the
    analyst's role); otherwise it simply expires at s.expires."""
    try:
        es("DELETE", "/_security/api_key", s.key, body={"ids": [s.key_id]})
        log.info("session key for %s invalidated (%s)", s.username, why)
    except Upstream as exc:
        log.info("session key for %s not invalidated (%s, HTTP %s); it expires at %s",
                 s.username, why, exc.status, iso(s.expires))


def get_session(sid):
    if not sid:
        return None
    now = utcnow()
    with SESSIONS_LOCK:
        s = SESSIONS.get(sid)
        if not s:
            return None
        if now >= s.expires or now - s.last_seen > timedelta(minutes=CFG.idle_min) \
                or (s.mfa != "ok" and now >= s.mfa_until):
            del SESSIONS[sid]
            expired = s
        else:
            s.last_seen = now
            return s
    threading.Thread(target=end_session, args=(expired, "timed out"), daemon=True).start()
    return None


def reaper():
    while True:
        time.sleep(60)
        now = utcnow()
        with SESSIONS_LOCK:
            gone = [s for s in SESSIONS.values()
                    if now >= s.expires or now - s.last_seen > timedelta(minutes=CFG.idle_min)]
            for s in gone:
                del SESSIONS[s.sid]
        for s in gone:
            end_session(s, "timed out")
        prune_chats()


BAD_CREDENTIALS = "Incorrect username or password."


def login(username, password, ip):
    """Returns (session, None) or (None, (http_status, message))."""
    sid = secrets.token_urlsafe(32)
    try:
        g = call(CFG.elastic_url, "POST", "/_security/api_key/grant", f"ApiKey {GRANT_KEY}", body={
            "grant_type": "password", "username": username, "password": password,
            "api_key": {"name": f"soc-assistant-{username}-{sid[:8]}",
                        "expiration": f"{CFG.max_hours}h",
                        "metadata": {"application": "soc-assistant", "client_ip": ip}}})
    except Upstream as exc:
        # Elasticsearch answers a wrong password, an unknown or disabled user
        # with 400, 401, or 403 "Failed to authenticate api key grant". All get
        # the same generic answer, so it does not reveal which part was wrong.
        # A 403 that names an unauthorized action means the assistant's own
        # grant key lacks grant_api_key: a setup problem, not the analyst's.
        if exc.status in (400, 401) or (exc.status == 403 and "is unauthorized" not in exc.detail):
            return None, (401, BAD_CREDENTIALS)
        if exc.status == 403:
            log.error("login unavailable: the assistant's grant key lacks grant_api_key (HTTP 403 %s)",
                      exc.detail[:200])
        else:
            log.error("login unavailable: Elasticsearch grant failed: HTTP %s %s", exc.status, exc.detail[:200])
        return None, (503, "Sign-in is unavailable. Ask an administrator to check the assistant's logs.")
    s = Session()
    s.sid, s.key, s.key_id = sid, g["encoded"], g["id"]
    s.created = s.last_seen = utcnow()
    s.can_run = None
    s.can_remediate = None
    s.chats = []
    s.is_admin = None
    s.expires = s.created + timedelta(hours=CFG.max_hours)
    try:
        who = es("GET", "/_security/_authenticate", s.key)
        s.username = who.get("username") or username
        s.full_name = who.get("full_name") or ""
        priv = es("POST", "/_security/user/_has_privileges", s.key, body={
            "index": [{"names": [n], "privileges": [p]} for n, p in CFG.required]})
    except Upstream as exc:
        log.error("sign-in check failed for %s: HTTP %s %s", username, exc.status, exc.detail[:200])
        invalidate_key(s, "sign-in check failed")
        return None, (503, "Sign-in is unavailable. Ask an administrator to check the assistant's logs.")
    if not priv.get("has_all_requested"):
        log.warning("sign-in refused for %s from %s: lacks %s", s.username, ip,
                    ", ".join(f"{p} on {n}" for n, p in CFG.required))
        invalidate_key(s, "not authorized")
        return None, (403, "Your Elastic account is valid but lacks the SOC analyst privileges "
                           "this application requires.")
    # Second step, while two-factor sign-in is on: a code from the analyst's
    # app, or setting one up when they have none
    try:
        on = TOTP.enabled()
        enrolled = TOTP.enrolled(s.username) if on else False
    except (OSError, ValueError) as exc:
        log.error("two-factor store %s unreadable: %s", CFG.totp_file, exc)
        invalidate_key(s, "two-factor store unreadable")
        return None, (503, "Sign-in is unavailable. Ask an administrator to check the assistant's logs.")
    s.mfa = ("verify" if enrolled else "enroll") if on else "ok"
    s.mfa_until = utcnow() + MFA_STEP_TIME
    with SESSIONS_LOCK:
        SESSIONS[sid] = s
    log.info("sign-in%s: %s from %s (key %s, expires %s)",
             "" if s.mfa == "ok" else f" (password accepted, {s.mfa} step owed)",
             s.username, ip, s.key_id, iso(s.expires))
    return s, None


# ------------------------------------------------------------------ two-factor sign-in

def totp_enrolled(username):
    """True or False, or None when the store cannot be read."""
    try:
        return TOTP.enrolled(username)
    except (OSError, ValueError) as exc:
        log.error("two-factor store %s unreadable: %s", CFG.totp_file, exc)
        return None


def totp_limited(username):
    now = time.time()
    with SESSIONS_LOCK:
        k = ("totp", username.lower())
        FAILURES[k] = [t for t in FAILURES.get(k, []) if now - t < FAIL_WINDOW]
        return len(FAILURES[k]) >= FAIL_LIMIT


def totp_check(s, code, what, ip):
    """(True, None) when the code is the analyst's and unused, else (False,
    (status, message)). Failures count toward a lockout."""
    if totp_limited(s.username):
        log.warning("two-factor rate limit hit for %s from %s (%s)", s.username, ip, what)
        return False, (429, "Too many wrong codes. Try again in 10 minutes.")
    try:
        ok = TOTP.verify(s.username, code)
    except (OSError, ValueError) as exc:
        log.error("two-factor check failed: %s", exc)
        return False, (503, "The two-factor check is unavailable. Ask an administrator to check the assistant's logs.")
    if not ok:
        record_failure_kind("totp", s.username)
        log.warning("two-factor code refused for %s from %s (%s)", s.username, ip, what)
        # 400, not 401: the web app reads a 401 as a lost session and signs out
        return False, (400, "That code is not valid. Enter the current code from your authenticator app.")
    return True, None


def record_failure_kind(kind, value):
    with SESSIONS_LOCK:
        FAILURES.setdefault((kind, value.lower()), []).append(time.time())


def totp_enabled():
    try:
        return TOTP.enabled()
    except (OSError, ValueError) as exc:
        log.error("two-factor store %s unreadable: %s", CFG.totp_file, exc)
        return True

# ------------------------------------------------------------------ on-demand investigator runs

RUN_JOBS = ("triage", "investigate", "both", "report", "case", "now")
REPORT_DOC_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")    # a correlation report's Elasticsearch _id
RUN_ID_RE = re.compile(r"^\d{8}T\d{6}Z-[0-9a-f]{8}$")
RUN_STALE = timedelta(hours=12)     # a "running" status this old is treated as abandoned
RUN_LOG_FIRST, RUN_LOG_CHUNK = 512 * 1024, 256 * 1024
RUNS_LOCK = threading.Lock()


def runs_enabled():
    req = os.path.join(CFG.runs_dir, "requests")
    if not os.path.isdir(req):
        return False, "Runs are not set up on this orchestrator. Re-run the orchestrator installer to add them."
    if not os.access(req, os.W_OK | os.X_OK):
        return False, f"The assistant cannot write to {req}. Check its permissions."
    return True, None


def user_can_run(s):
    """Cached per session: does the analyst hold ASSISTANT_RUN_PRIVILEGES?"""
    if s.can_run is None:
        if not CFG.run_required:
            s.can_run = False
        else:
            priv = es("POST", "/_security/user/_has_privileges", s.key, body={
                "index": [{"names": [n], "privileges": [p]} for n, p in CFG.run_required]})
            s.can_run = bool(priv.get("has_all_requested"))
    return s.can_run


def read_json(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def run_record(raw, queued=False):
    """Normalize a request or status file for the API."""
    return {"id": raw.get("id"), "job": raw.get("job"), "requested_by": raw.get("requested_by", ""),
            "requested_at": raw.get("requested_at"),
            "state": "queued" if queued else raw.get("state", "failed"),
            "started_at": raw.get("started_at"), "finished_at": raw.get("finished_at"),
            "steps": raw.get("steps") or [], "note": raw.get("note"),
            "report_id": raw.get("report_id"), "report_host": raw.get("report_host")}


def run_active(r):
    if r["state"] == "queued":
        return True
    if r["state"] != "running":
        return False
    try:
        started = datetime.strptime(r.get("started_at") or "", "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return True
    return utcnow() - started < RUN_STALE


def list_runs(limit=None):
    out, seen = [], set()
    req = os.path.join(CFG.runs_dir, "requests")
    for name in sorted(os.listdir(CFG.runs_dir), reverse=True) if os.path.isdir(CFG.runs_dir) else []:
        rid = name[:-5] if name.endswith(".json") else None
        if rid and RUN_ID_RE.match(rid):
            raw = read_json(os.path.join(CFG.runs_dir, name))
            if raw:
                out.append(run_record(raw)); seen.add(rid)
    for name in sorted(os.listdir(req)) if os.path.isdir(req) else []:
        rid = name[:-5] if name.endswith(".json") else None
        if rid and RUN_ID_RE.match(rid) and rid not in seen:
            raw = read_json(os.path.join(req, name))
            if raw:
                out.append(run_record(raw, queued=True))
    out.sort(key=lambda r: r["id"] or "", reverse=True)
    return out[:limit] if limit else out


def start_run(s, job, ip, report_id=None):
    """Write a run request. Returns (record, None) or (None, (status, message)).
    job "report": investigate the one correlation report report_id, as
    investigate.py --report does (whatever its verdict, confidence or the
    investigator's checkpoint).
    job "case": have the investigator open a Kibana case for the saved
    investigation report_id, which opened none (investigate.py --open-case).
    The investigator opens it with its own key, so the case dispatcher sends
    it to the host's node; a case the analyst opened would not be dispatched."""
    ok, why = runs_enabled()
    if not ok:
        return None, (503, why)
    if job not in RUN_JOBS:
        return None, (400, "Choose triage, investigate, both, or a report to investigate.")
    if not user_can_run(s):
        log.warning("run refused for %s from %s: lacks %s", s.username, ip,
                    ", ".join(f"{p} on {n}" for n, p in CFG.run_required))
        return None, (403, "Your Elastic role does not permit starting runs.")
    extra = {}
    if job == "now":
        # Investigate now, from the queue: only a report that is still waiting,
        # and never while an investigation runs (the investigator refuses too,
        # if one starts in between)
        if not isinstance(report_id, str) or not REPORT_DOC_RE.match(report_id):
            return None, (400, "Invalid report.")
        entry = queue_entry(report_id)
        if not entry or entry.get("state") != "queued":
            return None, (409, "This report is no longer waiting in the queue.")
        if investigation_running():
            return None, (409, "Another investigation is running. Try again when it finishes.")
    if job in ("report", "now"):
        if not isinstance(report_id, str) or not REPORT_DOC_RE.match(report_id):
            return None, (400, "Invalid report.")
        # Read it with the analyst's own key: it must exist and be visible to them
        doc = get_report_doc(s.key, CFG.correlation_index, report_id)
        if not doc:
            return None, (404, "No such triage report.")
        host = doc.get("host") or {}
        extra = {"report_id": report_id,
                 "report_host": str((host.get("name") if isinstance(host, dict) else host) or "")[:253]}
    elif job == "case":
        if not isinstance(report_id, str) or not REPORT_DOC_RE.match(report_id):
            return None, (400, "Invalid investigation.")
        doc = get_report_doc(s.key, CFG.investigation_index, report_id)
        if not doc:
            return None, (404, "No such investigation.")
        if (doc.get("case") or {}).get("id") or investigation_case(s.key, report_id):
            return None, (409, "This investigation already has a case.")
        host = doc.get("host") or {}
        extra = {"report_id": report_id,
                 "report_host": str((host.get("name") if isinstance(host, dict) else host) or "")[:253]}
    with RUNS_LOCK:
        if any(run_active(r) for r in list_runs()):
            return None, (409, "Another investigation is running. Try again when it finishes."
                          if job == "now" else "A run is already queued or in progress.")
        now = utcnow()
        rid = f"{now:%Y%m%dT%H%M%SZ}-{secrets.token_hex(4)}"
        rec = {"id": rid, "job": job, "requested_by": s.username, "requested_at": iso(now), "client_ip": ip, **extra}
        req = os.path.join(CFG.runs_dir, "requests")
        tmp = os.path.join(req, f".{rid}.tmp")
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(rec, fh)
        os.replace(tmp, os.path.join(req, f"{rid}.json"))     # the path unit sees a complete file
    log.info("run %s (%s%s) requested by %s from %s", rid, job,
             f" {extra['report_id']}" if extra else "", s.username, ip)
    return run_record(rec, queued=True), None


def run_log(rid, offset):
    """Status plus the log from byte `offset` (the last part only on the first read)."""
    if not RUN_ID_RE.match(rid):
        return None
    status = read_json(os.path.join(CFG.runs_dir, f"{rid}.json"))
    if status:
        rec = run_record(status)
    else:
        raw = read_json(os.path.join(CFG.runs_dir, "requests", f"{rid}.json"))
        if not raw:
            return None
        rec = run_record(raw, queued=True)
    text, truncated, path = "", False, os.path.join(CFG.runs_dir, f"{rid}.log")
    if os.path.isfile(path):
        size = os.path.getsize(path)
        if offset == 0 and size > RUN_LOG_FIRST:
            offset, truncated = size - RUN_LOG_FIRST, True
        offset = min(max(offset, 0), size)
        with open(path, "rb") as fh:
            fh.seek(offset)
            data = fh.read(RUN_LOG_CHUNK)
        text, offset = data.decode("utf-8", "replace"), offset + len(data)
    return {"run": rec, "log": text, "offset": offset, "truncated": truncated}

# ------------------------------------------------------------------ settings

import settings_agent as settings_mod   # noqa: E402  (validation and schema, no side effects)
scope_mod = settings_mod.ns             # note_scope.py: what an analyst note covers

SETTINGS_LOCK = threading.Lock()


def settings_enabled():
    req = os.path.join(CFG.settings_dir, "requests")
    if not os.path.isdir(req):
        return False, "Settings are not set up on this orchestrator. Re-run the orchestrator installer to add them."
    if not os.access(req, os.W_OK | os.X_OK):
        return False, f"The assistant cannot write to {req}. Check its permissions."
    return True, None


# ---------------------------------------------------------------- adding nodes
# Node installer packages, downloadable by any signed-in analyst (they hold no
# secrets; the enrollment secret is separate and administrators only).
NODE_PACKAGES = {"ubuntu-node.tgz": "Linux", "macos-node.tgz": "macOS", "windows-node.zip": "Windows"}
ENROLLMENT_SECRET_RE = re.compile(r"^[A-Za-z0-9._~+/=-]{32,256}$")


def node_downloads():
    """The node packages this orchestrator can hand out, with their SHA-256
    and the version they were built as."""
    d = CFG.downloads_dir
    sums = {}
    try:
        with open(os.path.join(d, "SHA256SUMS"), encoding="utf-8") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) == 2 and re.fullmatch(r"[0-9a-f]{64}", parts[0]):
                    sums[parts[1].lstrip("*")] = parts[0]
    except OSError:
        pass
    out = []
    for name, os_name in NODE_PACKAGES.items():
        p = os.path.join(d, name)
        if os.path.isfile(p):
            out.append({"name": name, "os": os_name, "size": os.path.getsize(p), "sha256": sums.get(name),
                        "url": f"/api/downloads/{name}"})
    version = None
    try:
        with open(os.path.join(d, "VERSION"), encoding="utf-8") as fh:
            lines = fh.read().splitlines()
        v = re.sub(r"[^\w.+-]", "", lines[0]) if lines else ""
        built = re.sub(r"[^\w :.-]", "", lines[1][6:]).strip() if len(lines) > 1 and lines[1].startswith("built ") else ""
        version = (f"{v} (built {built})" if built else v) or None
    except OSError:
        pass
    return {"packages": out, "version": version, "dir": d}


def enrollment_view():
    """The enrollment secret and when it last changed (administrators only)."""
    path = CFG.enrollment_secret_file
    try:
        with open(path, encoding="utf-8") as fh:
            secret = fh.read().strip()
        changed = datetime.fromtimestamp(os.path.getmtime(path), timezone.utc)
    except OSError as exc:
        return {"available": False, "reason": f"The assistant cannot read {path} ({exc.strerror}).",
                "secret": None, "changed_at": None, "file": path}
    return {"available": True, "reason": None, "secret": secret, "changed_at": iso(changed), "file": path}


def enrollment_change(s, body, ip):
    """Administrators replace the enrollment secret: a new random one, or one
    they enter. Nodes already enrolled are not affected; new ones need it."""
    if not user_is_admin(s):
        return None, (403, "Only an administrator (Elastic superuser) can change the enrollment secret.")
    if body.get("generate") is True:
        secret = secrets.token_hex(32)
    else:
        secret = str(body.get("secret") or "").strip()
        if not ENROLLMENT_SECRET_RE.match(secret):
            return None, (400, "Use 32 to 256 characters: letters, digits and . _ ~ + / = - (or generate one).")
    path = CFG.enrollment_secret_file
    try:
        # Rewritten in place, so the file keeps its owner and mode 600
        fd = os.open(path, os.O_WRONLY | os.O_TRUNC)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(secret + "\n")
    except OSError as exc:
        return None, (503, f"The assistant cannot write {path} ({exc.strerror}). Re-run the orchestrator installer.")
    log.warning("enrollment secret %s by %s from %s", "regenerated" if body.get("generate") is True else "replaced",
                s.username, ip)
    return enrollment_view(), None


def installed_version():
    """The VERSION the installer copied next to the backend (line 1, and the
    build time from line 2), shown in the top bar so analysts and
    administrators can see which build is running."""
    try:
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "VERSION"), encoding="utf-8") as fh:
            lines = fh.read().splitlines()
    except OSError:
        return None
    v = re.sub(r"[^\w.+-]", "", lines[0]) if lines else ""
    built = re.sub(r"[^\w :.-]", "", lines[1][6:]).strip() if len(lines) > 1 and lines[1].startswith("built ") else ""
    return (f"{v} (built {built})" if built else v) or None


def user_is_admin(s):
    """Cached per session: does the analyst hold the admin cluster privileges
    (default: all, which Elastic superusers have)?"""
    if s.is_admin is None:
        priv = es("POST", "/_security/user/_has_privileges", s.key,
                  body={"cluster": CFG.settings_admin_cluster})
        s.is_admin = bool(priv.get("has_all_requested"))
    return s.is_admin


def settings_request(kind, extra=None):
    now = utcnow()
    rid = f"{now:%Y%m%dT%H%M%SZ}-{secrets.token_hex(4)}"
    req_dir = os.path.join(CFG.settings_dir, "requests")
    tmp = os.path.join(req_dir, f".{rid}.tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump({"id": rid, "kind": kind, **(extra or {})}, fh)
    os.replace(tmp, os.path.join(req_dir, f"{rid}.json"))
    return rid


def wait_for(path, newer_than=None, timeout=8.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            mtime = os.path.getmtime(path)
            if newer_than is None or mtime > newer_than:
                return True
        except OSError:
            pass
        time.sleep(0.2)
    return False


def settings_view(s):
    schema, by_key = settings_mod.load_schema()
    ok, why = settings_enabled()
    snap_path = os.path.join(CFG.settings_dir, "snapshot.json")
    stale = False
    if ok:
        started = time.time() - 0.5
        settings_request("export")
        stale = not wait_for(snap_path, newer_than=started)
    snap = read_json(snap_path) or {}
    values = snap.get("values") or {}
    out = []
    for spec in schema["settings"]:
        key = spec["key"] if spec["key"] in values else None
        v = values.get(key) if key else None
        item = {k: spec.get(k) for k in ("key", "category", "type", "default", "default_note", "description",
                                         "choices", "min", "required")}
        item["managed"] = bool(spec.get("managed"))
        item["source"] = "env" if key else "default"
        item["set_as"] = None
        if spec["type"] == "secret":
            item["value"] = None
            item["is_set"] = bool(isinstance(v, dict) and v.get("set"))
        else:
            item["value"] = v if isinstance(v, str) else None
        out.append(item)
    known = {spec["key"] for spec in schema["settings"]}
    other = [{"key": k, "value": (None if isinstance(v, dict) else v),
              "is_set": bool(v.get("set")) if isinstance(v, dict) else None}
             for k, v in sorted(values.items()) if k not in known]
    can_edit = ok and user_is_admin(s)
    return {"enabled": ok, "reason": why, "categories": schema["categories"], "settings": out,
            "other": other, "snapshot_at": snap.get("at"), "modified": snap.get("modified"),
            "env_file": snap.get("env_file"), "error": snap.get("error"), "stale": stale or not snap,
            "can_edit": can_edit,
            "admin_requirement": "the Elastic cluster privilege " + ", ".join(CFG.settings_admin_cluster)
                                 + " (Elastic superusers have it)"}


def settings_apply(s, changes, ip):
    ok, why = settings_enabled()
    if not ok:
        return None, (503, why)
    if not user_is_admin(s):
        log.warning("settings change refused for %s from %s: not an administrator", s.username, ip)
        return None, (403, "Only Elastic superusers can change settings.")
    _, by_key = settings_mod.load_schema()
    clean, errors = settings_mod.validate(changes, by_key)
    if errors:
        return None, (400, "; ".join(errors))
    with SETTINGS_LOCK:
        rid = settings_request("apply", {"requested_by": s.username, "changes": clean})
        log.info("settings change %s requested by %s from %s: %s", rid, s.username, ip, ", ".join(sorted(clean)))
        res_path = os.path.join(CFG.settings_dir, f"{rid}.result.json")
        if not wait_for(res_path, timeout=15.0):
            return None, (504, "The change is queued but the settings service has not answered yet. "
                               "Reload the page in a minute; check journalctl -u siem-ai-settings if it persists.")
    res = read_json(res_path) or {"ok": False, "errors": ["the settings service's answer could not be read"]}
    if not res.get("ok"):
        return None, (400, "; ".join(res.get("errors") or ["refused"]))
    return {"changed": res.get("changed", []), "backup": res.get("backup")}, None

# ------------------------------------------------------------------ analyst writes

NOTES_LOCK = threading.Lock()


NOTE_REVIEW_DAYS = 30       # a note no verdict has rested on for this long is shown for review


def note_usage(key):
    """{note id: {"applied", "last"}}: how many reports' verdicts rested on each
    note, and when the last one did (read with the analyst's key). None when the
    reports cannot be read."""
    out = {}
    for index in (CFG.correlation_index, CFG.investigation_index):
        try:
            r = es("POST", f"/{urllib.parse.quote(index)}/_search", key, body={
                "size": 0, "query": {"exists": {"field": "notes_applied"}},
                "aggs": {"n": {"terms": {"field": "notes_applied", "size": 1000},
                               "aggs": {"last": {"max": {"field": "@timestamp"}}}}}})
        except Upstream:
            return None
        for bk in ((r or {}).get("aggregations") or {}).get("n", {}).get("buckets", []):
            u = out.setdefault(bk["key"], {"applied": 0, "last": ""})
            u["applied"] += bk["doc_count"]
            u["last"] = max(u["last"], bk["last"].get("value_as_string") or "")
    return out


def known_host_addresses(key, days=30):
    """The addresses of the hosts triage reported on in the last `days` days
    (read with the analyst's key), for the warning about host ranges that hold
    no host. None when the reports cannot be read."""
    try:
        r = es("POST", f"/{urllib.parse.quote(CFG.correlation_index)}/_search", key, body={
            "size": 0, "query": {"range": {"@timestamp": {"gte": f"now-{int(days)}d"}}},
            "aggs": {f: {"terms": {"field": f, "size": 5000}}
                     for f in ("host.ip", "host_context.ips")}})
    except Upstream:
        return None
    aggs = (r or {}).get("aggregations") or {}
    return sorted({str(b["key"]) for a in aggs.values() for b in a.get("buckets", [])})


def notes_view(s):
    ok, why = settings_enabled()
    snap = os.path.join(CFG.settings_dir, "notes.json")
    stale = False
    if ok:
        started = time.time() - 0.5
        settings_request("export")
        stale = not wait_for(snap, newer_than=started)
    data = read_json(snap) or {}
    if data.get("error"):
        ok, why = False, f"The notes cannot be read: {data['error']}."
    usage = note_usage(s.key)
    known = known_host_addresses(s.key)
    cutoff = iso(utcnow() - timedelta(days=NOTE_REVIEW_DAYS))
    notes = [n for n in map(scope_mod.upgrade, data.get("notes") or []) if n]
    notes.sort(key=lambda n: n.get("created_at") or "", reverse=True)
    for n in notes:
        n["active"] = scope_mod.active(n)
        n["scope"] = scope_mod.scope_text(n)
        n["unmatched_networks"] = scope_mod.unmatched_networks(n, known) if known else []
        # A note merged from others inherits their record
        ids = [n["id"]] + list(n.get("merged_from") or []) + ([n["replaces"]] if n.get("replaces") else [])
        used = [usage[i] for i in ids if i in usage] if usage is not None else []
        n["applied"] = sum(u["applied"] for u in used) if usage is not None else None
        n["last_applied"] = max((u["last"] for u in used), default=None)
        n["review"] = bool(n["active"] and usage is not None and str(n.get("created_at")) < cutoff
                           and (n["last_applied"] or "") < cutoff)
    return {"enabled": ok, "reason": why, "stale": stale or not data, "notes": notes,
            "proposals": [dict(p, sources=p.get("sources") or [],
                               unmatched_networks=scope_mod.unmatched_networks(p, known) if known else [])
                          for p in data.get("proposals") or []],
            "merges": data.get("merges") or [],
            "review_days": NOTE_REVIEW_DAYS,
            "can_add": ok and user_can_run(s), "is_admin": ok and user_is_admin(s), "me": s.username}


def notes_text():
    """Active analyst notes for the chat prompt (from the last snapshot)."""
    data = read_json(os.path.join(CFG.settings_dir, "notes.json")) or {}
    return "\n".join(f"- [{scope_mod.scope_text(n)}] {n['text']} (by {n.get('created_by')}"
                     + (f", until {n['expires_at']}" if n.get("expires_at") else "") + ")"
                     for n in map(scope_mod.upgrade, data.get("notes") or []) if n and scope_mod.active(n))


def note_fields(b):
    """A note's text and scope from a request body; the settings service checks them."""
    def strings(v):
        return [str(x)[:400] for x in v[:100]] if isinstance(v, list) else str(v or "")[:8000]
    return {"text": str(b.get("text", ""))[:4000], "hosts": strings(b.get("hosts")),
            "networks": strings(b.get("networks")), "sources": strings(b.get("sources")),
            "alerts": strings(b.get("alerts")),
            "expires_at": b.get("expires_at") or None}


def notes_change(s, kind, payload, ip):
    ok, why = settings_enabled()
    if not ok:
        return None, (503, why)
    if not user_can_run(s):
        return None, (403, "Your Elastic role does not permit this. Analyst notes require "
                           + ", ".join(f"{p} on {n}" for n, p in CFG.run_required) + ".")
    if kind in ("note_remove", "note_edit", "note_restore"):
        data = read_json(os.path.join(CFG.settings_dir, "notes.json")) or {}
        note = next((n for n in data.get("notes") or [] if n.get("id") == payload.get("note_id")), None)
        if not note:
            return None, (404, "No such note.")
        if note.get("created_by") != s.username and not user_is_admin(s):
            return None, (403, "Only the note's author or an Elastic superuser can change it.")
    with NOTES_LOCK:
        rid = settings_request(kind, {"requested_by": s.username, **payload})
        log.info("analyst note change %s (%s) requested by %s from %s", rid, kind, s.username, ip)
        res_path = os.path.join(CFG.settings_dir, f"{rid}.result.json")
        if not wait_for(res_path, timeout=15.0):
            return None, (504, "The request is queued but the settings service has not answered yet.")
    res = read_json(res_path) or {"ok": False, "errors": ["the settings service's answer could not be read"]}
    return (res, None) if res.get("ok") else (None, (400, "; ".join(res.get("errors") or ["refused"])))


def directives_enabled():
    for path, what in ((CFG.node_bin, "Node.js"), (CFG.directive_tool, "the fleet's directive tool"),
                       (CFG.state_db, "the fleet queue")):
        if not os.path.exists(path):
            return False, f"Directives are not available on this orchestrator ({what} is missing): it runs no fleet."
    return True, None


def run_directive(s, body, dry_run, ip):
    ok, why = directives_enabled()
    if not ok:
        return None, (503, why)
    if not user_can_run(s):
        return None, (403, "Your Elastic role does not permit sending directives. They require "
                           + ", ".join(f"{p} on {n}" for n, p in CFG.run_required) + ".")
    req = {"node": str(body.get("node_uid") or body.get("hostname") or "")[:253], "analyst": s.username,
           "objective": str(body.get("objective", ""))[:4000], "ttl_hours": body.get("ttl_hours", 24),
           "dry_run": bool(dry_run), "case": None}
    cid = str(body.get("case_id") or "")
    if cid:
        if not CASE_ID_RE.match(cid):
            return None, (400, "Invalid case.")
        c = get_case(s.key, cid)["case"]
        host = next((t[5:] for t in c.get("tags") or [] if t.startswith("host:")), "")
        req["case"] = {"id": cid, "title": c.get("title") or "", "host": host,
                       "excerpt": (c.get("description") or "")[:4000]}
    env = {"PATH": "/usr/bin:/bin", "HOME": os.environ.get("HOME", "/"), "STATE_DB": CFG.state_db,
           "KIBANA_URL": CFG.kibana_url, "KIBANA_SPACE": CFG.kibana_space}
    try:
        p = subprocess.run([CFG.node_bin, CFG.directive_tool], input=json.dumps(req).encode(),
                           capture_output=True, env=env, timeout=30, check=False)
        res = json.loads(p.stdout.decode() or "{}")
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        log.error("directive tool failed: %s", exc)
        return None, (500, "The directive could not be prepared. Ask an administrator to check the assistant's logs.")
    if not res.get("ok"):
        return None, (400, res.get("error") or "refused")
    if not dry_run:
        log.info("directive %s queued for %s by %s from %s%s", res.get("task_id"), res.get("node"), s.username,
                 ip, f" (case {cid})" if cid else "")
    return res, None


# ------------------------------------------------------------------ remediation
# An analyst who holds the Elastic application privilege agentic-fleet:remediate
# (role agentic-fleet-remediator; superusers hold every application privilege)
# requests a remediation of one node. This service checks the privilege with
# the analyst's own key and writes the request; the root minting service
# (remediate-mint.js) checks it against the policy and mints a single-use
# approval with the node's key; the enqueue step queues it for the node's next
# poll. The node's executor checks the approval and the policy again and runs
# nothing unless it is live. This service never holds a node key.

REMEDIATION_APP, REMEDIATION_PRIV, REMEDIATION_ROLE = "agentic-fleet", "remediate", "agentic-fleet-remediator"
REMEDIATION_ID_RE = re.compile(r"^rem-\d{8}T\d{6}Z-[0-9a-f]{8}$")
REMEDIATION_LOCK = threading.Lock()
def _ascii(v):
    return isinstance(v, str) and bool(re.fullmatch(r"[\x20-\x7e]*", v))


def _ipnet(v):
    if not isinstance(v, str) or not 0 < len(v) <= 64 or not _ascii(v) or "%" in v:
        return False
    ip, _, plen = v.partition("/")
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if a.version == 4 and not re.fullmatch(r"(\d{1,3}\.){3}\d{1,3}", ip):
        return False
    if not _:
        return True
    if not re.fullmatch(r"\d{1,3}", plen):
        return False
    return (8 if a.version == 4 else 16) <= int(plen) <= (32 if a.version == 4 else 128)


def _endpoints(v):
    if not isinstance(v, str) or len(v) > 4096:
        return False
    if v == "":
        return True
    items = v.split(",")
    return len(items) <= 32 and all(
        (m := re.fullmatch(r"(\[[0-9A-Fa-f:.]{2,45}\]|[A-Za-z0-9][A-Za-z0-9.-]{0,252}):(\d{1,5})", e))
        and 1 <= int(m.group(2)) <= 65535 for e in items)


def _abspath(v):
    return (isinstance(v, str) and bool(re.fullmatch(r"/[\x20-\x7e]{1,4095}", v)) and "//" not in v
            and not {"..", "."} & set(v.split("/")))


def _winpath(v):
    return (isinstance(v, str) and bool(re.fullmatch(r"[A-Za-z]:\\[\x20-\x7e]{1,4093}", v))
            and not re.search(r"(^|\\)\.\.?(\\|$)", v) and not re.search(r'[<>"|?*]', v[2:]) and "\\\\" not in v)


def _is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


# The argument types of policy.json (version 3), as transport/node/intent.js
# checks them; the node checks again, so this only gives the analyst an early,
# clear error.
REMEDIATION_TYPES = {
    "ipv4": lambda v: isinstance(v, str) and bool(re.fullmatch(r"(\d{1,3}\.){3}\d{1,3}", v))
                      and all(0 <= int(o) <= 255 for o in v.split(".")),
    "ipnet": _ipnet,
    "int": lambda v: _is_int(v) and v >= 0,
    "pid": lambda v: _is_int(v) and 1 < v <= 4194304,
    "bool": lambda v: isinstance(v, bool),
    "token": lambda v: isinstance(v, str) and bool(re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9._@-]{0,63}", v)),
    "username": lambda v: isinstance(v, str) and bool(re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,63}", v))
                          and not re.fullmatch(r"\.+", v),
    "timestamp": lambda v: isinstance(v, str) and bool(re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{1,9})?Z", v)),
    "sha256": lambda v: isinstance(v, str) and bool(re.fullmatch(r"[0-9a-fA-F]{64}", v)),
    "fingerprint": lambda v: isinstance(v, str) and bool(re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", v)),
    "domain": lambda v: isinstance(v, str) and len(v) <= 253 and bool(re.fullmatch(
        r"(?=[A-Za-z0-9])([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z][A-Za-z0-9-]{0,61}[A-Za-z0-9]", v)),
    "label": lambda v: isinstance(v, str) and bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", v)),
    "taskname": lambda v: isinstance(v, str) and len(v) <= 256 and _ascii(v) and bool(re.fullmatch(
        r"(\\[A-Za-z0-9 ._()-]{1,128})+|[A-Za-z0-9_][A-Za-z0-9._@-]{0,120}\.timer", v))
        and not re.search(r"(^|\\)\.\.?(\\|$)", v),
    "entryname": lambda v: isinstance(v, str) and bool(re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9 ._()@{}-]{0,254}", v))
                           and ".." not in v,
    "evidence": lambda v: isinstance(v, str) and bool(re.fullmatch(r"rem-[A-Za-z0-9-]{8,64}", v)),
    "abspath": _abspath,
    "winpath": _winpath,
    "filepath": lambda v: _abspath(v) or _winpath(v),
    "endpoints": _endpoints,
}
# Set by the orchestrator, never by the analyst: hidden from the form
REMEDIATION_HIDDEN_ARGS = {("contain_host", "allow"), ("block_ip", "protect"), ("block_domain", "protect")}
# What the form asks for each argument (op-specific first, then by name)
REMEDIATION_ARG_HELP = {
    ("block_ip", "ip"): "IP address or CIDR range to block (IPv4 or IPv6)",
    ("block_ip", "direction"): "Direction",
    ("kill_process", "pid"): "Process ID (PID) on the node",
    ("kill_process", "start_time"): "Process start time, UTC (process.start in Elastic, e.g. 2026-12-14T11:50:00Z)",
    ("kill_process", "exe_sha256"): "Executable SHA-256 (optional; process.hash.sha256)",
    ("kill_process", "tree"): "Also stop its child processes",
    ("disable_service", "name"): "Service name (Linux unit, macOS launchd label or Windows service name)",
    ("disable_service", "domain"): "macOS launchd domain (optional; default system)",
    ("disable_service", "uid"): "macOS user ID for the gui or user domain",
    ("quarantine_file", "path"): "Full path of the file on the node",
    ("remove_group_member", "group"): "Administrators group (sudo, wheel, admin or Administrators)",
    ("revoke_ssh_key", "fingerprint"): "Key fingerprint (ssh-keygen -lf: SHA256:...)",
    ("disable_scheduled_task", "kind"): "Kind of task",
    ("disable_scheduled_task", "name"): "Task (Windows: \\Folder\\Name; systemd: name.timer)",
    ("disable_scheduled_task", "line_sha256"): "SHA-256 of the exact cron line (cron only)",
    ("disable_launch_item", "label"): "launchd label (the plist's name without .plist)",
    ("disable_autorun_entry", "location"): "Where it starts from",
    ("disable_autorun_entry", "name"): "Registry value name, or the Startup folder item's file name",
    ("disable_autorun_entry", "user"): "Account (for the user's own Run keys or Startup folder)",
    ("restore_security_agent", "name"): "Security agent (as listed in the node's SECURITY_AGENTS)",
    ("block_domain", "domain"): "Domain to sinkhole (the exact name; block subdomains separately)",
    "user": "Local account name",
    "evidence_id": "Request ID of the action to undo",
}
# Actions a node reports through exec_status. Nodes that do not report them
# run an older executor (policy version 2), whose argument types differ, so
# only containment is offered there.
REMEDIATION_LEGACY_ACTIONS = ("contain_host", "release_host")


def remediation_policy():
    return read_json(CFG.remediation_policy) or {}


# The fleet's execution mode: live or dry-run for every node whose executor
# follows the orchestrator (the default; a host can be pinned to dry-run with
# the node installer's --exec-dry-run). The minting service signs the mode into
# each approval. Administrators change it in the Settings tab.
def _remediation_settings_file():
    return os.path.join(CFG.remediation_dir, "settings.json")


def remediation_settings():
    """enabled: remediation on (default) or turned off by an administrator;
    live: approved actions run (true) or are only described (false, default)."""
    st = read_json(_remediation_settings_file())
    st = st if isinstance(st, dict) else {}
    return {"enabled": st.get("enabled") is not False, "live": st.get("live") is True,
            "changed_by": st.get("changed_by"), "changed_at": st.get("changed_at")}


def set_remediation_settings(user, **changes):
    cur = remediation_settings()
    st = {"enabled": changes.get("enabled", cur["enabled"]), "live": changes.get("live", cur["live"]),
          "changed_by": user, "changed_at": iso(utcnow())}
    path = _remediation_settings_file()
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(st, fh)
    os.chmod(tmp, 0o640)
    os.replace(tmp, path)
    return remediation_settings()


def node_effective_live(node, fleet_live):
    """Live, dry-run or unknown for one node: a pinned host is dry-run; a host
    that follows the orchestrator takes the fleet setting; an older executor
    reports its own local mode."""
    st = node.get("exec_status") or {}
    if not st:
        return None
    mode = st.get("exec_mode")
    if mode == "dry-run":
        return False
    if mode == "orchestrator":
        return bool(fleet_live)
    return bool(st.get("live"))


def remediation_switch():
    """REMEDIATION_ENABLED in remediation.env (the orchestrator installer's
    --no-remediation / --remediation); on when the file does not say."""
    try:
        with open(CFG.remediation_env, encoding="utf-8") as fh:
            for line in fh:
                k, _, v = line.strip().partition("=")
                if k.strip() == "REMEDIATION_ENABLED":
                    return v.strip().strip('"\'').lower() not in ("false", "0", "no", "off")
    except OSError:
        pass
    return True


def remediation_enabled():
    """Remediation can be requested: available on this orchestrator and not
    turned off in the Settings tab."""
    ok, why = remediation_available()
    if ok and not remediation_settings()["enabled"]:
        return False, ("Remediation is turned off in the Settings tab: AI Fleet nodes only investigate. An "
                       "administrator can turn it back on there.")
    return ok, why


def remediation_available():
    """The orchestrator installer set remediation up and did not make this a
    read-only deployment (--no-remediation), which the Settings tab cannot undo."""
    if not os.path.exists(CFG.state_db):
        return False, "Remediation is not available on this orchestrator: it runs no fleet."
    if not remediation_switch():
        return False, ("Remediation is turned off on this orchestrator (read-only mode): AI Fleet nodes only "
                       "investigate. An administrator can turn it on by re-running the orchestrator installer "
                       "with --remediation.")
    req = os.path.join(CFG.remediation_dir, "requests")
    if not os.path.isdir(req) or not remediation_policy().get("ops"):
        return False, ("Remediation is not set up on this orchestrator. Re-run the orchestrator installer "
                       "to add it.")
    if not os.access(req, os.W_OK | os.X_OK):
        return False, f"The assistant cannot write to {req}. Check its permissions."
    return True, None


def user_can_remediate(s):
    """Cached per session: does the analyst hold agentic-fleet:remediate?"""
    if s.can_remediate is None:
        priv = es("POST", "/_security/user/_has_privileges", s.key, body={
            "application": [{"application": REMEDIATION_APP, "privileges": [REMEDIATION_PRIV], "resources": ["*"]}]})
        s.can_remediate = bool(priv.get("has_all_requested"))
    return s.can_remediate


def _arg_help(op, k):
    return REMEDIATION_ARG_HELP.get((op, k)) or REMEDIATION_ARG_HELP.get(k) or k


def remediation_actions():
    """The actions analysts can request: the policy's "allow" actions, with
    their arguments (minus those the orchestrator sets), what each does, its
    undo and the platforms it runs on."""
    out = []
    ops = remediation_policy().get("ops") or {}
    for op, spec in ops.items():
        if str(spec.get("verdict", "")).lower() != "allow":
            continue
        args = []
        for k, t in (spec.get("args") or {}).items():
            if (op, k) in REMEDIATION_HIDDEN_ARGS:
                continue
            optional = t.endswith("?")
            t = t.rstrip("?")
            args.append({"name": k, "type": "enum" if t.startswith("enum:") else t,
                         "choices": t[5:].split(",") if t.startswith("enum:") else None,
                         "optional": optional, "label": _arg_help(op, k)})
        out.append({"op": op, "describe": spec.get("describe", ""), "args": args,
                    "category": spec.get("category"), "mitre": ", ".join(spec.get("mitre") or []) or None,
                    "undo": spec.get("undo"), "platforms": spec.get("platforms") or [],
                    "preview": spec.get("preview") or {},
                    # An inverse names the request it reverses (evidence_id); release_host reverses containment
                    "is_undo": "evidence_id" in (spec.get("args") or {}) or op == "release_host"})
    return out


def node_actions(node):
    """The ops this node's executor runs (its exec_status), or containment
    only for an older executor that does not say."""
    st = node.get("exec_status") or {}
    acts = st.get("actions")
    if isinstance(acts, list):
        return [a for a in acts if isinstance(a, str)]
    return list(REMEDIATION_LEGACY_ACTIONS)


def _preview_commands(spec, args, platform):
    """The commands an action runs on this node's platform, from the policy's
    preview, with the request's values filled in (display only)."""
    lines = (spec.get("preview") or {}).get(platform or "") or []
    return [re.sub(r"\{(\w+)\}", lambda m: str(args.get(m.group(1), m.group(0))), str(l)) for l in lines]


def _coerce_arg(t, v):
    """Form values arrive as text: numbers and true/false become JSON types."""
    if isinstance(v, str):
        v = v.strip()
        if t in ("int", "pid") and v.isdigit():
            return int(v)
        if t == "bool" and v.lower() in ("true", "false"):
            return v.lower() == "true"
    return v


def remediation_sent(rid):
    if not REMEDIATION_ID_RE.match(str(rid or "")):
        return None
    rec = read_json(os.path.join(CFG.remediation_dir, "sent", f"{rid}.json"))
    return rec if isinstance(rec, dict) else None


def contain_allow():
    return _kv_file(CFG.remediation_env).get("CONTAIN_ALLOW", "")


def _node_version(b):
    """{version, built, source} for the code the node runs: what it reported on
    its latest poll (source "poll"), or, for nodes installed before polls
    carried it, the version of its last finished install or upgrade as its
    installer recorded it (source "install"). None if neither is known."""
    cols = b.keys()
    if "node_version" in cols and b["node_version"]:
        try:
            v = json.loads(b["node_version"])
        except ValueError:
            v = None
        if isinstance(v, dict) and v.get("version"):
            return {"version": v["version"], "built": v.get("built"), "source": "poll"}
    if "installs" in cols and b["installs"]:
        try:
            runs = json.loads(b["installs"])
        except ValueError:
            runs = []
        for r in reversed(runs if isinstance(runs, list) else []):
            if isinstance(r, dict) and r.get("action") in ("install", "upgrade"):
                ver = r.get("version")
                if r.get("finished") and isinstance(ver, str) and re.fullmatch(r"[\w.+-]{1,60}", ver):
                    return {"version": ver, "built": None, "source": "install"}
                break
    return None


def _exec_status(raw):
    try:
        st = json.loads(raw or "null")
    except ValueError:
        st = None
    return st if isinstance(st, dict) else None


def remediation_nodes():
    with contextlib.closing(fleet_db()) as con:
        rows = con.execute("SELECT * FROM bindings ORDER BY hostname").fetchall()
    out = []
    for b in rows:
        cols = b.keys()
        current = b["current_hostname"] if "current_hostname" in cols and b["current_hostname"] else b["hostname"]
        n = {"node_uid": b["node_uid"], "hostname": current, "enrolled_as": b["hostname"],
             "last_seen": b["last_seen"], "version": _node_version(b),
             "exec_status": _exec_status(b["exec_status"]) if "exec_status" in cols else None}
        n["actions"] = node_actions(n)
        n["platform"] = (n["exec_status"] or {}).get("platform")
        n["policy_version"] = (n["exec_status"] or {}).get("policy_version")
        out.append(n)
    return out


def remediation_history(node_uid=None, limit=50):
    """Requests this service sent, newest first, with where each one is: being
    approved, refused (and why), queued, delivered, done (the node's result) or
    expired."""
    sent_dir = os.path.join(CFG.remediation_dir, "sent")
    try:
        names = sorted((n for n in os.listdir(sent_dir) if n.endswith(".json")), reverse=True)
    except OSError:
        names = []
    rows = {}
    try:
        with contextlib.closing(fleet_db()) as con:
            tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if "remediation" in tables:
                for r in con.execute("SELECT id, status, created_at, expires_at, delivered_at, result, result_at "
                                     "FROM remediation ORDER BY created_at DESC LIMIT 500"):
                    rows[r["id"]] = dict(r)
    except (OSError, sqlite3.Error):
        pass
    out = []
    for n in names:
        rec = read_json(os.path.join(sent_dir, n))
        if not isinstance(rec, dict) or (node_uid and rec.get("node_uid") != node_uid):
            continue
        rid = rec.get("id")
        res = read_json(os.path.join(CFG.remediation_dir, "results", f"{rid}.json")) or {}
        row = rows.get(rid)
        result = None
        if row and row.get("result"):
            try:
                result = json.loads(row["result"])
            except ValueError:
                result = None
        if row:
            state = row["status"]
        elif res and not res.get("ok"):
            state = "refused"
        elif os.path.exists(os.path.join(CFG.remediation_dir, "requests", f"{rid}.json")) \
                or os.path.exists(os.path.join(CFG.remediation_dir, "outbox", f"{rid}.json")):
            state = "approving"
        else:
            state = "unknown"
        out.append({"id": rid, "node_uid": rec.get("node_uid"), "hostname": rec.get("hostname"),
                    "op": rec.get("op"), "args": rec.get("args") or {}, "reason": rec.get("reason"),
                    "case_id": rec.get("case_id"), "requested_by": rec.get("requested_by"),
                    "requested_at": rec.get("requested_at"), "state": state,
                    "error": res.get("error") if state == "refused" else None,
                    "queued_at": res.get("queued_at"), "expires_at": (row or {}).get("expires_at") or res.get("expires_at"),
                    "delivered_at": (row or {}).get("delivered_at"), "result": result,
                    "result_at": (row or {}).get("result_at")})
        if len(out) >= limit:
            break
    return out


def remediation_view(s, node_uid=None):
    ok, why = remediation_enabled()
    view = {"enabled": ok, "reason": why, "can_remediate": False, "role": REMEDIATION_ROLE,
            "actions": [], "nodes": [], "history": [], "contain_allow": "", "fleet": remediation_settings()}
    if not ok:
        return view
    fleet = view["fleet"]
    nodes = remediation_nodes()
    for n in nodes:
        n["effective_live"] = node_effective_live(n, fleet["live"])
    view.update(can_remediate=user_can_remediate(s), actions=remediation_actions(), nodes=nodes,
                history=remediation_history(node_uid), contain_allow=contain_allow())
    return view


def remediation_settings_view():
    """For the Settings tab: whether remediation is available here, on or off,
    and live or dry-run."""
    ok, why = remediation_available()
    view = {"available": ok, "reason": why, **remediation_settings(), "nodes_pinned": 0, "nodes_older": 0}
    if ok:
        try:
            for n in remediation_nodes():
                st = n["exec_status"] or {}
                if st.get("exec_mode") == "dry-run":
                    view["nodes_pinned"] += 1
                elif st and "exec_mode" not in st:
                    view["nodes_older"] += 1
        except (OSError, sqlite3.Error):
            pass
    return view


def remediation_settings_change(s, body, ip):
    """Administrators turn remediation on or off, and live or dry-run, for the fleet."""
    ok, why = remediation_available()
    if not ok:
        return None, (503, why)
    if not user_is_admin(s):
        return None, (403, "Only an administrator (Elastic superuser) can change remediation settings.")
    changes = {k: body[k] for k in ("enabled", "live") if k in body}
    if not changes or not all(isinstance(v, bool) for v in changes.values()):
        return None, (400, "Say whether remediation is on, or whether it runs live.")
    set_remediation_settings(s.username, **changes)
    st = remediation_settings()
    log.warning("remediation settings changed by %s from %s: %s", s.username, ip,
                ", ".join(f"{k} {'on' if v else 'off'}" if k == "enabled" else f"{'LIVE' if v else 'dry-run'}"
                          for k, v in changes.items()))
    return remediation_settings_view(), None


def remediation_request(s, body, preview, ip):
    """Check and, unless previewing, write a remediation request. Returns
    (result, None) or (None, (status, message))."""
    ok, why = remediation_enabled()
    if not ok:
        return None, (503, why)
    if not user_can_remediate(s):
        log.warning("remediation refused for %s from %s: lacks %s:%s", s.username, ip, REMEDIATION_APP, REMEDIATION_PRIV)
        return None, (403, f"Your Elastic account cannot request remediation. An administrator can assign the role "
                           f"{REMEDIATION_ROLE} (in addition to your usual roles).")
    node = next((n for n in remediation_nodes() if n["node_uid"] == str(body.get("node_uid") or "")), None)
    if not node:
        return None, (404, "No such enrolled node.")
    actions = {a["op"]: a for a in remediation_actions()}
    op = str(body.get("op") or "")
    if op not in actions:
        return None, (400, "Choose one of the available actions.")
    if op not in node["actions"]:
        if node["policy_version"] is None and op not in REMEDIATION_LEGACY_ACTIONS:
            ver = (node.get("version") or {}).get("version") or "a version older than v0.3.0"
            return None, (400, f"{node['hostname']} runs {ver}, whose remediation executor has not reported its "
                               "actions, so only containment is offered. Re-run the node installer to upgrade it, "
                               "and check that its executor is running.")
        return None, (400, f"{node['hostname']} does not run {op} (not available on its platform).")
    spec = (remediation_policy().get("ops") or {}).get(op, {})
    args = {}
    given = body.get("args") if isinstance(body.get("args"), dict) else {}
    for k, t in (spec.get("args") or {}).items():
        if (op, k) in REMEDIATION_HIDDEN_ARGS:
            continue                    # set by the orchestrator when the request is approved
        optional = t.endswith("?")
        t = t.rstrip("?")
        v = _coerce_arg(t, given.get(k))
        if optional and (v is None or v == ""):
            continue
        good = (t.startswith("enum:") and v in t[5:].split(",")) or \
               (t in REMEDIATION_TYPES and REMEDIATION_TYPES[t](v))
        if not good:
            return None, (400, f"Enter a valid value for {_arg_help(op, k)}.")
        args[k] = v
    undoes = None
    if "evidence_id" in args:
        # An undo names the request whose change it reverses: on this node, and
        # an action this op undoes
        prev = remediation_sent(args["evidence_id"])
        prev_op = (prev or {}).get("op")
        if not prev or prev.get("node_uid") != node["node_uid"]:
            return None, (400, "That request ID is not a request sent to this node.")
        if ((remediation_policy().get("ops") or {}).get(prev_op) or {}).get("undo") != op:
            return None, (400, f"{op} does not undo {prev_op}.")
        undoes = {"id": prev.get("id"), "op": prev_op, "args": prev.get("args") or {},
                  "requested_by": prev.get("requested_by"), "requested_at": prev.get("requested_at")}
    reason = str(body.get("reason") or "").strip()
    if not 10 <= len(reason) <= 2000:
        return None, (400, "Give a reason of 10 to 2,000 characters; the ledger records it with your name.")
    cid = str(body.get("case_id") or "")
    if cid and not CASE_ID_RE.match(cid):
        return None, (400, "Invalid case.")
    st = node["exec_status"] or {}
    fleet = remediation_settings()
    dry_only = body.get("dry_run") is True
    eff = node_effective_live(node, fleet["live"])
    warnings = []
    if dry_only:
        warnings.append("Dry run requested: the node describes what it would do and changes nothing.")
    elif st.get("exec_mode") == "dry-run":
        warnings.append("This host is pinned to dry-run (node installer --exec-dry-run): nothing changes on it. "
                        "Re-run its installer with --exec-follow to follow the orchestrator.")
    elif st.get("exec_mode") == "orchestrator" and not fleet["live"]:
        warnings.append("Remediation execution is dry-run for the fleet: nothing changes on the host. "
                        "An administrator can turn it live in the Settings tab.")
    if not node["exec_status"]:
        warnings.append("This node has not reported its remediation executor yet (it may run an older version, "
                        "or the executor is not running). The request may fail on the node.")
    elif "exec_mode" not in st and not st.get("live"):
        warnings.append("This node runs an older executor in dry-run mode: nothing changes on the host. Re-run "
                        "its installer to follow the orchestrator's setting.")
    if op == "contain_host" and st.get("contained"):
        warnings.append("This host is already contained; containing it again refreshes the allowlist.")
    if op == "release_host" and node["exec_status"] and not st.get("contained"):
        warnings.append("This host does not report being contained.")
    if op == "contain_host":
        warnings.append("If the node cannot reach this orchestrator within 10 minutes of containment, it "
                        "releases itself, so a wrong allowlist cannot lock it out.")
    if op in ("block_ip", "block_domain"):
        warnings.append("The orchestrator, the node's model endpoint, its DNS servers and the containment "
                        "allowlist are protected: the node refuses a block that covers any of them.")
    if op == "block_domain":
        warnings.append("A hosts-file sinkhole does not stop software that resolves names itself (DNS over HTTPS "
                        "or a hard-coded resolver). Block the addresses too.")
    if actions[op]["undo"] is None and not actions[op]["is_undo"]:
        warnings.append("This action cannot be undone from here.")
    summary = {"node_uid": node["node_uid"], "hostname": node["hostname"], "op": op,
               "describe": actions[op]["describe"], "args": args, "reason": reason, "case_id": cid or None,
               "undo": actions[op]["undo"], "undoes": undoes, "platform": node["platform"],
               "commands": _preview_commands(spec, args, node["platform"]),
               "live": (False if dry_only else eff), "dry_run": dry_only,
               "contained": bool(st.get("contained")) if node["exec_status"] else None,
               "last_seen": node["last_seen"], "warnings": warnings,
               "contain_allow": contain_allow() if op == "contain_host" else None}
    if preview:
        return summary, None
    now = utcnow()
    rid = f"rem-{now:%Y%m%dT%H%M%SZ}-{secrets.token_hex(4)}"
    # hostname: the name the node enrolled under, which names its key on the orchestrator
    req = {"id": rid, "node_uid": node["node_uid"], "hostname": node["enrolled_as"], "op": op, "args": args,
           "reason": reason, "requested_by": s.username, "case_id": cid or None, "dry_run": dry_only}
    rec = {**req, "hostname": node["hostname"], "enrolled_as": node["enrolled_as"], "requested_at": iso(now),
           "client_ip": ip}
    with REMEDIATION_LOCK:
        sent = os.path.join(CFG.remediation_dir, "sent")
        os.makedirs(sent, mode=0o750, exist_ok=True)
        tmp = os.path.join(sent, f".{rid}.tmp")
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(rec, fh)
        os.replace(tmp, os.path.join(sent, f"{rid}.json"))
        rdir = os.path.join(CFG.remediation_dir, "requests")
        tmp = os.path.join(rdir, f".{rid}.tmp")
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(req, fh)
        os.replace(tmp, os.path.join(rdir, f"{rid}.json"))     # the path unit sees a complete file
    log.info("remediation %s (%s %s) for %s requested by %s from %s%s", rid, op, json.dumps(args),
             node["hostname"], s.username, ip, f" (case {cid})" if cid else "")
    # The minting and enqueue services usually answer within a second or two
    wait_for(os.path.join(CFG.remediation_dir, "results", f"{rid}.json"), timeout=8.0)
    hist = next((h for h in remediation_history(node["node_uid"], 200) if h["id"] == rid), None)
    return {**summary, "id": rid, "state": (hist or {}).get("state", "approving"),
            "error": (hist or {}).get("error"), "expires_at": (hist or {}).get("expires_at")}, None


def case_comment(s, case_id, comment):
    kibana("POST", f"/api/cases/{case_id}/comments", s.key,
           body={"type": "user", "comment": comment, "owner": "securitySolution"})


# The analyst's disposition when closing an AI case, saved as one
# disposition:<value> tag (the evaluation's E5 convention) and stated in the
# closing comment, which the investigator reads as an analyst decision.
DISPOSITIONS = {
    "true-positive": "True positive (malicious or unauthorized activity)",
    "authorized": "Authorized (real activity, but authorized: a penetration test, admin work, a deployment)",
    "false-positive": "False positive (the detection logic misfired)",
    "benign": "Benign (normal activity)",
    "undetermined": "Undetermined (could not be decided)",
}


def closing_comment(comment, disposition):
    return f"{comment}\n\nDisposition: {DISPOSITIONS[disposition]}"


def case_close(s, case_id, comment, disposition):
    case_comment(s, case_id, closing_comment(comment, disposition))
    c = kibana("GET", f"/api/cases/{case_id}", s.key)
    tags = [t for t in (c.get("tags") or []) if not str(t).startswith("disposition:")] + [f"disposition:{disposition}"]
    kibana("PATCH", "/api/cases", s.key, body={"cases": [{"id": case_id, "version": c.get("version"),
                                                          "status": "closed", "tags": tags}]})

# ------------------------------------------------------------------ chat

CHAT_JOBS = {}          # id -> job dict
CHAT_LOCK = threading.Lock()
CHAT_ID_RE = re.compile(r"^[A-Za-z0-9_-]{16,64}$")
CHAT_HISTORY = 10       # turns kept per session


def chat_enabled():
    for path, what in ((CFG.chat_worker, "the chat worker"), (os.path.join(CFG.chat_lib, "investigate.py"),
                       "the investigator library"), (CFG.chat_env, "the chat settings")):
        if not os.access(path, os.R_OK):
            return False, f"Chat is not set up on this orchestrator ({what} is missing). Re-run the orchestrator installer."
    return True, None


def open_decisions(closures):
    """The closures whose proposed note nobody has accepted or dismissed yet."""
    handled = set((read_json(os.path.join(CFG.settings_dir, "notes.json")) or {}).get("handled") or [])
    return [n for n in closures if scope_mod.closure_key(n.get("case_id"), n.get("closed_at")) not in handled]


def decisions_text(notes):
    out = []
    for n in notes[:30]:
        out.append(f"- {n.get('host')}: case \"{n.get('title')}\" closed by {n.get('closed_by') or 'an analyst'} "
                   f"at {n.get('closed_at')}; AI verdict {n.get('ai_verdict') or 'not recorded'}")
        for c in (n.get("comments") or [])[:5]:
            out.append(f"    {c.get('author')} ({c.get('at')}): {str(c.get('text') or '')[:500]}")
    return "\n".join(out)


def chat_focus(s, focus):
    """The case or report the analyst asked about, read with their key."""
    if not isinstance(focus, dict):
        return None
    kind, fid = str(focus.get("kind", "")), str(focus.get("id", ""))
    if kind == "case" and CASE_ID_RE.match(fid):
        d = get_case(s.key, fid)
        c = d["case"]
        host = next((t[5:] for t in c.get("tags") or [] if t.startswith("host:")), None)
        comments = "\n".join(f"{(x.get('created_by') or {}).get('username', '?')}: {x.get('comment')}"
                             for x in d["comments"][-10:])
        return {"label": f"Kibana case \"{c.get('title')}\" (status {c.get('status')}, host {host or 'unknown'})",
                "host": host, "text": f"{c.get('description') or ''}\n\nComments:\n{comments or 'none'}"}
    if kind in ("investigations", "correlations") and re.fullmatch(r"[A-Za-z0-9_-]{1,128}", fid):
        index = CFG.investigation_index if kind == "investigations" else CFG.correlation_index
        d = get_report_doc(s.key, index, fid)
        if not d:
            return None
        host = (d.get("host") or {}).get("name") if isinstance(d.get("host"), dict) else None
        label = "Investigation report" if kind == "investigations" else "Triage report"
        return {"label": f"{label} for {host or 'unknown host'}, verdict {d.get('verdict')}, {d.get('@timestamp')}",
                "host": host, "text": str(d.get("report_markdown") or d.get("summary") or "")}
    return None


def running_chat(sid):
    with CHAT_LOCK:
        return next((j for j in CHAT_JOBS.values() if j["sid"] == sid and not j["done"]), None)


def start_chat(s, question, focus, ip):
    ok, why = chat_enabled()
    if not ok:
        return None, (503, why)
    question = question.strip()
    if not question or len(question) > 2000:
        return None, (400, "Ask a question of up to 2,000 characters.")
    with CHAT_LOCK:
        mine = [j for j in CHAT_JOBS.values() if not j["done"] and j["sid"] == s.sid]
        live = [j for j in CHAT_JOBS.values() if not j["done"]]
        if mine:
            return None, (409, "Your previous question is still being answered.")
        if len(live) >= CFG.chat_max_concurrent:
            return None, (429, "The assistant is answering other analysts' questions. Try again in a minute.")
        jid = secrets.token_urlsafe(18)
        job = {"id": jid, "sid": s.sid, "user": s.username, "question": question, "events": [],
               "done": False, "proc": None, "started": time.monotonic(), "ended": None}
        CHAT_JOBS[jid] = job
    try:
        try:
            f = chat_focus(s, focus)
        except Upstream:
            f = None
        mem = memory_index()
    except Exception:
        with CHAT_LOCK:
            CHAT_JOBS.pop(jid, None)
        raise
    request = {"key": s.key, "question": question, "analyst": s.username,
               "history": [{"question": t["question"], "answer": t["answer"]} for t in s.chats[-6:]],
               "memory": mem["current"][-12000:], "decisions": decisions_text(open_decisions(mem["analyst_decisions"])),
               "analyst_notes": notes_text(),
               "focus": f, "case_tag": CFG.case_tag,
               "limits": {"steps": CFG.chat_steps, "tool_calls": CFG.chat_tool_calls}}
    env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "HOME": os.environ.get("HOME", "/"),
           "CHAT_LIB_DIR": CFG.chat_lib, "CHAT_ENV_FILE": CFG.chat_env,
           "CHAT_MODEL_FILE": os.path.join(CFG.settings_dir, "chat-model.env"),
           "PYTHONDONTWRITEBYTECODE": "1", "PYTHONUNBUFFERED": "1"}
    try:
        proc = subprocess.Popen([CFG.chat_python, "-I", CFG.chat_worker], stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
                                cwd=CFG.chat_lib, close_fds=True)
    except OSError as exc:
        with CHAT_LOCK:
            del CHAT_JOBS[jid]
        log.error("cannot start the chat worker: %s", exc)
        return None, (500, "Chat is unavailable. Ask an administrator to check the assistant's logs.")
    job["proc"] = proc
    log.info("chat %s: question from %s (%d characters%s)", jid[:8], s.username, len(question),
             f", focus {f['label'][:80]}" if f else "")
    threading.Thread(target=_chat_reader, args=(job, s, request), daemon=True).start()
    threading.Thread(target=_chat_stderr, args=(job,), daemon=True).start()
    return {"id": jid}, None


def _chat_stderr(job):
    for line in job["proc"].stderr:
        log.debug("chat %s: %s", job["id"][:8], line.decode("utf-8", "replace").rstrip()[:500])


def _chat_reader(job, s, request):
    proc = job["proc"]
    try:
        proc.stdin.write(json.dumps(request).encode())
        proc.stdin.close()
    except OSError:
        pass
    del request                       # the key stays only in the session
    deadline = time.monotonic() + CFG.chat_timeout_min * 60
    timer = threading.Timer(CFG.chat_timeout_min * 60, lambda: proc.poll() is None and proc.kill())
    timer.daemon = True
    timer.start()
    answer = None
    for raw in proc.stdout:
        try:
            ev = json.loads(raw)
        except ValueError:
            continue
        with CHAT_LOCK:
            job["events"].append(ev)
        if ev.get("type") == "answer":
            answer = ev
    proc.wait()
    timer.cancel()
    with CHAT_LOCK:
        if answer is None and not any(e.get("type") == "error" for e in job["events"]):
            msg = ("stopped after the time limit" if time.monotonic() >= deadline
                   else "stopped" if job.get("cancelled") else "the worker ended without an answer")
            job["events"].append({"type": "error", "message": msg})
        job["done"], job["ended"] = True, time.monotonic()
    if answer is not None:
        turn = {"question": job["question"], "answer": answer.get("text", ""),
                "evidence": answer.get("evidence", []), "queries": answer.get("queries", []),
                "follow_up": answer.get("follow_up", []), "at": iso(utcnow())}
        s.chats.append(turn)
        del s.chats[:-CHAT_HISTORY]
    names = [e.get("name") for e in job["events"] if e.get("type") == "tool"]
    log.info("chat %s: %s for %s, %d queries%s", job["id"][:8], "answered" if answer else "no answer",
             job["user"], len(names), f" ({', '.join(names[:12])})" if names else "")


def cancel_chats(sid):
    with CHAT_LOCK:
        jobs = [j for j in CHAT_JOBS.values() if j["sid"] == sid and not j["done"]]
    for j in jobs:
        j["cancelled"] = True
        if j["proc"] and j["proc"].poll() is None:
            j["proc"].kill()


def prune_chats():
    now = time.monotonic()
    with CHAT_LOCK:
        for jid in [k for k, j in CHAT_JOBS.items() if j["done"] and now - (j["ended"] or now) > 600]:
            del CHAT_JOBS[jid]


def chat_events(s, jid, after):
    with CHAT_LOCK:
        j = CHAT_JOBS.get(jid)
        if not j or j["sid"] != s.sid:
            return None
        after = max(0, after)
        return {"events": j["events"][after:], "next": len(j["events"]), "done": j["done"],
                "question": j["question"]}

# ------------------------------------------------------------------ local data (read-only)

def fleet_db():
    if not os.path.exists(CFG.state_db):
        raise FileNotFoundError(CFG.state_db)
    con = sqlite3.connect(f"file:{urllib.parse.quote(CFG.state_db)}?mode=ro", uri=True, timeout=5)
    con.row_factory = sqlite3.Row
    return con


def ledger_hash(prev, r):
    parts = [prev, r["ts"], r["event"], r["node_uid"] or "", r["task_id"] or "", r["data"] or ""]
    return hashlib.sha256("\u0000".join(parts).encode()).hexdigest()


def fleet_overview():
    with contextlib.closing(fleet_db()) as con:
        tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        nodes = []
        for b in con.execute("SELECT * FROM bindings ORDER BY hostname"):
            q = con.execute("""SELECT COUNT(*) n, SUM(delivered_at IS NULL) waiting,
                               SUM(delivered_at IS NOT NULL) delivered, MIN(enqueued_at) oldest
                               FROM queue WHERE node_uid=?""", (b["node_uid"],)).fetchone()
            cols = b.keys()   # host identity columns appear once the fleet services have run
            ident = {k: (b[k] if k in cols else None)
                     for k in ("host_id", "host_id_reported", "current_hostname", "names")}
            try:
                names = json.loads(ident["names"] or "[]")
            except ValueError:
                names = []
            nodes.append({"node_uid": b["node_uid"], "hostname": ident["current_hostname"] or b["hostname"],
                          "enrolled_as": b["hostname"], "names": names if isinstance(names, list) else [],
                          "host_id": ident["host_id"], "host_id_reported": ident["host_id_reported"],
                          "ips": json.loads(b["ips"] or "[]"), "macs": json.loads(b["macs"] or "[]"),
                          "registered_at": b["registered_at"], "last_seen": b["last_seen"],
                          "version": _node_version(b), "queued": q["n"], "waiting": q["waiting"] or 0,
                          "in_progress": q["delivered"] or 0, "oldest_queued": q["oldest"],
                          "exec_status": _exec_status(b["exec_status"]) if "exec_status" in cols else None})
        expired = [dict(r) for r in con.execute(
            """SELECT e.id, b.hostname, e.enqueued_at, e.expires_at, e.expired_at FROM expired e
               LEFT JOIN bindings b ON b.node_uid=e.node_uid ORDER BY e.expired_at DESC LIMIT 25""")]
        # Verify the whole hash chain, as ledger-audit.js does
        prev, ok, count, broken = "GENESIS", True, 0, None
        for r in con.execute("SELECT * FROM ledger ORDER BY seq"):
            count += 1
            h = ledger_hash(prev, r)
            if r["prev_hash"] != prev or r["hash"] != h:
                ok, broken = False, r["seq"]
                break
            prev = r["hash"]
        recent = [dict(r) for r in con.execute(
            "SELECT seq, ts, event, node_uid, task_id, data FROM ledger ORDER BY seq DESC LIMIT 50")]
        case_tasks = []
        if "case_tasks" in tables:
            case_tasks = [dict(r) for r in con.execute(
                "SELECT * FROM case_tasks ORDER BY last_dispatched_at DESC LIMIT 1000")]
    # A machine ID that several nodes report cannot route a case (cloned VM images)
    seen = {}
    for n in nodes:
        k = re.sub(r"[{}\s-]", "", str(n["host_id"] or "").lower())
        if k:
            seen.setdefault(k, []).append(n["node_uid"])
    for n in nodes:
        k = re.sub(r"[{}\s-]", "", str(n["host_id"] or "").lower())
        n["host_id_shared"] = bool(k) and len(seen.get(k, [])) > 1
    return {"nodes": nodes, "expired": expired, "case_tasks": case_tasks, "network": fleet_network(),
            "ledger": {"ok": ok, "entries": count, "broken_seq": broken, "recent": recent}}


def _kv_file(path):
    out = {}
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                k, sep, v = line.strip().partition("=")
                if sep and not k.startswith("#"):
                    out[k.strip()] = v.strip().strip("\"'")
    except OSError:
        pass
    return out


def fleet_network():
    """Which networks may reach the fleet ports, read-only. The list is the
    installer's setting; the rules come from agentic-fleet-firewall's last run
    (it needs root, so this service cannot ask ufw); ufw's on/off state is read
    live from its configuration file. Changing any of it needs sudo on the
    orchestrator: sudo agentic-fleet-firewall set|add|remove ..."""
    orch = _kv_file(CFG.orchestrator_env)
    nets = [n for n in re.split(r"[,\s]+", orch.get("FLEET_SUBNET_CIDR", "")) if n]
    status = None
    try:
        with open(CFG.firewall_status, encoding="utf-8") as fh:
            status = json.load(fh)
    except (OSError, ValueError):
        status = None
    enabled = None
    if os.path.exists(CFG.ufw_conf):
        enabled = _kv_file(CFG.ufw_conf).get("ENABLED", "").lower() == "yes"
    rules = {}
    if isinstance(status, dict):
        for item in status.get("subnets") or []:
            if isinstance(item, dict) and item.get("cidr"):
                rules[str(item["cidr"])] = bool(item.get("rules"))
    canon = lambda c: c if "/" in c else c + ("/128" if ":" in c else "/32")
    return {"networks": [{"cidr": n, "rules": rules.get(canon(n))} for n in nets],
            "ports": ["8770", "8772-8773"],
            "ufw_installed": enabled is not None,
            "ufw_enabled": enabled,
            "checked_at": status.get("checked_at") if isinstance(status, dict) else None,
            "other_rules": [str(x) for x in (status or {}).get("other_rules") or []] if isinstance(status, dict) else [],
            "open_to_anyone": [str(x) for x in (status or {}).get("open_to_anyone") or []] if isinstance(status, dict) else [],
            "change_with": ("on the orchestrator: sudo agentic-fleet-firewall add CIDR [CIDR...] "
                            "(allow more networks), remove CIDR [CIDR...] (stop allowing networks), "
                            "or set CIDR[,CIDR...] (allow exactly these networks)")}


TASK_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")


def load_case_tasks():
    try:
        with open(CFG.case_tasks, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def list_reports(start=0, size=10):
    """One page of the report spool, newest first; only that page's files are read."""
    out, ct, opened = [], load_case_tasks(), load_report_cases()
    try:
        names = [n for n in os.listdir(CFG.report_spool) if n.endswith(".json")]
    except OSError:
        return {"reports": [], "total": 0}

    def mtime(n):
        try:
            return os.path.getmtime(os.path.join(CFG.report_spool, n))
        except OSError:          # removed since it was listed
            return 0
    names.sort(key=lambda n: (mtime(n), n), reverse=True)
    for n in names[start:start + size]:
        try:
            with open(os.path.join(CFG.report_spool, n), encoding="utf-8") as fh:
                r = json.load(fh)
        except (OSError, ValueError):
            continue
        tid = str(r.get("task_id", n[:-5]))
        out.append({"task_id": tid, "node_id": r.get("node_id"), "status": r.get("status"),
                    "received": r.get("received"),
                    "preview": re.sub(r"\s+", " ", str(r.get("findings", "")))[:240],
                    "case_id": (ct.get(tid) or opened.get(tid) or {}).get("case_id")})
    return {"reports": out, "total": len(names)}


def get_report(task_id):
    if not TASK_RE.match(task_id):
        return None
    path = os.path.join(CFG.report_spool, f"{task_id}.json")
    try:
        with open(path, encoding="utf-8") as fh:
            r = json.load(fh)
    except (OSError, ValueError):
        return None
    r["case"] = load_case_tasks().get(task_id)
    r["opened_case"] = load_report_cases().get(task_id)
    return r

# ------------------------------------------------------------------ open a case from a node report

REPORT_CASES_LOCK = threading.Lock()
SEVERITIES = ("low", "medium", "high", "critical")
NODE_VERDICTS = ("benign", "false_positive", "suspicious", "malicious", "inconclusive")
VERDICT_SEVERITY = {"malicious": "high", "suspicious": "medium"}       # others: low
CASE_DESCRIPTION_MAX = 30000         # Kibana's limit for a case description


def load_report_cases():
    try:
        with open(CFG.report_cases, encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def report_verdict(findings):
    """(verdict, confidence) from the report's "Verdict: x (confidence y)" line."""
    m = re.search(r"^Verdict:\s*([a-z_]+)(?:\s*\(confidence\s+([a-z]+)\))?", findings or "", re.M)
    verdict = m.group(1) if m and m.group(1) in NODE_VERDICTS else "inconclusive"
    conf = m.group(2) if m and m.group(2) in ("low", "medium", "high") else ""
    return verdict, conf


def report_case_draft(s, r, severity=None):
    """The case an analyst would open from node report r: shown as the
    preview, then created exactly as shown."""
    node = str(r.get("node_id") or "unknown")[:200]
    verdict, conf = report_verdict(r.get("findings"))
    label = verdict.replace("_", " ")
    head = (f"Opened by {s.username} from node report {r.get('task_id')} in the SIEM AI Assistant.\n"
            f"Node: {node} · received {r.get('received') or 'unknown'} · node verdict: {label}"
            f"{f' (confidence {conf})' if conf else ''} · status: {r.get('status') or 'unknown'}\n\n")
    body = str(r.get("findings") or "")
    if len(head) + len(body) > CASE_DESCRIPTION_MAX:
        cut = "\n\n[Report shortened to fit a Kibana case; the full report is in the SIEM AI Assistant.]"
        body = body[:CASE_DESCRIPTION_MAX - len(head) - len(cut)] + cut
    sev = severity if severity in SEVERITIES else VERDICT_SEVERITY.get(verdict, "low")
    return {"title": f"Node investigation: {label} on {node}"[:160], "description": head + body,
            "tags": ["ai-investigation", f"host:{node}"[:256], f"verdict:{verdict}", "source:node-report"],
            "severity": sev, "default_severity": VERDICT_SEVERITY.get(verdict, "low"),
            "node": node, "verdict": verdict, "confidence": conf}


def report_case(s, task_id, body, dry_run, ip):
    """Preview, or open, a Kibana case for a node report, with the analyst's
    own key (Kibana records the analyst as its author)."""
    if not user_can_run(s):
        return None, (403, "Your Elastic role does not permit opening cases here. It requires "
                           + ", ".join(f"{p} on {n}" for n, p in CFG.run_required) + ".")
    r = get_report(task_id)
    if not r:
        return None, (404, "No such report.")
    linked = r.get("case") or r.get("opened_case")
    if linked:
        return None, (409, "This report already has a case: " + str(linked.get("case_id")))
    sev = body.get("severity")
    if sev is not None and sev not in SEVERITIES:
        return None, (400, "Severity must be low, medium, high or critical.")
    draft = report_case_draft(s, r, sev)
    if dry_run:
        return draft, None
    with REPORT_CASES_LOCK:
        if load_report_cases().get(task_id):
            return None, (409, "This report already has a case.")
        c = kibana("POST", "/api/cases", s.key, body={
            "title": draft["title"], "description": draft["description"], "tags": draft["tags"],
            "severity": draft["severity"], "owner": "securitySolution", "settings": {"syncAlerts": False},
            "connector": {"id": "none", "name": "none", "type": ".none", "fields": None}})
        url = (f"{CFG.kibana_url}{'/s/' + CFG.kibana_space if CFG.kibana_space else ''}"
               f"/app/security/cases/{c['id']}")
        link = {"case_id": c["id"], "case_url": url, "opened_by": s.username, "opened_at": iso(utcnow()),
                "severity": draft["severity"], "node": draft["node"], "verdict": draft["verdict"]}
        data = load_report_cases()
        data[task_id] = link
        tmp = f"{CFG.report_cases}.tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=1)
        os.replace(tmp, CFG.report_cases)
    log.info("case %s opened from node report %s (%s, %s) by %s from %s", c["id"], task_id, draft["node"],
             draft["severity"], s.username, ip)
    return link, None


DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
MAX_TEXT = 2_000_000


def read_text(path):
    with open(path, encoding="utf-8", errors="replace") as fh:
        return fh.read(MAX_TEXT)


def memory_index():
    d = CFG.investigator_dir
    days = []
    try:
        days = sorted((n[:-3] for n in os.listdir(os.path.join(d, "memory"))
                       if n.endswith(".md") and DATE_RE.match(n[:-3])), reverse=True)
    except OSError:
        pass
    current = ""
    try:
        current = read_text(os.path.join(d, "MEMORY.md"))
    except OSError:
        pass
    notes = []
    try:
        path = os.environ.get("ANALYST_NOTES_FILE") or os.path.join(d, ".analyst_notes.json")
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        notes = data.get("notes", []) if isinstance(data, dict) else []
    except (OSError, ValueError):
        pass
    return {"current": current, "days": days, "analyst_decisions": notes}


def memory_day(day):
    if not DATE_RE.match(day):
        return None
    try:
        return read_text(os.path.join(CFG.investigator_dir, "memory", f"{day}.md"))
    except OSError:
        return None

# ------------------------------------------------------------------ SIEM (analyst's key)

LIST_EXCLUDES = ["report_markdown", "case_file", "evidence", "timeline_text", "alert_ids",
                 "closed_alert_ids", "indicator_values", "unverified_indicators"]


PAGE_SIZES = (10, 20, 50, 100)
MAX_RESULT_WINDOW = 10000           # Elasticsearch's default index.max_result_window


def search_reports(key, index, host=None, verdict=None, size=10, start=0):
    """One page of reports, newest first, with the total number that match."""
    filters = []
    if host:
        filters.append({"term": {"host.name": host}})
    if verdict:
        filters.append({"term": {"verdict": verdict}})
    size = size if size in PAGE_SIZES else PAGE_SIZES[0]
    start = max(0, min(start, MAX_RESULT_WINDOW - size))
    r = es("POST", f"/{urllib.parse.quote(index)}/_search", key, body={
        "from": start, "size": size, "track_total_hits": True, "sort": [{"@timestamp": "desc"}],
        "query": {"bool": {"filter": filters}} if filters else {"match_all": {}},
        "_source": {"excludes": LIST_EXCLUDES}})
    hits = (r or {}).get("hits", {})
    total = hits.get("total", 0)
    total = total.get("value", 0) if isinstance(total, dict) else int(total or 0)
    return {"items": [{"_id": h["_id"], "_index": h["_index"], **h.get("_source", {})}
                      for h in hits.get("hits", [])],
            "total": total, "from": start, "size": size, "max_from": MAX_RESULT_WINDOW - size}


def investigation_case(key, doc_id):
    """The case the investigator opened on request for this investigation
    (tag investigation:<id>), as {"id", "status"}, or None."""
    try:
        r = kibana("GET", "/api/cases/_find", key, query={
            "owner": "securitySolution", "tags": f"investigation:{doc_id}", "perPage": 1})
    except Upstream:
        return None
    c = (r.get("cases") or [None])[0]
    return {"id": c.get("id"), "status": c.get("status")} if c else None


# Why a triage report was or was not investigated, in the investigator's own
# terms: its qualifying rule (investigate.py qualify_clause), its settings as
# last exported by the settings service (schema defaults otherwise), and the
# investigation index, read with the analyst's key.
INVESTIGATION_SETTINGS = ("INVESTIGATE_MIN_CONFIDENCE", "INVESTIGATE_INCONCLUSIVE", "INVESTIGATE_LOOKBACK_HOURS",
                          "INVESTIGATE_COOLDOWN_HOURS", "INVESTIGATE_DEFER_MAX_HOURS", "MAX_INVESTIGATIONS_PER_HOUR",
                          "INVESTIGATE_RETRY_RUNS")


def investigator_settings():
    _, by_key = settings_mod.load_schema()
    values = (read_json(os.path.join(CFG.settings_dir, "snapshot.json")) or {}).get("values") or {}
    out = {}
    for k in INVESTIGATION_SETTINGS:
        v = values.get(k)
        out[k] = v.strip() if isinstance(v, str) and v.strip() else str((by_key.get(k) or {}).get("default") or "")
    return out


def _int(v, default):
    try:
        return int(str(v).strip())
    except ValueError:
        return default


def _latest(key, query, fields):
    r = es("POST", f"/{urllib.parse.quote(CFG.investigation_index)}/_search", key, body={
        "size": 1, "sort": [{"@timestamp": {"order": "desc", "unmapped_type": "date"}}],
        "query": query, "_source": list(fields)})
    hits = (r or {}).get("hits", {}).get("hits", [])
    return {"_id": hits[0]["_id"], **hits[0].get("_source", {})} if hits else None


def investigation_status(key, d):
    """{"state", "text", "investigation_id"} for a triage (correlation) report."""
    st = investigator_settings()
    confidences = [c for c in re.split(r"[,\s]+", st["INVESTIGATE_MIN_CONFIDENCE"].lower()) if c]
    inconclusive = st["INVESTIGATE_INCONCLUSIVE"].lower() in ("true", "1", "yes", "on")
    lookback = _int(st["INVESTIGATE_LOOKBACK_HOURS"], 24)
    host = (d.get("host") or {}).get("name") if isinstance(d.get("host"), dict) else d.get("host.name") or d.get("host")
    host = str(host or "this host")
    rid = d.get("_id")
    try:
        inv = _latest(key, {"bool": {"minimum_should_match": 1, "should": [
                          {"term": {"correlation_report_id": rid}}, {"term": {"correlation_report_ids": rid}}]}},
                      ("@timestamp", "status", "title", "summary"))
    except Upstream as e:
        return {"state": "unknown", "investigation_id": None,
                "text": f"Could not read the investigation index: {str(e)[:200]}"}
    if inv:
        at, status = inv.get("@timestamp") or "", str(inv.get("status") or "")
        if status in ("analyst_closed", "known_noise"):
            return {"state": "skipped", "investigation_id": inv["_id"], "text": str(inv.get("summary") or status)}
        if status == "model_error":
            return {"state": "failed", "investigation_id": inv["_id"],
                    "text": f"The investigation at {at} failed (model error). " + (queue_text(queue_entry(rid), st) or
                            f"The investigator retries it up to {st['INVESTIGATE_RETRY_RUNS']} times (INVESTIGATE_RETRY_RUNS).")}
        return {"state": "investigated", "investigation_id": inv["_id"],
                "text": f"Investigated at {at}" + (f": {inv.get('title')}" if inv.get("title") else "") + "."}

    # The investigator's queue knows best, whatever the settings say now
    entry = queue_entry(rid)
    if entry:
        return {"state": {"queued": "waiting", "running": "waiting", "failed": "failed", "expired": "missed"}
                .get(entry.get("state"), "skipped"), "investigation_id": None, "text": queue_text(entry, st)}

    verdict = str(d.get("verdict") or "").lower()
    confidence = str(d.get("confidence") or "").lower()
    if str(d.get("status") or "ok") != "ok":
        return {"state": "not_qualified", "investigation_id": None,
                "text": f"Not investigated automatically: the triage itself did not complete (status {d.get('status')})."}
    malicious = verdict == "malicious" or (not verdict and d.get("is_correlated") is True)
    if malicious and confidence not in confidences:
        return {"state": "not_qualified", "investigation_id": None,
                "text": f"Not investigated automatically: its confidence ({confidence or 'none'}) is not in "
                        f"INVESTIGATE_MIN_CONFIDENCE ({', '.join(confidences) or 'none'})."}
    if verdict == "inconclusive" and not inconclusive:
        return {"state": "not_qualified", "investigation_id": None,
                "text": "Not investigated automatically: inconclusive reports are not investigated "
                        "(INVESTIGATE_INCONCLUSIVE is false)."}
    if not malicious and verdict != "inconclusive":
        return {"state": "not_qualified", "investigation_id": None,
                "text": f"Not investigated automatically: the verdict is {verdict or 'missing'}. Only malicious reports "
                        f"at a confidence in INVESTIGATE_MIN_CONFIDENCE ({', '.join(confidences) or 'none'})"
                        + (" and inconclusive reports" if inconclusive else "") + " are investigated."}

    # It qualifies but has no investigation record yet.
    ts = parse_iso(d.get("@timestamp"))
    age_h = (utcnow() - ts).total_seconds() / 3600 if ts else 0
    if ts and age_h > lookback:
        return {"state": "missed", "investigation_id": None,
                "text": f"It qualified but was never investigated, and it is older than INVESTIGATE_LOOKBACK_HOURS "
                        f"({lookback}), so it is no longer added to the investigation queue."}
    return {"state": "waiting", "investigation_id": None,
            "text": "It qualifies; the investigator adds it to its queue within about 5 minutes."}


# The investigation queue, as the investigator last wrote it (investigate.py
# save_queue_status). It holds host names, report IDs and times only.
def queue_status():
    d = read_json(os.path.join(CFG.investigator_dir, ".investigate_queue.json"))
    return d if isinstance(d, dict) and isinstance(d.get("entries"), list) else None


def investigation_running():
    """Whether the investigator's queue shows an investigation in progress
    (a "running" entry younger than RUN_STALE)."""
    for e in (queue_status() or {}).get("entries") or []:
        if e.get("state") == "running":
            started = parse_iso(e.get("started_at"))
            if not started or utcnow() - started < RUN_STALE:
                return True
    return False


def queue_entry(report_id):
    q = queue_status() or {}
    entries = (q.get("entries") or []) + (q.get("recent") or [])
    hits = [e for e in entries if report_id in (e.get("report_ids") or [])]
    live = [e for e in hits if e.get("state") in ("queued", "running")]
    return (live or hits or [None])[0]


def queue_text(e, st):
    """What an entry's state means, in a sentence; "" without one."""
    if not e:
        return ""
    state, until = e.get("state"), parse_iso(e.get("not_before"))
    if state == "running":
        return "It is being investigated now."
    if state == "queued":
        at = f"It is number {e['position']} in the investigation queue" if e.get("position") \
            else "It is in the investigation queue"
        if until and until > utcnow():
            why = e.get("note") and f"the last attempt failed ({e['note']})" or \
                f"the host was investigated recently (INVESTIGATE_COOLDOWN_HOURS, {st['INVESTIGATE_COOLDOWN_HOURS']})"
            return f"{at} and waits until {e['not_before']}: {why}."
        return (f"{at}. Investigations run one at a time, the most urgent first, at most "
                f"{st['MAX_INVESTIGATIONS_PER_HOUR']} an hour (MAX_INVESTIGATIONS_PER_HOUR); an analyst's request goes first.")
    if state == "expired":
        return (f"It qualified, but waited longer than INVESTIGATE_DEFER_MAX_HOURS "
                f"({st['INVESTIGATE_DEFER_MAX_HOURS']}) and was dropped from the queue.")
    if state == "failed":
        return f"Its investigation failed and was given up{': ' + str(e['note']) if e.get('note') else ''}."
    if state == "skipped":
        return f"It was not investigated: {e.get('note') or 'it needed no investigation'}."
    return "Its investigation has ended."


def get_report_doc(key, index, doc_id):
    r = es("POST", f"/{urllib.parse.quote(index)}/_search", key, body={
        "size": 1, "query": {"ids": {"values": [doc_id]}}})
    hits = (r or {}).get("hits", {}).get("hits", [])
    return {"_id": hits[0]["_id"], **hits[0].get("_source", {})} if hits else None


CASE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def find_cases(key, status, page, search, per_page=10):
    q = {"owner": "securitySolution", "tags": CFG.case_tag, "sortField": "updatedAt",
         "sortOrder": "desc", "perPage": min(100, max(1, per_page)), "page": max(1, page)}
    if status in ("open", "in-progress", "closed"):
        q["status"] = status
    if search:
        q["search"] = search[:200]
    r = kibana("GET", "/api/cases/_find", key, query=q)
    keep = ("id", "title", "status", "severity", "tags", "created_at", "updated_at", "closed_at",
            "created_by", "closed_by", "totalAlerts", "totalComment")
    return {"total": r.get("total", 0), "page": r.get("page", 1), "per_page": r.get("per_page", 50),
            "cases": [{k: c.get(k) for k in keep} for c in r.get("cases", [])]}


def enrolled_node(hostname):
    """{"node_uid", "name"} of the one node that has, or had, this name (without
    case), when directives can be sent; else None. Directives are then sent by
    node ID, so a later rename does not matter. Cases routed by the dispatcher
    use host.id; the case view has only the case's host tag."""
    if not hostname or not directives_enabled()[0]:
        return None
    want = str(hostname).strip().lower().rstrip(".")
    try:
        with contextlib.closing(fleet_db()) as con:
            rows = con.execute("SELECT * FROM bindings").fetchall()
    except (OSError, sqlite3.Error):
        return None
    hits = []
    for r in rows:
        cols = r.keys()
        names = [r["hostname"]] + ([r["current_hostname"]] if "current_hostname" in cols else [])
        if "names" in cols:
            try:
                names += json.loads(r["names"] or "[]")
            except ValueError:
                pass
        if any(isinstance(n, str) and n.strip().lower().rstrip(".") == want for n in names):
            current = r["current_hostname"] if "current_hostname" in cols and r["current_hostname"] else r["hostname"]
            hits.append({"node_uid": r["node_uid"], "name": current})
    return hits[0] if len(hits) == 1 else None


def get_case(key, case_id):
    c = kibana("GET", f"/api/cases/{case_id}", key)
    comments, page = [], 1
    while page <= 10:
        r = kibana("GET", f"/api/cases/{case_id}/comments/_find", key,
                   query={"perPage": 100, "page": page, "sortOrder": "asc"})
        batch = r.get("comments", [])
        comments.extend(x for x in batch if x.get("type") == "user")
        if len(batch) < 100:
            break
        page += 1
    try:
        alerts = kibana("GET", f"/api/cases/{case_id}/alerts", key)
    except Upstream:
        alerts = None
    fleet = [{"task_id": t, **v} for t, v in load_case_tasks().items() if v.get("case_id") == case_id]
    host = next((t[5:] for t in c.get("tags") or [] if isinstance(t, str) and t.startswith("host:")), None)
    return {"case": {k: c.get(k) for k in ("id", "title", "description", "status", "severity", "tags",
                                           "created_at", "updated_at", "closed_at", "created_by",
                                           "closed_by", "settings", "totalAlerts")},
            "comments": [{"id": x.get("id"), "comment": x.get("comment"), "created_at": x.get("created_at"),
                          "created_by": x.get("created_by")} for x in comments],
            "alerts": alerts, "fleet_tasks": fleet, "directive_node": enrolled_node(host),
            "remediation_on": remediation_enabled()[0],
            "kibana_url": f"{CFG.kibana_url}{'/s/' + CFG.kibana_space if CFG.kibana_space else ''}"
                          f"/app/security/cases/{case_id}"}

# ------------------------------------------------------------------ HTTP

SECURITY_HEADERS = {
    "Strict-Transport-Security": "max-age=31536000",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
                               "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
    "Cache-Control": "no-store",
}
COOKIE = "__Host-soc_session"


class Handler(BaseHTTPRequestHandler):
    server_version = "soc-assistant"
    timeout = 30            # per-connection socket timeout, including the TLS handshake
    sys_version = ""

    def setup(self):
        # TLS handshake here, in the request thread, bounded by the timeout
        self.request.settimeout(self.timeout)
        self.request.do_handshake()
        super().setup()

    def log_message(self, fmt, *args):
        log.debug("%s %s", self.client_address[0], fmt % args)

    # --- helpers
    def send_json(self, status, obj, extra=None):
        body = json.dumps(obj, default=str).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        for k, v in {**SECURITY_HEADERS, **(extra or {})}.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def error(self, status, message):
        self.send_json(status, {"error": message})

    def send_download(self, s, name):
        """A node installer package, as an attachment."""
        if name not in NODE_PACKAGES:
            return self.error(404, "Not found.")
        path = os.path.join(CFG.downloads_dir, name)
        try:
            size = os.path.getsize(path)
            fh = open(path, "rb")
        except OSError:
            return self.error(404, "This orchestrator has no such package. Re-run the orchestrator installer from a release bundle.")
        with fh:
            self.send_response(200)
            self.send_header("Content-Type", "application/zip" if name.endswith(".zip") else "application/gzip")
            self.send_header("Content-Length", str(size))
            self.send_header("Content-Disposition", f'attachment; filename="{name}"')
            for k, v in SECURITY_HEADERS.items():
                self.send_header(k, v)
            self.end_headers()
            while True:
                chunk = fh.read(65536)
                if not chunk:
                    break
                self.wfile.write(chunk)
        log.info("node package %s downloaded by %s from %s", name, s.username, self.client_address[0])

    def body_json(self, limit=8192):
        n = int(self.headers.get("Content-Length") or 0)
        if n <= 0 or n > limit:
            return None
        try:
            return json.loads(self.rfile.read(n))
        except ValueError:
            return None

    def session(self, pending=False):
        """The signed-in session. One still owing its second sign-in step
        counts only where pending=True (that step, /api/me and sign-out)."""
        c = SimpleCookie(self.headers.get("Cookie", ""))
        s = get_session(c[COOKIE].value if COOKIE in c else None)
        return s if s and (pending or s.mfa == "ok") else None

    def same_origin(self):
        """State-changing requests must come from this site's own pages."""
        origin = self.headers.get("Origin")
        host = self.headers.get("Host", "")
        return (self.headers.get("X-Requested-With") == "soc-assistant"
                and (origin is None or urllib.parse.urlparse(origin).netloc == host))

    # --- routing
    def do_GET(self):
        path = urllib.parse.urlparse(self.path)
        if path.path.startswith("/api/"):
            return self.api_get(path.path, urllib.parse.parse_qs(path.query))
        return self.static(path.path)

    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path
        if not self.same_origin():
            return self.error(403, "Cross-site request refused.")
        if path == "/api/login":
            return self.api_login()
        if path == "/api/logout":
            return self.api_logout()
        if path.startswith("/api/mfa/"):
            return self.api_mfa_post(path)
        if path == "/api/runs":
            return self.api_start_run()
        if path.startswith("/api/chat"):
            return self.api_chat_post(path)
        if path == "/api/settings":
            return self.api_settings_post()
        if path.startswith(("/api/notes", "/api/directives", "/api/remediation", "/api/fleet/enrollment")) \
                or re.fullmatch(r"/api/cases/[^/]+/(comment|close)", path) \
                or re.fullmatch(r"/api/reports/[^/]+/case(/preview)?", path):
            return self.api_writes_post(path)
        return self.error(404, "Not found.")

    def do_PUT(self):
        self.error(405, "Not supported.")
    do_DELETE = do_PATCH = do_PUT

    # --- auth endpoints
    def api_login(self):
        ip = self.client_address[0]
        b = self.body_json() or {}
        user, pw = str(b.get("username", "")).strip(), str(b.get("password", ""))
        if not user or not pw or len(user) > 256 or len(pw) > 1024:
            return self.error(400, "Enter your Elastic username and password.")
        if rate_limited(ip, user):
            log.warning("sign-in rate limit hit for %s from %s", user, ip)
            return self.error(429, "Too many failed sign-ins. Try again in 10 minutes.")
        s, err = login(user, pw, ip)
        del pw, b
        if err:
            if err[0] in (401, 403):
                record_failure(ip, user)
                log.warning("sign-in failed for %s from %s (%s)", user, ip, err[0])
            return self.error(*err)
        cookie = (f"{COOKIE}={s.sid}; Path=/; Secure; HttpOnly; SameSite=Strict; "
                  f"Max-Age={CFG.max_hours * 3600}")
        self.send_json(200, self.me(s), {"Set-Cookie": cookie})

    def api_logout(self):
        s = self.session(pending=True)
        if s:
            with SESSIONS_LOCK:
                SESSIONS.pop(s.sid, None)
            log.info("sign-out: %s", s.username)
            threading.Thread(target=end_session, args=(s, "signed out"), daemon=True).start()
        self.send_json(200, {"ok": True},
                       {"Set-Cookie": f"{COOKIE}=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0"})

    def api_mfa_post(self, path):
        s = self.session(pending=True)
        if not s:
            return self.error(401, "Sign in first.")
        ip = self.client_address[0]
        b = self.body_json() or {}
        if path == "/api/mfa/verify":
            if s.mfa != "verify":
                return self.error(409, "No code is owed for this sign-in.")
            ok, err = totp_check(s, b.get("code"), "sign-in", ip)
            if not ok:
                return self.error(*err)
            s.mfa = "ok"
            log.info("sign-in: %s from %s (two-factor code accepted)", s.username, ip)
            return self.send_json(200, self.me(s))
        if path in ("/api/mfa/enroll/start", "/api/mfa/enroll/finish"):
            # Only during sign-in, for an analyst who has no app yet
            if s.mfa != "enroll":
                return self.error(409, "Your account already has an authenticator app. An administrator can reset it.")
            if totp_limited(s.username):
                return self.error(429, "Too many wrong codes. Try again in 10 minutes.")
            try:
                if path.endswith("/start"):
                    secret = TOTP.start_enrollment(s.username)
                    if not secret:
                        return self.error(409, "Your account already has an authenticator app. An administrator can reset it.")
                    log.info("two-factor setup started: %s from %s", s.username, ip)
                    uri = totp.provisioning_uri(secret, s.username)
                    return self.send_json(200, {"secret": secret, "uri": uri,
                                                # The setup link as a QR code for the app to scan
                                                "qr_svg": qr.svg(uri),
                                                "minutes": int(totp.PENDING_TTL.total_seconds() // 60)})
                ok, why = TOTP.finish_enrollment(s.username, b.get("code"), ip)
            except (OSError, ValueError) as exc:
                log.error("two-factor enrollment failed: %s", exc)
                return self.error(503, "Two-factor sign-in is unavailable. Ask an administrator to check the assistant's logs.")
            if not ok:
                record_failure_kind("totp", s.username)
                return self.error(400, why)
            s.mfa = "ok"
            log.info("two-factor enrollment finished: %s from %s", s.username, ip)
            return self.send_json(200, self.me(s))
        # Administrators: turn two-factor sign-in on or off, reset an analyst's app
        if s.mfa != "ok":
            return self.error(401, "Sign in first.")
        try:
            admin = user_is_admin(s)
        except Upstream:
            return self.error(502, "Could not check your Elastic permissions. Try again shortly.")
        if not admin:
            return self.error(403, "Only an administrator (Elastic superuser) can manage two-factor sign-in.")
        try:
            if path == "/api/mfa/admin/settings":
                if not isinstance(b.get("enabled"), bool):
                    return self.error(400, "Say whether two-factor sign-in is on.")
                TOTP.set_enabled(b["enabled"], s.username)
                log.warning("two-factor sign-in turned %s by %s from %s", "on" if b["enabled"] else "OFF",
                            s.username, ip)
                return self.send_json(200, TOTP.overview())
            user = str(b.get("username") or "").strip()
            if not user or len(user) > 256 or any(ord(ch) < 32 for ch in user):
                return self.error(400, "Enter the analyst's Elastic username.")
            if path == "/api/mfa/admin/reset":
                had = TOTP.reset(user)
                log.info("two-factor device %s for %s by %s from %s", "reset" if had else "reset (none)",
                         user, s.username, ip)
                return self.send_json(200, {"ok": True, "had_device": had})
        except (OSError, ValueError) as exc:
            log.error("two-factor administration failed: %s", exc)
            return self.error(503, "Two-factor sign-in is unavailable. Ask an administrator to check the assistant's logs.")
        return self.error(404, "Not found.")

    def api_start_run(self):
        s = self.session()
        if not s:
            return self.error(401, "Sign in first.")
        b = self.body_json() or {}
        try:
            rec, err = start_run(s, str(b.get("job", "")), self.client_address[0], b.get("report_id"))
        except Upstream as exc:
            log.warning("run permission check failed for %s: HTTP %s", s.username, exc.status)
            return self.error(502, "Could not check your Elastic permissions. Try again shortly.")
        except OSError as exc:
            log.error("cannot write a run request: %s", exc)
            return self.error(500, "Could not queue the run. Ask an administrator to check the assistant's logs.")
        return self.error(*err) if err else self.send_json(202, rec)

    def api_writes_post(self, path):
        s = self.session()
        if not s:
            return self.error(401, "Sign in first.")
        ip = self.client_address[0]
        b = self.body_json(limit=32768) or {}
        try:
            if path == "/api/notes":
                res, err = notes_change(s, "note_add", {**note_fields(b), "closure": b.get("closure") or None}, ip)
            elif path == "/api/notes/dismiss":
                res, err = notes_change(s, "proposal_dismiss", {"closure": str(b.get("closure") or "")[:200]}, ip)
            elif re.fullmatch(r"/api/notes/merges/[0-9a-f]{16}/(apply|dismiss)", path):
                res, err = notes_change(s, "merge_" + path.split("/")[5], {"merge_id": path.split("/")[4]}, ip)
            elif re.fullmatch(r"/api/notes/\d{8}T\d{6}Z-[0-9a-f]{8}/(edit|remove|restore)", path):
                kind = "note_" + path.split("/")[4]
                res, err = notes_change(s, kind, {"note_id": path.split("/")[3],
                                                  **({**note_fields(b), "closure": b.get("closure") or None}
                                                     if kind == "note_edit" else {})}, ip)
            elif path.startswith("/api/notes"):
                return self.error(404, "Not found.")
            elif path in ("/api/directives/preview", "/api/directives"):
                res, err = run_directive(s, b, path.endswith("/preview"), ip)
            elif path in ("/api/remediation/preview", "/api/remediation"):
                res, err = remediation_request(s, b, path.endswith("/preview"), ip)
            elif path == "/api/remediation/settings":
                res, err = remediation_settings_change(s, b, ip)
            elif path == "/api/fleet/enrollment":
                res, err = enrollment_change(s, b, ip)
            elif re.fullmatch(r"/api/reports/[^/]+/case(/preview)?", path):
                tid = urllib.parse.unquote(path.split("/")[3])
                if not TASK_RE.match(tid):
                    return self.error(404, "Not found.")
                res, err = report_case(s, tid, b, path.endswith("/preview"), ip)
            else:
                m = re.fullmatch(r"/api/cases/([^/]+)/(comment|close)", path)
                if not m or not CASE_ID_RE.match(m.group(1)):
                    return self.error(404, "Not found.")
                comment = str(b.get("comment", "")).strip()
                if not 1 <= len(comment) <= 10000:
                    return self.error(400, "Write a comment of up to 10,000 characters"
                                      + (" (closing a case requires one)." if m.group(2) == "close" else "."))
                if m.group(2) == "close":
                    disposition = str(b.get("disposition", "")).strip()
                    if disposition not in DISPOSITIONS:
                        return self.error(400, "Choose a disposition to close the case: "
                                          + ", ".join(DISPOSITIONS) + ".")
                    case_close(s, m.group(1), comment, disposition)
                    log.info("case %s closed (disposition %s) by %s from %s", m.group(1), disposition, s.username, ip)
                else:
                    case_comment(s, m.group(1), comment)
                    log.info("case %s commented by %s from %s", m.group(1), s.username, ip)
                res, err = {"ok": True}, None
        except Upstream as exc:
            if exc.status in (401, 403):
                return self.error(403, "Elastic refused this for your account "
                                       f"(HTTP {exc.status}). Your role may not include it.")
            if exc.status == 409:
                return self.error(409, "The case changed meanwhile. Reload it and try again.")
            log.warning("write %s for %s failed upstream: HTTP %s %s", path, s.username, exc.status, exc.detail[:200])
            return self.error(502, "Elastic did not accept the request. Try again shortly.")
        except OSError as exc:
            log.error("write %s failed: %s", path, exc)
            return self.error(500, "The request could not be queued. Ask an administrator to check the assistant's logs.")
        return self.error(*err) if err else self.send_json(200, res)

    def api_settings_post(self):
        s = self.session()
        if not s:
            return self.error(401, "Sign in first.")
        b = self.body_json(limit=65536) or {}
        try:
            res, err = settings_apply(s, b.get("changes"), self.client_address[0])
        except Upstream as exc:
            log.warning("settings permission check failed for %s: HTTP %s", s.username, exc.status)
            return self.error(502, "Could not check your Elastic permissions. Try again shortly.")
        except OSError as exc:
            log.error("cannot queue a settings change: %s", exc)
            return self.error(500, "Could not queue the change. Ask an administrator to check the assistant's logs.")
        return self.error(*err) if err else self.send_json(200, res)

    def api_chat_post(self, path):
        s = self.session()
        if not s:
            return self.error(401, "Sign in first.")
        if path == "/api/chat":
            b = self.body_json(limit=16384) or {}
            res, err = start_chat(s, str(b.get("question", "")), b.get("focus"), self.client_address[0])
            return self.error(*err) if err else self.send_json(202, res)
        if path == "/api/chat/reset":
            if running_chat(s.sid):
                return self.error(409, "Wait for the current answer, or stop it, first.")
            s.chats.clear()
            return self.send_json(200, {"ok": True})
        m = re.fullmatch(r"/api/chat/([A-Za-z0-9_-]{16,64})/cancel", path)
        if m:
            with CHAT_LOCK:
                j = CHAT_JOBS.get(m.group(1))
            if not j or j["sid"] != s.sid:
                return self.error(404, "No such question.")
            j["cancelled"] = True
            if j["proc"] and j["proc"].poll() is None:
                j["proc"].kill()
            return self.send_json(200, {"ok": True})
        return self.error(404, "Not found.")

    @staticmethod
    def me(s):
        return {"username": s.username, "full_name": s.full_name, "expires": iso(s.expires),
                "idle_minutes": CFG.idle_min, "kibana_url": CFG.kibana_url, "mfa": s.mfa,
                "version": installed_version(),
                "totp": {"enabled": totp_enabled(), "enrolled": bool(totp_enrolled(s.username))}}

    # --- read API
    def api_get(self, path, q):
        s = self.session(pending=True)
        if s and path == "/api/me":
            return self.send_json(200, self.me(s))
        if s and s.mfa != "ok":
            s = None
        if not s:
            return self.error(401, "Sign in first.")
        arg = lambda k, d="": (q.get(k) or [d])[0]
        try:
            if path == "/api/downloads":
                return self.send_json(200, node_downloads())
            m = re.fullmatch(r"/api/downloads/([A-Za-z0-9._-]+)", path)
            if m:
                return self.send_download(s, m.group(1))
            if path == "/api/fleet/enrollment":
                if not user_is_admin(s):
                    return self.error(403, "Only an administrator (Elastic superuser) can see the enrollment secret.")
                log.info("enrollment secret shown to %s from %s", s.username, self.client_address[0])
                return self.send_json(200, enrollment_view())
            if path == "/api/mfa/admin":
                if not user_is_admin(s):
                    return self.error(403, "Only an administrator (Elastic superuser) can manage two-factor sign-in.")
                try:
                    view = TOTP.overview()
                except (OSError, ValueError) as exc:
                    log.error("two-factor store unreadable: %s", exc)
                    return self.error(503, "The two-factor store cannot be read. Check the assistant's logs.")
                return self.send_json(200, view)
            if path == "/api/fleet":
                return self.send_json(200, fleet_overview())
            if path == "/api/reports":
                return self.send_json(200, list_reports(
                    max(0, int(arg("from", "0") or 0)), min(100, max(1, int(arg("size", "10") or 10)))))
            m = re.fullmatch(r"/api/reports/([^/]+)", path)
            if m:
                r = get_report(urllib.parse.unquote(m.group(1)))
                if r:
                    r["can_open_case"] = user_can_run(s)
                return self.send_json(200, r) if r else self.error(404, "No such report.")
            if path == "/api/memory":
                return self.send_json(200, memory_index())
            m = re.fullmatch(r"/api/memory/([0-9-]+)", path)
            if m:
                t = memory_day(m.group(1))
                return self.send_json(200, {"day": m.group(1), "text": t}) if t is not None \
                    else self.error(404, "No memory file for that day.")
            m = re.fullmatch(r"/api/siem/(correlations|investigations)", path)
            if m:
                index = CFG.correlation_index if m.group(1) == "correlations" else CFG.investigation_index
                try:
                    size, start = int(arg("size", "10") or 10), int(arg("from", "0") or 0)
                except ValueError:
                    return self.error(400, "size and from must be numbers.")
                return self.send_json(200, search_reports(
                    s.key, index, arg("host") or None, arg("verdict") or None, size, start))
            m = re.fullmatch(r"/api/siem/(correlations|investigations)/([A-Za-z0-9_-]{1,128})", path)
            if m:
                index = CFG.correlation_index if m.group(1) == "correlations" else CFG.investigation_index
                d = get_report_doc(s.key, index, m.group(2))
                if d and m.group(1) == "investigations" and not (d.get("case") or {}).get("id"):
                    # A case opened later, on request (Open case)
                    d["requested_case"] = investigation_case(s.key, m.group(2))
                if d and m.group(1) == "correlations":
                    d["investigation_status"] = investigation_status(s.key, d)
                return self.send_json(200, d) if d else self.error(404, "Not found.")
            if path == "/api/settings":
                return self.send_json(200, settings_view(s))
            if path == "/api/notes":
                return self.send_json(200, notes_view(s))
            if path == "/api/queue":
                return self.send_json(200, queue_status() or {"entries": [], "missing": True})
            if path == "/api/remediation/settings":
                return self.send_json(200, remediation_settings_view())
            if path == "/api/remediation":
                node = arg("node")
                return self.send_json(200, remediation_view(s, node if TASK_RE.match(node or "") else None))
            if path == "/api/directives":
                ok, why = directives_enabled()
                return self.send_json(200, {"enabled": ok, "reason": why, "can_send": ok and user_can_run(s)})
            if path == "/api/chat":
                ok, why = chat_enabled()
                j = running_chat(s.sid)
                return self.send_json(200, {"enabled": ok, "reason": why, "history": s.chats,
                                            "running": j and {"id": j["id"], "question": j["question"]}})
            m = re.fullmatch(r"/api/chat/([A-Za-z0-9_-]{16,64})", path)
            if m:
                r = chat_events(s, m.group(1), int(arg("after", "0") or 0))
                return self.send_json(200, r) if r else self.error(404, "No such question.")
            if path == "/api/runs":
                ok, why = runs_enabled()
                runs = list_runs()
                req = ", ".join(f"{p} on {n}" for n, p in CFG.run_required) or "a privilege that is not configured"
                return self.send_json(200, {"enabled": ok, "reason": why, "can_run": ok and user_can_run(s),
                                            "required": req, "busy": any(run_active(r) for r in runs),
                                            "runs": runs})
            m = re.fullmatch(r"/api/runs/([0-9TZa-f-]{1,40})", path)
            if m:
                r = run_log(m.group(1), int(arg("offset", "0") or 0))
                return self.send_json(200, r) if r else self.error(404, "No such run.")
            if path == "/api/cases":
                return self.send_json(200, find_cases(s.key, arg("status", "open"),
                                                      int(arg("page", "1") or 1), arg("search"),
                                                      int(arg("per_page", "10") or 10)))
            m = re.fullmatch(r"/api/cases/([^/]+)", path)
            if m and CASE_ID_RE.match(m.group(1)):
                return self.send_json(200, get_case(s.key, m.group(1)))
            return self.error(404, "Not found.")
        except Upstream as exc:
            if exc.status in (401, 403):
                return self.error(403, "Elastic refused this request for your account "
                                       f"(HTTP {exc.status}). Your role may not include this data.")
            if exc.status == 404:
                return self.error(404, "Not found in Elastic.")
            log.warning("upstream error for %s on %s: HTTP %s %s", s.username, path, exc.status, exc.detail[:200])
            return self.error(502, "Elastic did not answer. Try again shortly.")
        except FileNotFoundError:
            return self.error(404, "This data is not present on this orchestrator.")
        except (sqlite3.Error, ValueError) as exc:
            log.warning("local data error on %s: %s", path, exc)
            return self.error(500, "Could not read local fleet data.")

    # --- static SPA
    def static(self, path):
        root = os.path.realpath(CFG.static_dir)
        rel = urllib.parse.unquote(path).lstrip("/") or "index.html"
        full = os.path.realpath(os.path.join(root, rel))
        if not full.startswith(root + os.sep) or not os.path.isfile(full):
            full = os.path.join(root, "index.html")     # SPA fallback
        if not os.path.isfile(full):
            return self.error(404, "The web UI is not built (ASSISTANT_STATIC_DIR).")
        with open(full, "rb") as fh:
            data = fh.read()
        self.send_response(200)
        self.send_header("Content-Type", mimetypes.guess_type(full)[0] or "application/octet-stream")
        self.send_header("Content-Length", str(len(data)))
        headers = dict(SECURITY_HEADERS)
        if "/assets/" in full:
            headers["Cache-Control"] = "public, max-age=31536000, immutable"
        for k, v in headers.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        # Failed handshakes and dropped connections are routine on a LAN
        log.debug("connection error from %s", client_address[0], exc_info=True)


def main():
    global CFG, GRANT_KEY, ES_CTX, TOTP
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--env", help="read settings from this file (testing)")
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args()
    logging.basicConfig(level=logging.DEBUG if a.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s")
    if a.env:
        load_env_file(a.env)
    CFG = Config()
    CFG.validate()
    try:
        with open(CFG.grant_key_file, encoding="utf-8") as fh:
            GRANT_KEY = fh.read().strip()
    except OSError as exc:
        raise SystemExit(f"soc-assistant: cannot read ASSISTANT_GRANT_KEY_FILE: {exc}")
    if not GRANT_KEY:
        raise SystemExit("soc-assistant: ASSISTANT_GRANT_KEY_FILE is empty")
    TOTP = totp.Store(CFG.totp_file)
    try:
        TOTP.overview()
    except (OSError, ValueError) as exc:
        raise SystemExit(f"soc-assistant: cannot read ASSISTANT_TOTP_FILE {CFG.totp_file}: {exc}")
    log.info("two-factor sign-in: %s", "on" if totp_enabled() else "OFF (turned off in the Settings tab)")
    ES_CTX = ssl.create_default_context(cafile=CFG.ca_cert or None)
    # Python 3.13+ turns on strict X.509 checks, which reject the CA that
    # Elasticsearch generates at install (no key-usage extension). The chain
    # and the host name are still verified.
    ES_CTX.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)
    if CFG.tls_insecure:
        ES_CTX.check_hostname = False
        ES_CTX.verify_mode = ssl.CERT_NONE
        log.warning("ELASTIC_TLS_INSECURE=1: Elastic certificates are not verified (test use only)")
    srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    srv_ctx.load_cert_chain(CFG.tls_cert, CFG.tls_key)
    httpd = Server((CFG.bind, CFG.port), Handler)
    # Handshake in the request thread, not in accept(): a client that never
    # finishes its handshake must not block other connections.
    httpd.socket = srv_ctx.wrap_socket(httpd.socket, server_side=True, do_handshake_on_connect=False)
    threading.Thread(target=reaper, daemon=True).start()
    log.info("SIEM AI Assistant on https://%s:%d; Elastic %s; Kibana %s%s",
             CFG.bind, CFG.port, CFG.elastic_url, CFG.kibana_url,
             f" (space {CFG.kibana_space})" if CFG.kibana_space else "")
    httpd.serve_forever()


if __name__ == "__main__":
    main()
