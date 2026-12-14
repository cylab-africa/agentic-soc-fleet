#!/usr/bin/env python3
"""One-time Elastic setup for the SOC assistant.

Creates the role `soc_assistant_grant` (cluster privilege grant_api_key and
nothing else: it cannot read any index or use Kibana), the service user
`svc-soc-assistant`, and that user's API key, which the backend uses only to
grant each signed-in analyst a session key carrying the analyst's own
privileges.

It also defines the application privilege `agentic-fleet:remediate` and the
role `agentic-fleet-remediator`, which grants it and nothing else. Analysts
assigned that role (in addition to their usual roles) may request remediation
of fleet nodes in the SIEM AI Assistant: contain or release a host, block an
IP address, kill a process, disable a service. Superusers hold every
application privilege, so they need no extra role.

Credentials arrive as one JSON object on stdin, so none appears on a command
line or in the environment:
  {"elastic_url", "ca" (optional path), "insecure" (optional bool),
   "username", "password"}
The superuser password is used for these calls only and never written. The
service user gets a random password that is used once, to grant its key, and
discarded. The encoded key is printed to stdout; messages go to stderr.

Run again to rotate: the service user's old keys are invalidated first.

With "remove": true in the JSON, undoes the setup instead: invalidates the
service user's keys, then deletes the user and the role (missing ones are
skipped), and the remediator role and application privilege. Nothing is printed to stdout.

Usage (the installer does this):
  printf '%s' "$JSON" | python3 elastic_setup.py > grant.apikey
"""

import base64
import json
import secrets
import ssl
import sys
import urllib.error
import urllib.request

USER, ROLE, KEY_NAME = "svc-soc-assistant", "soc_assistant_grant", "soc-assistant-grant"
# Remediation from the SIEM AI Assistant (soc_assistant.py checks this privilege)
APP, APP_PRIV, REMEDIATOR_ROLE = "agentic-fleet", "remediate", "agentic-fleet-remediator"


def main():
    cfg = json.load(sys.stdin)
    base = str(cfg.get("elastic_url", "")).rstrip("/")
    if not base or not cfg.get("username") or not cfg.get("password"):
        sys.exit("elastic_setup: elastic_url, username and password are required")
    ctx = ssl.create_default_context(cafile=cfg.get("ca") or None)
    ctx.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)   # Python 3.13+: Elastic's CA lacks key usage
    if cfg.get("insecure"):
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    auth = "Basic " + base64.b64encode(f"{cfg['username']}:{cfg['password']}".encode()).decode()

    def es(method, path, body=None, missing_ok=False):
        req = urllib.request.Request(base + path, method=method,
                                     data=json.dumps(body).encode() if body is not None else None,
                                     headers={"Authorization": auth, "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=30,
                                        context=ctx if base.startswith("https") else None) as r:
                raw = r.read()
                return json.loads(raw) if raw else None
        except urllib.error.HTTPError as exc:
            if missing_ok and exc.code == 404:
                return None
            sys.exit(f"elastic_setup: {method} {path} -> HTTP {exc.code}: {exc.read()[:300].decode('utf-8', 'replace')}")
        except urllib.error.URLError as exc:
            sys.exit(f"elastic_setup: cannot reach {base}: {exc.reason}")

    if cfg.get("remove"):
        old = es("DELETE", "/_security/api_key", {"username": USER}) or {}
        print(f"invalidated {len(old.get('invalidated_api_keys') or [])} key(s) of {USER}", file=sys.stderr)
        es("DELETE", f"/_security/user/{USER}", missing_ok=True)
        es("DELETE", f"/_security/role/{ROLE}", missing_ok=True)
        es("DELETE", f"/_security/role/{REMEDIATOR_ROLE}", missing_ok=True)
        es("DELETE", f"/_security/privilege/{APP}/{APP_PRIV}", missing_ok=True)
        print(f"deleted user {USER}, roles {ROLE} and {REMEDIATOR_ROLE}, privilege {APP}:{APP_PRIV}", file=sys.stderr)
        return

    es("PUT", f"/_security/role/{ROLE}", {"cluster": ["grant_api_key"], "indices": []})
    print(f"role {ROLE} (cluster: grant_api_key only)", file=sys.stderr)
    es("PUT", "/_security/privilege", {APP: {APP_PRIV: {
        "actions": ["action:remediate"],
        "metadata": {"description": "Request remediation of fleet nodes in the SIEM AI Assistant"}}}})
    es("PUT", f"/_security/role/{REMEDIATOR_ROLE}", {
        "cluster": [], "indices": [],
        "applications": [{"application": APP, "privileges": [APP_PRIV], "resources": ["*"]}],
        "metadata": {"description": "SIEM AI Assistant: contain or release fleet hosts, block IPs, kill processes, "
                                    "disable services. Assign in addition to the analyst's usual roles."}})
    print(f"role {REMEDIATOR_ROLE} (application privilege {APP}:{APP_PRIV} only)", file=sys.stderr)
    password = secrets.token_urlsafe(32)
    es("PUT", f"/_security/user/{USER}", {"password": password, "roles": [ROLE],
                                          "full_name": "SOC assistant (grants analyst session keys)"})
    old = es("DELETE", "/_security/api_key", {"username": USER}) or {}
    print(f"user {USER}; invalidated {len(old.get('invalidated_api_keys') or [])} old key(s)", file=sys.stderr)
    key = es("POST", "/_security/api_key/grant", {"grant_type": "password", "username": USER,
                                                  "password": password, "api_key": {"name": KEY_NAME}})
    del password
    if not (key or {}).get("encoded"):
        sys.exit("elastic_setup: the grant returned no key")
    print(key["encoded"])


if __name__ == "__main__":
    main()
