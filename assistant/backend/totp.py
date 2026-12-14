"""Two-factor sign-in for the SIEM AI Assistant: time-based one-time passwords
(RFC 6238: HMAC-SHA1, 6 digits, 30-second steps), as authenticator apps make
them. Standard library only.

Two-factor sign-in is on unless an administrator turns it off (Settings tab).
While it is on, every sign-in needs a code; an analyst without an
authenticator app sets one up at their next sign-in, right after the password.
Each code is accepted once (the last used step is kept), and one step of
clock drift either way is allowed. An administrator can reset an analyst's app
(a lost phone); the analyst then sets up a new one at their next sign-in.

If no administrator can sign in (the only one lost their phone), recover on
the orchestrator, as root or the assistant's account (the change is logged in
the store and takes effect at the next sign-in, no restart needed):

    sudo python3 /opt/soc-assistant/backend/totp.py status
    sudo python3 /opt/soc-assistant/backend/totp.py reset <username>
    sudo python3 /opt/soc-assistant/backend/totp.py off      # or: on

reset removes one analyst's app (they set up a new one at their next
sign-in); off turns two-factor sign-in off for everyone.

The store is one JSON file, readable only by the assistant's account
(ASSISTANT_TOTP_FILE):

    {"settings": {"enabled": true, "changed_by", "changed_at"},
     "users": {username: {"secret", "enrolled_at", "enrolled_from", "last_step", "last_used"}},
     "pending": {username: {"secret", "started_at"}}}

Secrets are kept as they are, so the file's permissions protect them (mode
600, owned by the assistant's account).
"""

import base64
import hashlib
import hmac
import json
import os
import secrets
import struct
import tempfile
import threading
import time
import urllib.parse
from datetime import datetime, timedelta, timezone

STEP, DIGITS, DRIFT = 30, 6, 1
PENDING_TTL = timedelta(minutes=15)   # time to confirm a new app
ISSUER = "SIEM AI Assistant"


def _now():
    return datetime.now(timezone.utc)


def _iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse(text):
    try:
        return datetime.fromisoformat(str(text).replace("Z", "+00:00"))
    except ValueError:
        return None


def new_secret():
    """160 random bits, base32 without padding, as authenticator apps expect."""
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def code_at(secret, step):
    key = base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)
    digest = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(value % 10 ** DIGITS).zfill(DIGITS)


def matching_step(secret, code, now=None, after=-1):
    """The time step a code belongs to (within the drift), if it is later than
    `after`; else None."""
    code = "".join(str(code or "").split())
    if not (len(code) == DIGITS and code.isdigit()):
        return None
    current = int((now if now is not None else time.time()) // STEP)
    for step in range(current - DRIFT, current + DRIFT + 1):
        if step > after and hmac.compare_digest(code_at(secret, step), code):
            return step
    return None


def provisioning_uri(secret, username):
    label = urllib.parse.quote(f"{ISSUER}:{username}")
    return (f"otpauth://totp/{label}?secret={secret}&issuer={urllib.parse.quote(ISSUER)}"
            f"&algorithm=SHA1&digits={DIGITS}&period={STEP}")


class Store:
    """The two-factor file, read and written under one lock."""

    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()

    def _load(self):
        try:
            with open(self.path, encoding="utf-8") as fh:
                data = json.load(fh)
        except FileNotFoundError:
            data = {}
        if not isinstance(data, dict):
            raise ValueError("the two-factor file is not a JSON object")
        for key in ("settings", "users", "pending"):
            if not isinstance(data.get(key), dict):
                data[key] = {}
        return data

    def _save(self, data):
        folder = os.path.dirname(self.path) or "."
        fd, tmp = tempfile.mkstemp(prefix=".totp-", dir=folder)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(data, fh, indent=1)
            os.chmod(tmp, 0o600)
            os.replace(tmp, self.path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    # --- reads
    def enabled(self):
        """On unless an administrator turned it off."""
        with self.lock:
            return self._load()["settings"].get("enabled", True) is not False

    def enrolled(self, username):
        with self.lock:
            return username in self._load()["users"]

    def overview(self):
        """The setting and the enrolled analysts (never secrets)."""
        with self.lock:
            data = self._load()
            st = data["settings"]
            return {"enabled": st.get("enabled", True) is not False, "changed_by": st.get("changed_by"),
                    "changed_at": st.get("changed_at"),
                    "users": [{"username": u, "enrolled_at": v.get("enrolled_at"), "last_used": v.get("last_used")}
                              for u, v in sorted(data["users"].items())]}

    # --- administrators
    def set_enabled(self, on, by):
        with self.lock:
            data = self._load()
            data["settings"] = {"enabled": bool(on), "changed_by": by, "changed_at": _iso(_now())}
            self._save(data)

    def reset(self, username):
        """Removes the analyst's app; True if there was one."""
        with self.lock:
            data = self._load()
            had = data["users"].pop(username, None) is not None
            data["pending"].pop(username, None)
            self._save(data)
            return had

    # --- self-enrollment at sign-in
    def start_enrollment(self, username):
        """A new secret for an analyst without an app (a repeat call within the
        pending time returns the same one, so a reload does not change it).
        None when the analyst already has an app."""
        with self.lock:
            data = self._load()
            if username in data["users"]:
                return None
            p = data["pending"].get(username)
            now = _now()
            if p and (_parse(p.get("started_at")) or now) + PENDING_TTL > now:
                return p["secret"]
            secret = new_secret()
            data["pending"][username] = {"secret": secret, "started_at": _iso(now)}
            self._save(data)
            return secret

    def finish_enrollment(self, username, code, source=""):
        with self.lock:
            data = self._load()
            p = data["pending"].get(username)
            now = _now()
            if not p or (_parse(p.get("started_at")) or now) + PENDING_TTL <= now:
                return False, "Setup took too long. Sign in again to start over."
            step = matching_step(p["secret"], code)
            if step is None:
                return False, "That code does not match. Check the time on your device and try the next code."
            data["users"][username] = {"secret": p["secret"], "enrolled_at": _iso(now),
                                       "enrolled_from": source, "last_step": step, "last_used": _iso(now)}
            del data["pending"][username]
            self._save(data)
            return True, None

    # --- sign-in
    def verify(self, username, code):
        """True when the code is the analyst's and has not been used before."""
        with self.lock:
            data = self._load()
            u = data["users"].get(username)
            if not u:
                return False
            step = matching_step(u["secret"], code, after=int(u.get("last_step", -1)))
            if step is None:
                return False
            u["last_step"], u["last_used"] = step, _iso(_now())
            self._save(data)
            return True


def main(argv=None):
    """Recovery on the orchestrator when no administrator can sign in."""
    import argparse
    import pwd
    ap = argparse.ArgumentParser(prog="totp.py", description="Two-factor sign-in recovery for the SIEM AI Assistant")
    ap.add_argument("--file", default=os.environ.get("ASSISTANT_TOTP_FILE", "/var/lib/agentic-fleet/assistant-2fa/totp.json"))
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status", help="show whether it is on and who has an app")
    sub.add_parser("on", help="turn two-factor sign-in on")
    sub.add_parser("off", help="turn two-factor sign-in off for everyone")
    r = sub.add_parser("reset", help="remove one analyst's app (they set up a new one at sign-in)")
    r.add_argument("username")
    a = ap.parse_args(argv)
    # Root writes the file as root; give it back to the assistant's account
    try:
        st = os.stat(a.file)
    except FileNotFoundError:
        st = os.stat(os.path.dirname(a.file))
    store = Store(a.file)
    who = "console:" + (pwd.getpwuid(os.getuid()).pw_name if hasattr(os, "getuid") else "?")
    if a.cmd == "status":
        o = store.overview()
        print(f"two-factor sign-in: {'on' if o['enabled'] else 'OFF'}"
              + (f" (changed by {o['changed_by']}, {o['changed_at']})" if o.get("changed_by") else ""))
        for u in o["users"]:
            print(f"  {u['username']}: app set up {u['enrolled_at']}, last code {u['last_used'] or 'never'}")
        if not o["users"]:
            print("  no analyst has set up an app")
        return 0
    if a.cmd in ("on", "off"):
        store.set_enabled(a.cmd == "on", who)
        print(f"two-factor sign-in turned {a.cmd} (at the next sign-in)")
    else:
        had = store.reset(a.username)
        print(f"{a.username}: {'app removed; they set up a new one at their next sign-in' if had else 'had no app'}")
    if os.geteuid() == 0 and os.path.exists(a.file):
        os.chown(a.file, st.st_uid, st.st_gid)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
