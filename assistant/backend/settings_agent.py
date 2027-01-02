#!/usr/bin/env python3
"""Read and change the SIEM AI investigator's .env for the SIEM AI Assistant.

Started by systemd (siem-ai-settings.service, triggered by siem-ai-settings.path
when SETTINGS_DIR/requests is not empty), as the investigator's own account,
the only account that can read or write its .env. The assistant never opens
the file. For each request file, oldest first:

    {"id", "kind": "export"}
        writes SETTINGS_DIR/snapshot.json: every setting in .env, with API keys
        replaced by {"set": true}. Secrets never leave this process.
    {"id", "kind": "apply", "requested_by", "changes": {KEY: value | null}}
        validates every change against settings_schema.json (known, editable
        keys only; type, range and character checks), backs .env up, rewrites
        it atomically (comments and order kept; null removes the line), writes
        SETTINGS_DIR/<id>.result.json and a fresh snapshot, and logs who
        changed which keys (never the values) to the journal.

    {"id", "kind": "note_add", "requested_by", "text", "hosts", "networks", "sources",
     "alerts", "expires_at", "closure": key | null}
    {"id", "kind": "note_edit", "requested_by", "note_id", ...as note_add;
     closure: the edit accepts an update proposed from a closed case}
    {"id", "kind": "note_remove" | "note_restore", "requested_by", "note_id"}
    {"id", "kind": "proposal_dismiss", "requested_by", "closure"}
    {"id", "kind": "merge_apply" | "merge_dismiss", "requested_by", "merge_id"}
        change the analyst notes in the investigator's STANDING_NOTES_FILE
        (default .standing_notes.json beside .env; NOTES_FILE overrides the
        default when .env does not set it), which triage and investigation
        read (note_scope.py says what a note looks like). A note lasts until it
        is removed or its end date passes; removed, replaced and merged notes
        are kept, so a report's note IDs stay meaningful and a merge can be
        undone. Accepting a proposed note (closure) or a merge uses what the
        investigator wrote to .note_suggestions.json (note_suggest.py). Writes
        SETTINGS_DIR/<id>.result.json and a fresh notes snapshot.

Every request also refreshes SETTINGS_DIR/notes.json (all notes and suggestions,
which hold no secrets) and SETTINGS_DIR/chat-model.env (the model settings Chat
uses, mode 640, readable by the assistant's group). Who may change a note is
checked by the assistant.

Standard library only. Settings: SETTINGS_DIR, ENV_FILE, SETTINGS_SCHEMA,
NOTES_FILE, SETTINGS_BACKUPS (kept, default 10), NOTES_MAX (active notes,
default 200).
"""

import json
import os
import re
import sys
import time
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
try:
    import note_scope as ns
except ImportError:                 # run from the repository, not from an install
    sys.path.append(os.path.join(HERE, "..", "..", "siem-investigator"))
    import note_scope as ns
SCHEMA_FILE = os.environ.get("SETTINGS_SCHEMA", os.path.join(HERE, "settings_schema.json"))
ID_RE = re.compile(r"^\d{8}T\d{6}Z-[0-9a-f]{8}$")
KEY_RE = re.compile(r"^[A-Z][A-Z0-9_]{0,63}$")
# Characters that the .env parsers (python-dotenv, install.sh) or a shell would
# treat specially; values containing them are refused rather than quoted.
BAD_CHARS = re.compile(r"[\x00-\x1f\x7f#'\"\\`$]")
MAX_VALUE = 4096


def load_schema(path=SCHEMA_FILE):
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    return data, {s["key"]: s for s in data["settings"]}


def validate(changes, schema_by_key):
    """Returns (clean_changes, errors). Shared with the assistant backend, so
    a browser gets the same answer before the agent re-checks it here."""
    clean, errors = {}, []
    if not isinstance(changes, dict) or not changes:
        return {}, ["no changes"]
    for key, value in changes.items():
        spec = schema_by_key.get(key) if isinstance(key, str) else None
        if not spec:
            errors.append(f"{key}: not a setting that can be changed here")
            continue
        if spec.get("managed"):
            errors.append(f"{key}: set by install.sh; change it by re-running the installer")
            continue
        if value is None:
            if spec.get("required"):
                errors.append(f"{key}: required, it cannot be removed")
            else:
                clean[key] = None
            continue
        if not isinstance(value, (str, int, bool)):
            errors.append(f"{key}: invalid value")
            continue
        v = str(value).strip() if not isinstance(value, bool) else ("true" if value else "false")
        if len(v) > MAX_VALUE or BAD_CHARS.search(v):
            errors.append(f"{key}: the value contains characters that cannot be stored "
                          "(quotes, #, $, backslash, backtick or control characters)")
            continue
        t = spec["type"]
        if v == "" and t not in ("string", "list"):
            if spec.get("required"):
                errors.append(f"{key}: required")
            else:
                clean[key] = None            # empty means "back to the default"
            continue
        if t == "int":
            if not re.fullmatch(r"\d{1,10}", v) or int(v) < int(spec.get("min", 0)):
                errors.append(f"{key}: a whole number{' of at least ' + str(spec['min']) if 'min' in spec else ''}")
                continue
        elif t == "bool":
            if v.lower() not in ("true", "false"):
                errors.append(f"{key}: true or false")
                continue
            v = v.lower()
        elif t == "choice":
            if v not in spec.get("choices", []):
                errors.append(f"{key}: one of {', '.join(spec.get('choices', []))}")
                continue
        elif t == "url":
            if not re.fullmatch(r"https?://[^\s/]+(/[^\s]*)?", v) or (key != "LLM_URL" and v.count("/") > 2):
                errors.append(f"{key}: a URL such as https://host:9200, without a trailing slash")
                continue
        elif t == "path":
            if not v.startswith("/"):
                errors.append(f"{key}: an absolute file path")
                continue
        elif t == "list":
            if any(not x.strip() for x in v.split(",")) and v:
                errors.append(f"{key}: comma-separated values without empty entries")
                continue
        clean[key] = v
    return clean, errors


def parse_env(text):
    """KEY -> value for KEY=value lines (surrounding quotes removed)."""
    out = {}
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or "=" not in s:
            continue
        k, v = s.split("=", 1)
        k = k.strip()
        if k.startswith("export "):
            k = k[7:].strip()
        v = v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
            v = v[1:-1]
        if KEY_RE.match(k):
            out[k] = v
    return out


def rewrite_env(text, changes, who):
    """New .env text: changed keys replaced in place, removed keys dropped,
    new keys appended. Comments and the order of other lines are kept."""
    lines, done = [], set()
    for line in text.splitlines():
        s = line.strip()
        k = s.split("=", 1)[0].strip() if "=" in s and not s.startswith("#") else None
        if k and k.startswith("export "):
            k = k[7:].strip()
        if k in changes:
            if k in done:
                continue                       # drop duplicates of a changed key
            done.add(k)
            if changes[k] is not None:
                lines.append(f"{k}={changes[k]}")
            continue
        lines.append(line)
    new = [k for k, v in changes.items() if k not in done and v is not None]
    if new:
        lines.append("")
        lines.append(f"# Set in the SIEM AI Assistant by {who} on "
                     f"{datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}")
        lines += [f"{k}={changes[k]}" for k in new]
    return "\n".join(lines).rstrip("\n") + "\n"


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_notes(path):
    """{"notes", "handled", "merges_dismissed"}. A missing file is empty; one that
    cannot be read raises OSError, so it is never replaced by an empty one."""
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        if not isinstance(data, dict) or not isinstance(data.get("notes"), list):
            raise ValueError("no notes list")
    except FileNotFoundError:
        data = {"notes": []}
    except ValueError as exc:
        raise OSError(5, f"the notes file {path} is damaged ({exc})") from exc
    # A note that cannot be understood is kept as it is, and shown to nobody
    data["notes"] = [ns.upgrade(n) or n for n in data["notes"]]
    data["handled"] = data["handled"] if isinstance(data.get("handled"), dict) else {}
    data["merges_dismissed"] = (data["merges_dismissed"]
                                if isinstance(data.get("merges_dismissed"), list) else [])
    return data


def save_notes(path, data):
    tmp = f"{path}.new"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=1)
    os.replace(tmp, path)


def suggestions(notes_file, env_file=None):
    """What note_suggest.py wrote: {"proposals": {key: ...}, "merges": [...]}."""
    path = ""
    if env_file:
        try:
            with open(env_file, encoding="utf-8") as fh:
                path = parse_env(fh.read()).get("NOTE_SUGGESTIONS_FILE", "").strip()
        except OSError:
            pass
    path = path or os.path.join(os.path.dirname(notes_file) or ".", ".note_suggestions.json")
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return {"proposals": {}, "merges": []}
    ok = isinstance(data, dict)
    p, m = (data.get("proposals"), data.get("merges")) if ok else (None, None)
    return {"proposals": {k: v for k, v in p.items() if isinstance(v, dict)} if isinstance(p, dict) else {},
            "merges": [x for x in m if isinstance(x, dict)] if isinstance(m, list) else []}


def open_merges(data, sug):
    """The suggested merges that can still be accepted: not dismissed, and every
    note as it was when the suggestion was written."""
    now = {n["id"]: n["text"] for n in data["notes"] if ns.upgrade(n) and ns.active(n)}
    return [m for m in sug["merges"]
            if m.get("id") and m["id"] not in data["merges_dismissed"]
            and len(m.get("originals") or {}) >= 2
            and all(now.get(i) == t for i, t in m["originals"].items())]


def notes_snapshot(notes_file, settings_dir, env_file=None):
    sug = suggestions(notes_file, env_file)
    try:
        data, error = load_notes(notes_file), None
    except OSError as exc:
        data, error = {"notes": [], "handled": {}, "merges_dismissed": []}, exc.strerror
    # A proposed update of a note that has changed since is hidden until the
    # investigator has written it again
    ids = {n["id"] for n in data["notes"] if ns.upgrade(n) and ns.active(n)}
    proposals = [p for k, p in sug["proposals"].items()
                 if p.get("useful") and k not in data["handled"]
                 and (not p.get("updates") or p["updates"] in ids)]
    write_json(os.path.join(settings_dir, "notes.json"),
               {"at": now_iso(), "error": error, "notes": [n for n in data["notes"] if ns.upgrade(n)],
                "handled": sorted(data["handled"]),
                "proposals": sorted(proposals, key=lambda p: str(p.get("closed_at")), reverse=True),
                "merges": open_merges(data, sug)})


NOTE_KINDS = ("note_add", "note_edit", "note_remove", "note_restore", "proposal_dismiss",
              "merge_apply", "merge_dismiss")


def note_change(req, notes_file, max_notes, env_file=None):
    """One change of the notes. Returns the result written for the assistant."""
    def refuse(*errors):
        return {"ok": False, "errors": list(errors)}

    who = re.sub(r"[^\w.@-]", "?", str(req.get("requested_by", "")))[:128] or "unknown"
    kind, rid, now = req["kind"], req["id"], now_iso()
    data = load_notes(notes_file)
    notes = data["notes"]
    count = sum(1 for n in notes if ns.upgrade(n) and ns.active(n))
    note = next((n for n in notes if n.get("id") == str(req.get("note_id", ""))), None)
    closure = str(req.get("closure") or "")[:200]

    if kind in ("note_add", "note_edit"):
        text, errors = ns.clean_text(req.get("text"))
        scope, more = ns.clean_scope(req)
        errors += more
        if scope["expires_at"] and not more and scope["expires_at"] <= now:
            errors.append("the end date has passed")
        if kind == "note_add" and count >= max_notes:
            errors.append(f"there are already {max_notes} active notes; remove or merge some first")
        if kind == "note_edit" and (note is None or note.get("state") != "active"):
            errors.append("no such note")
        if errors:
            return refuse(*errors)
    if kind == "note_add":
        note = {"id": rid, "text": text, **scope, "state": "active", "created_by": who, "created_at": now}
        if closure:
            p = suggestions(notes_file, env_file)["proposals"].get(closure) or {}
            note["source"] = {"case_id": p.get("case_id") or closure.split("@")[0], "title": p.get("title")}
            data["handled"][closure] = {"note_id": rid, "by": who, "at": now}
        notes.append(note)
        result = {"ok": True, "note": note}
    elif kind == "note_edit":
        # The edited note is a new one, so that an ID always means one text
        new = {**{k: v for k, v in note.items() if k in ("source", "merged_from")},
               "id": rid, "text": text, **scope, "state": "active",
               "created_by": note.get("created_by"), "created_at": now, "edited_by": who,
               "replaces": note["id"]}
        if closure:
            p = suggestions(notes_file, env_file)["proposals"].get(closure) or {}
            new.setdefault("source", {"case_id": p.get("case_id") or closure.split("@")[0],
                                      "title": p.get("title")})
            data["handled"][closure] = {"note_id": rid, "by": who, "at": now}
        note.update({"state": "replaced", "changed_by": who, "changed_at": now, "replaced_by": rid})
        notes.append(new)
        result = {"ok": True, "note": new}
    elif kind == "note_remove":
        if note is None or note.get("state", "active") != "active":
            return refuse("no such note")
        note.update({"state": "removed", "changed_by": who, "changed_at": now})
        result = {"ok": True, "removed": note["id"]}
    elif kind == "note_restore":
        if note is None or note.get("state") not in ("removed", "merged"):
            return refuse("no such removed or merged note")
        if count >= max_notes:
            return refuse(f"there are already {max_notes} active notes; remove or merge some first")
        note.update({"state": "active", "changed_by": who, "changed_at": now})
        note.pop("replaced_by", None)
        result = {"ok": True, "note": note}
    elif kind == "proposal_dismiss":
        if not closure:
            return refuse("no such proposal")
        data["handled"][closure] = {"dismissed": True, "by": who, "at": now}
        result = {"ok": True}
    else:
        m = next((x for x in open_merges(data, suggestions(notes_file, env_file))
                  if x["id"] == req.get("merge_id")), None)
        if m is None:
            return refuse("this suggestion no longer applies: one of its notes has changed")
        if kind == "merge_dismiss":
            data["merges_dismissed"] = (data["merges_dismissed"] + [m["id"]])[-500:]
            result = {"ok": True}
        else:
            olds = [n for n in notes if n.get("id") in m["originals"]]
            text, errors = ns.clean_text(m.get("text"))
            scope, more = ns.clean_scope(m)
            if errors or more:
                return refuse(*errors, *more)
            # Checked here too: what is accepted can never reach further
            if not ns.within(scope, olds):
                return refuse("the merged note would cover more than the notes it replaces")
            new = {"id": rid, "text": text, **scope, "state": "active", "created_by": who,
                   "created_at": now, "merged_from": [n["id"] for n in olds]}
            for n in olds:
                n.update({"state": "merged", "changed_by": who, "changed_at": now, "replaced_by": rid})
            notes.append(new)
            result = {"ok": True, "note": new}
    # Closures matter for days only; their markers need not stay for ever
    data["handled"] = dict(sorted(data["handled"].items(),
                                  key=lambda kv: str((kv[1] or {}).get("at", "")))[-1000:])
    save_notes(notes_file, data)
    print(f"analyst notes: {kind} {req.get('note_id') or req.get('merge_id') or closure or rid} by {who}",
          flush=True)
    return result


def write_json(path, data):
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh)
    os.replace(tmp, path)


# The model settings Chat uses, copied to SETTINGS_DIR/chat-model.env after
# every request, so a model changed in the Settings tab reaches Chat without a
# reinstall. LLM_API_KEY is included: the assistant's account already holds it
# in chat.env. The file is readable by the assistant's group only.
CHAT_MODEL_KEYS = ("LLM_BACKEND", "LLM_URL", "LLM_MODEL", "LLM_API_KEY", "LLM_MAX_TOKENS",
                   "LLM_TIMEOUT", "LLM_VERIFY_TLS", "OLLAMA_NUM_CTX", "FLEET_HOST_CONTEXT",
                   "INVESTIGATION_LOOKBACK_DAYS", "TOOL_MAX_ROWS",
                   # not model settings, but Chat follows them as the investigator does
                   "INTEGRATION_IGNORE_RULES", "ES_TIMEOUT",
                   "DEPLOYMENT_CONTEXT", "SOC_COMPONENTS",
                   "LLM_PLACEHOLDERS", "INTERNAL_IP_RANGES", "INTERNAL_DOMAIN_SUFFIXES")


def chat_model_snapshot(env_file, settings_dir):
    try:
        with open(env_file, encoding="utf-8") as fh:
            values = parse_env(fh.read())
    except OSError:
        return                                  # keep the last copy
    lines = [f"# Written by settings_agent.py from {env_file}; read by chat_worker.py."]
    lines += [f"{k}={values[k]}" for k in CHAT_MODEL_KEYS if values.get(k)]
    path = os.path.join(settings_dir, "chat-model.env")
    tmp = f"{path}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    os.chmod(tmp, 0o640)
    os.replace(tmp, path)


def snapshot(env_file, settings_dir, by_key):
    try:
        with open(env_file, encoding="utf-8") as fh:
            values = parse_env(fh.read())
        mtime = os.path.getmtime(env_file)
        error = None
    except OSError as exc:
        values, mtime, error = {}, None, f"cannot read {env_file}: {exc.strerror}"
    out = {}
    for k, v in values.items():
        spec = by_key.get(k)
        secret = (spec and spec["type"] == "secret") or re.search(r"(KEY|TOKEN|PASSWORD|SECRET)$", k)
        out[k] = {"set": bool(v)} if secret else v
    write_json(os.path.join(settings_dir, "snapshot.json"), {
        "at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "env_file": env_file,
        "modified": datetime.fromtimestamp(mtime, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if mtime else None,
        "values": out, "error": error})


def apply(req, env_file, settings_dir, by_key, keep):
    rid = req["id"]
    who = re.sub(r"[^\w.@-]", "?", str(req.get("requested_by", "")))[:128] or "unknown"
    clean, errors = validate(req.get("changes"), by_key)
    if errors:
        write_json(os.path.join(settings_dir, f"{rid}.result.json"), {"ok": False, "errors": errors})
        print(f"settings change {rid} by {who} refused: {'; '.join(errors)[:500]}", flush=True)
        return
    with open(env_file, encoding="utf-8") as fh:
        old = fh.read()
    backup = f"{env_file}.bak-{rid}"          # the request ID: unique, and sorts by time
    fd = os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(old)
    tmp = f"{env_file}.new"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(rewrite_env(old, clean, who))
    os.replace(tmp, env_file)
    backups = sorted(p for p in os.listdir(os.path.dirname(env_file) or ".")
                     if p.startswith(os.path.basename(env_file) + ".bak-"))
    for p in backups[:-keep]:
        try:
            os.unlink(os.path.join(os.path.dirname(env_file), p))
        except OSError:
            pass
    write_json(os.path.join(settings_dir, f"{rid}.result.json"),
               {"ok": True, "changed": sorted(clean), "backup": backup})
    print(f"settings changed by {who}: {', '.join(sorted(clean))} (backup {backup})", flush=True)


def standing_notes_file(env_file):
    """The file the investigator reads: STANDING_NOTES_FILE in its .env, else
    NOTES_FILE, else .standing_notes.json beside .env (the investigator's own
    default), so the writer and the reader always use the same file."""
    try:
        with open(env_file, encoding="utf-8") as fh:
            configured = parse_env(fh.read()).get("STANDING_NOTES_FILE", "").strip()
    except OSError:
        configured = ""
    return (configured or os.environ.get("NOTES_FILE")
            or os.path.join(os.path.dirname(env_file) or ".", ".standing_notes.json"))


def main():
    settings_dir = os.environ.get("SETTINGS_DIR", "/var/lib/agentic-fleet/assistant-settings")
    env_file = os.environ.get("ENV_FILE", "/opt/siem_ai_investigator/.env")
    keep = int(os.environ.get("SETTINGS_BACKUPS", "10"))
    notes_file = standing_notes_file(env_file)
    max_notes = int(os.environ.get("NOTES_MAX", "200"))
    _, by_key = load_schema()
    req_dir = os.path.join(settings_dir, "requests")
    while True:
        pending = sorted(n for n in os.listdir(req_dir) if n.endswith(".json") and not n.startswith("."))
        if not pending:
            break
        path = os.path.join(req_dir, pending[0])
        try:
            with open(path, encoding="utf-8") as fh:
                req = json.load(fh)
            if not ID_RE.match(str(req.get("id", ""))) or pending[0] != f"{req['id']}.json":
                raise ValueError("invalid request")
            if req.get("kind") == "apply":
                try:
                    apply(req, env_file, settings_dir, by_key, keep)
                except OSError as exc:      # always answer, so the page does not wait in vain
                    write_json(os.path.join(settings_dir, f"{req['id']}.result.json"),
                               {"ok": False, "errors": [f"the file could not be written: {exc.strerror}"]})
                    print(f"settings change {req['id']} failed: {exc}", flush=True)
            elif req.get("kind") in NOTE_KINDS:
                try:
                    res = note_change(req, notes_file, max_notes, env_file)
                except OSError as exc:
                    res = {"ok": False, "errors": [f"the notes could not be changed: {exc.strerror}"]}
                write_json(os.path.join(settings_dir, f"{req['id']}.result.json"), res)
            elif req.get("kind") != "export":
                raise ValueError("unknown kind")
        except (OSError, ValueError, KeyError) as exc:
            print(f"ignoring {pending[0]}: {exc}", flush=True)
        finally:
            try:
                os.unlink(path)
            except FileNotFoundError:
                pass
        snapshot(env_file, settings_dir, by_key)
        notes_snapshot(notes_file, settings_dir, env_file)
        chat_model_snapshot(env_file, settings_dir)
    # results older than a day are no longer read
    for n in os.listdir(settings_dir):
        p = os.path.join(settings_dir, n)
        if n.endswith(".result.json") and time.time() - os.path.getmtime(p) > 86400:
            os.unlink(p)


if __name__ == "__main__":
    sys.exit(main())
