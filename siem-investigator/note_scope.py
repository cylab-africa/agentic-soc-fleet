"""Analyst notes: what one looks like, and which activity it is about.

A note is context an analyst wants the AI to know. It stays until an analyst
removes it, so its scope is what keeps the notes from piling up in every prompt:

    hosts      host names or IP addresses
    networks   IP ranges (CIDR) the host's own addresses may be in
    sources    IP addresses or ranges the host's alerts involve as the other
               side: a scanner, a pentest box, a VPN range (v0.2.10)
    alerts     alert or rule names; * and ? are wildcards
    expires_at an end date, or null

hosts and networks together say which hosts (either matches; neither: all hosts).
sources and alerts, when given, must match too. Shared by the investigator, which reads the
notes, and the SIEM AI Assistant's settings service, which writes them.
Standard library only.
"""

import fnmatch
import ipaddress
import re
from datetime import datetime, timezone

TEXT_MIN, TEXT_MAX = 5, 1500
LIST_MAX = 50
HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,252}$")
TS_RE = re.compile(r"^\d{4}-\d\d-\d\d(T\d\d:\d\d:\d\d(\.\d+)?(Z|[+-]\d\d:\d\d))?$")


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _items(value):
    if value is None:
        return []
    if isinstance(value, str):
        value = re.split(r"[,\n]", value)
    if not isinstance(value, (list, tuple)):
        raise ValueError("not a list")
    out = []
    for v in value:
        if not isinstance(v, str):
            raise ValueError("not text")
        v = re.sub(r"\s+", " ", v).strip()
        if v and v.lower() not in (x.lower() for x in out):
            out.append(v)
    return out


def clean_scope(raw):
    """(scope, errors) from hosts, networks, alerts and expires_at as typed by an
    analyst or suggested by a model."""
    scope, errors = {"hosts": [], "networks": [], "sources": [], "alerts": [],
                     "expires_at": None}, []
    for key in ("hosts", "networks", "sources", "alerts"):
        try:
            scope[key] = _items(raw.get(key))
        except ValueError:
            errors.append(f"{key}: not a list of values")
        if len(scope[key]) > LIST_MAX:
            errors.append(f"{key}: at most {LIST_MAX} values")
    for h in list(scope["hosts"]):
        if "/" in h:                       # a range typed in the hosts field
            scope["hosts"].remove(h)
            scope["networks"].append(h)
        elif not HOST_RE.match(h):
            errors.append(f"{h[:80]}: not a host name or an IP address")
    for key in ("networks", "sources"):
        nets = []
        for n in scope[key]:
            try:
                net = str(ipaddress.ip_network(n, strict=False))
                if net not in nets:
                    nets.append(net)
            except ValueError:
                errors.append(f"{n[:80]}: not an IP address or a range such as 10.0.0.0/24")
        scope[key] = nets
    for a in scope["alerts"]:
        if len(a) > 300 or re.search(r"[\x00-\x1f\x7f]", a):
            errors.append("alerts: a name is too long or has control characters")
        elif not re.search(r"[A-Za-z0-9]", a):
            errors.append(f"{a[:80]}: an alert name needs letters or digits, not only wildcards")
    end = raw.get("expires_at")
    if end not in (None, ""):
        end = str(end).strip()
        when = parse_when(end)
        if when is None:
            errors.append("the end date must be a date such as 2026-12-31")
        else:
            scope["expires_at"] = when.strftime("%Y-%m-%dT%H:%M:%SZ")
    return scope, errors


def parse_when(text):
    """An end date as a UTC time; a date alone means the end of that day."""
    if not isinstance(text, str) or not TS_RE.match(text):
        return None
    try:
        if len(text) == 10:
            return datetime.fromisoformat(text + "T23:59:59+00:00")
        return datetime.fromisoformat(text.replace("Z", "+00:00")).astimezone(timezone.utc)
    except ValueError:
        return None


def clean_text(text):
    """(text, errors)"""
    text = re.sub(r"\s+", " ", str(text or "")).strip()
    errors = []
    if not TEXT_MIN <= len(text) <= TEXT_MAX:
        errors.append(f"the note must be {TEXT_MIN} to {TEXT_MAX:,} characters")
    if re.search(r"[\x00-\x1f\x7f]", text):
        errors.append("the note contains control characters")
    return text, errors


def upgrade(note):
    """A note in the current form. Notes from before v0.2.7 had one host or none
    and always an end date, which they keep. None when it is not a note."""
    if not isinstance(note, dict) or not note.get("id") or not isinstance(note.get("text"), str):
        return None
    n = dict(note)
    if "hosts" not in n:
        host = n.pop("host", None)
        if host is not None and not isinstance(host, str):
            return None
        n["hosts"] = [host.strip()] if host and host.strip() else []
        # A host that is not a name or an address matched nothing; it must not
        # turn into a note for all hosts
    n.pop("host", None)
    for key in ("hosts", "networks", "sources", "alerts"):
        if not isinstance(n.get(key, []), list):
            return None
        n[key] = [str(x) for x in n.get(key) or []]
    n.setdefault("expires_at", None)
    if n["expires_at"] and parse_when(str(n["expires_at"])) is None:
        return None                        # an unreadable end date must not mean "forever"
    n["state"] = n.get("state") or "active"
    return n


def active(note, now=None):
    end = note.get("expires_at")
    return note.get("state", "active") == "active" and (
        not end or parse_when(str(end)) > (now or datetime.now(timezone.utc)))


def host_matches(want, host, addresses=()):
    """Case-insensitive match on the full or short name, or on an IP address."""
    want = str(want).strip().lower()
    key = str(host or "").strip().lower()
    addrs = {str(a).split("/")[0].strip().lower() for a in addresses if a} | {key}
    try:
        ipaddress.ip_address(want)
        return want in addrs
    except ValueError:
        pass
    try:
        ipaddress.ip_address(key)
        return False                       # a host known only by its address
    except ValueError:
        return want == key or want.split(".")[0] == key.split(".")[0]


def _in_network(net, addresses):
    net = ipaddress.ip_network(net, strict=False)
    for a in addresses:
        try:
            ip = ipaddress.ip_address(str(a).split("/")[0].strip())
        except ValueError:
            continue
        if ip.version == net.version and ip in net:
            return True
    return False


def _alert_names(names):
    """Each name as it is and, for "Product: name", without the product."""
    out = set()
    for n in names:
        n = str(n or "").strip().lower()
        if n:
            out.add(n)
            if ": " in n:
                out.add(n.split(": ", 1)[1])
    return out


def matches(note, host, addresses=(), alerts=(), peers=()):
    """Whether the note is about this host and these alerts. peers are the
    addresses on the other side of the host's alerts (source or destination
    IPs); the host's own addresses among them do not count."""
    try:
        own = list(addresses) + [host]
        if note["hosts"] or note["networks"]:
            if not (any(host_matches(h, host, addresses) for h in note["hosts"])
                    or any(_in_network(n, own) for n in note["networks"])):
                return False
        if note.get("sources"):
            mine = {str(a).split("/")[0].strip().lower() for a in own if a}
            others = [p for p in peers if p and str(p).strip().lower() not in mine]
            if not any(_in_network(n, others) for n in note["sources"]):
                return False
        if note["alerts"]:
            names = _alert_names(alerts)
            return any(fnmatch.fnmatchcase(x, glob(a)) for a in note["alerts"] for x in names)
        return True
    except (KeyError, TypeError, ValueError):
        return False


def glob(name):
    """Only * and ? are wildcards: [ ] appear in real alert names."""
    return str(name).lower().replace("[", "[[]")


def scope_text(note):
    """Such as "web-01, 10.0.0.0/24; traffic with: 198.51.100.7/32; alerts: ET POLICY *"."""
    where = ", ".join(note["hosts"] + note["networks"]) or "all hosts"
    if note.get("sources"):
        where += f"; traffic with: {', '.join(note['sources'])}"
    return where + (f"; alerts: {', '.join(note['alerts'])}" if note["alerts"] else "")


def unmatched_networks(note, known):
    """The note's host ranges that hold none of the known host addresses: most
    likely the addresses the hosts talk to, typed in the wrong field."""
    out = []
    for n in note.get("networks") or []:
        try:
            if not _in_network(n, known):
                out.append(n)
        except ValueError:
            continue
    return out


def within(merged, originals):
    """True when everything the merged scope covers is covered by one of the
    originals, so that merging notes can never make one reach further."""
    def host_in(h, o):
        if not (o["hosts"] or o["networks"]):
            return True
        if h is None:
            return False                   # all hosts, but the original is limited
        if any(h.lower() == x.lower() for x in o["hosts"]):
            return True
        try:
            net = ipaddress.ip_network(h, strict=False)
        except ValueError:
            return False
        return any(net.version == ipaddress.ip_network(x, strict=False).version
                   and net.subnet_of(ipaddress.ip_network(x, strict=False)) for x in o["networks"])

    def net_in(s, nets):
        net = ipaddress.ip_network(s, strict=False)
        return any(net.version == ipaddress.ip_network(x, strict=False).version
                   and net.subnet_of(ipaddress.ip_network(x, strict=False)) for x in nets)

    def source_in(s, o):
        if not o.get("sources"):
            return True
        return s is not None and net_in(s, o["sources"])

    def alert_in(a, o):
        if not o["alerts"]:
            return True
        if a is None:
            return False
        low = a.lower()
        return any(low == x.lower() or ("*" not in low and "?" not in low
                                        and fnmatch.fnmatchcase(low, glob(x))) for x in o["alerts"])

    def end_in(o):
        if not o.get("expires_at"):
            return True
        return bool(merged.get("expires_at")) and \
            parse_when(merged["expires_at"]) <= parse_when(o["expires_at"])

    try:
        return all(any(host_in(h, o) and source_in(src, o) and alert_in(a, o) and end_in(o)
                       for o in originals)
                   for h in (merged["hosts"] + merged["networks"] or [None])
                   for src in (merged.get("sources") or [None])
                   for a in (merged["alerts"] or [None]))
    except (KeyError, TypeError, ValueError, AttributeError):
        return False


def closure_key(case_id, closed_at):
    """One closing of one case: a case closed again later is a new one."""
    return f"{case_id}@{str(closed_at or '')[:19]}"
