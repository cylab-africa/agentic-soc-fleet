"""Chat sends placeholders to the model and shows the analyst real values. Runs
the real chat worker against stand-ins for Elasticsearch and the model."""
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

BACKEND = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LIB = os.path.join(os.path.dirname(os.path.dirname(BACKEND)), "siem-investigator")

# The parts of the requests package the library uses, so the test needs no packages
SHIM = """
import json as _json, urllib.error, urllib.parse, urllib.request
class exceptions:
    class RequestException(Exception): pass
    class SSLError(RequestException): pass
    class Timeout(RequestException): pass
    class ConnectionError(RequestException): pass
RequestException = exceptions.RequestException
class R:
    def __init__(s, code, body, headers): s.status_code, s.text, s.content, s.headers, s.ok = code, body.decode(), body, headers, code < 400
    def json(s): return _json.loads(s.text)
    def raise_for_status(s): pass
def request(method, url, json=None, params=None, headers=None, timeout=None, verify=None, **kw):
    if params: url += "?" + urllib.parse.urlencode(params, doseq=True)
    h = {k: v for k, v in (headers or {}).items() if v is not None}; h["Content-Type"] = "application/json"
    q = urllib.request.Request(url, data=None if json is None else _json.dumps(json).encode(), method=method, headers=h)
    try:
        with urllib.request.urlopen(q, timeout=30) as r: return R(r.status, r.read(), dict(r.headers))
    except urllib.error.HTTPError as e: return R(e.code, e.read(), dict(e.headers))
def post(url, **kw): return request("POST", url, **kw)
def get(url, **kw): return request("GET", url, **kw)
"""


class Server(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        if "/_field_caps" in self.path:
            names = parse_qs(urlsplit(self.path).query)["fields"][0].split(",")
            return self.reply({"fields": {n: {"date" if n == "@timestamp" else "ip" if n.endswith(".ip") else "keyword": {}} for n in names}})
        self.reply({"items": [], "list": [], "total": 0})

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("content-length") or 0)).decode()
        if "/chat/completions" in self.path:
            self.server.prompts.append(body)
            n = len(self.server.prompts)
            user, host, ip = re.search(r"did (\S+) do on (\S+) from ([^?]+)\?", body).groups()
            name, args = (("auth_events", {"host": host}) if n == 1
                          else ("answer", {"answer": f"{user} logged on to {host} from {ip}", "evidence": []}))
            self.reply({"choices": [{"message": {"content": "", "tool_calls": [
                {"id": "1", "type": "function", "function": {"name": name, "arguments": json.dumps(args)}}]}}], "usage": {"total_tokens": 5}})
        elif self.path.startswith("/_query"):
            self.server.queries.append(body)
            self.reply({"columns": [{"name": "host.name", "type": "keyword"}, {"name": "user.name", "type": "keyword"}, {"name": "process.command_line", "type": "keyword"}],
                        "values": [["srv-nine", "dave", "tool --password Zq9xk /home/erin/x"]]})
        else:
            self.reply({"aggregations": {"hosts": {"buckets": [{"key": "web-one"}]}, "users": {"buckets": [{"key": "zalika"}]}},
                        "hits": {"hits": [], "total": {"value": 0}}})

    def reply(self, obj):
        data = json.dumps(obj).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("X-Elastic-Product", "Elasticsearch")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class ChatMasking(unittest.TestCase):
    def ask(self, placeholders):
        srv = ThreadingHTTPServer(("127.0.0.1", 0), Server)
        srv.prompts, srv.queries = [], []
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close); self.addCleanup(srv.shutdown)
        url = f"http://127.0.0.1:{srv.server_port}"
        with tempfile.TemporaryDirectory() as d:
            chat, model = os.path.join(d, "chat.env"), os.path.join(d, "model.env")
            with open(chat, "w") as fh:
                fh.write(f"ELASTICSEARCH_URL={url}\nES_URL={url}\nELASTIC_URL={url}\nKIBANA_URL={url}\n")
            with open(model, "w") as fh:
                fh.write(f"LLM_BACKEND=litellm\nLLM_URL={url}\nLLM_MODEL=m\nLLM_API_KEY=k\nLLM_PLACEHOLDERS={placeholders}\n")
            orch = os.path.join(d, "orch.env")
            with open(orch, "w") as fh:
                fh.write("ORCHESTRATOR_HOSTNAME=soc-main-7.corp.example\n")
            with open(os.path.join(d, "requests.py"), "w") as fh:
                fh.write(SHIM)
            with open(os.path.join(d, "urllib3.py"), "w") as fh:
                fh.write("class exceptions:\n    InsecureRequestWarning = Warning\ndef disable_warnings(*a): pass\n")
            with open(os.path.join(d, "dotenv.py"), "w") as fh:
                fh.write("import os\ndef load_dotenv(path=None, **kw):\n    for x in open(path):\n        k, _, v = x.strip().partition('=')\n        if k: os.environ.setdefault(k, v)\n")
            env = {"ORCHESTRATOR_ENV_FILE": orch, "PYTHONPATH": d, "PATH": os.environ["PATH"], "HOME": os.environ.get("HOME", d), "CHAT_LIB_DIR": LIB, "CHAT_ENV_FILE": chat, "CHAT_MODEL_FILE": model}
            out = subprocess.run([sys.executable, os.path.join(BACKEND, "chat_worker.py")], env=env, capture_output=True, text=True, timeout=60,
                                 input=json.dumps({"key": "k", "analyst": "olga", "question": "What did zalika do on web-one from 10.1.2.3?"}))
        events = [json.loads(x) for x in out.stdout.splitlines() if x.startswith("{")]
        answers = [e for e in events if e["type"] == "answer"]
        self.assertTrue(answers, out.stdout[-1500:] + out.stderr[-1500:])
        self.stderr = out.stderr
        return srv, answers[0]

    def test_on(self):
        srv, answer = self.ask("true")
        self.assertEqual(len(srv.prompts), 2)
        for secret in ("zalika", "web-one", "10.1.2.3", "olga", "soc-main-7"):
            i = srv.prompts[0].find(secret)
            self.assertEqual(i, -1, f"{secret}: ...{srv.prompts[0][max(0, i - 200):i + 80]} {self.stderr}")
        for secret in ("zalika", "web-one", "srv-nine", "dave", "erin", "Zq9xk"):
            self.assertNotIn(secret, srv.prompts[1])
        user = json.loads(srv.prompts[1])["messages"][1]["content"]
        self.assertIn("[REDACTED]", str(user), str(user)[-1500:])
        self.assertIn("web-one", srv.queries[0])      # the query runs on the real name
        for real in ("zalika", "web-one", "10.1.2.3"):
            self.assertIn(real, answer["text"])

    def test_off(self):
        srv, _ = self.ask("false")
        self.assertIn("zalika", srv.prompts[0])


if __name__ == "__main__":
    unittest.main()
