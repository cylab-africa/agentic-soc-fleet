#!/usr/bin/env bash
#
# install.sh - install or reinstall the SIEM AI analyst pipeline
# (correlate.py + investigate.py) on a Linux analysis server.
#
# With an Elastic superuser username and password, it does everything the
# setup guide describes by hand:
#   - installs the Python dependencies
#   - copies the scripts and the dashboard file to the install directory
#   - creates the correlation API key (Section 5.2), and the
#     siem_investigator role, its service user and API key (Section 5.3)
#   - creates the data streams (rolling them over on a reinstall)
#   - writes .env, imports the Kibana dashboard, sets up the log files
#   - optionally runs a first correlation and schedules the two jobs
# The superuser password is used only while the installer runs and is never
# written to disk.
#
# Run it as the account that will run the scripts (not root), from the
# directory that holds the scripts:
#   ./install.sh                      interactive install or reinstall
#   ./install.sh --dir /srv/siem-ai   another install directory
#   ./install.sh --ask-all            ask every setting, not only the required ones
#   ./install.sh --yes                no prompts: settings come from
#                                     environment variables, the existing
#                                     .env or the defaults (see --help)
#
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FILES=(siem_common.py note_scope.py note_suggest.py work_queue.py correlate.py investigate.py replay.py)
DASHBOARD=siem-host-correlations.dashboard.ndjson
INSTALL_DIR="${INSTALL_DIR:-/opt/siem_ai_investigator}"
ASSUME_YES=0
ASK_ALL="${ASK_ALL:-0}"
NO_REVIEW=0
DO_CRON=""
DO_TEST=""

usage() {
  cat <<'EOF'
Usage: ./install.sh [--dir DIR] [--ask-all] [--yes] [--cron | --no-cron] [--test | --no-test]

It asks only for what it cannot know (the Elasticsearch and Kibana addresses, the
superuser name and password, and the model provider). Every other setting takes its default
or, on a reinstall, its current value; change them later in .env or in the SIEM AI
Assistant's Settings.

  --ask-all    Ask for every setting.
  --dir DIR    Install directory (default /opt/siem_ai_investigator).
  --yes        Run without prompts. Each setting is taken from an environment
               variable of the same name, then from the existing .env, then
               from its default. The superuser credential comes from
               ELASTIC_SUPERUSER and ELASTIC_SUPERUSER_PASSWORD.
  --cron       Schedule the jobs even if the model check fails (--no-cron: never).
  --test       Run a first correlation even if it would be skipped (--no-test: never).

In interactive mode, a setting already present as an environment variable is
used without a prompt, for example:  LLM_BACKEND=anthropic ./install.sh
ENABLE_RULES=false leaves the required detection rules as they are.
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --dir) INSTALL_DIR="${2:?--dir needs a directory}"; shift 2 ;;
    --dir=*) INSTALL_DIR="${1#*=}"; shift ;;
    --yes|-y) ASSUME_YES=1; shift ;;
    --ask-all) ASK_ALL=1; shift ;;
    --no-review) NO_REVIEW=1; shift ;;
    --cron) DO_CRON=1; shift ;;
    --no-cron) DO_CRON=0; shift ;;
    --test) DO_TEST=1; shift ;;
    --no-test) DO_TEST=0; shift ;;
    -h|--help) usage; exit 0 ;;
    *) printf 'Unknown option: %s\n\n' "$1" >&2; usage >&2; exit 2 ;;
  esac
done
[ "$INSTALL_DIR" = / ] || INSTALL_DIR="${INSTALL_DIR%/}"

# ---------------------------------------------------------------- output
if [ -t 1 ]; then
  c_reset=$'\033[0m'; c_bold=$'\033[1m'; c_dim=$'\033[2m'
  c_grn=$'\033[32m'; c_ylw=$'\033[33m'; c_red=$'\033[31m'
else
  c_reset=""; c_bold=""; c_dim=""; c_grn=""; c_ylw=""; c_red=""
fi
log()  { printf '%s==>%s %s\n' "$c_grn$c_bold" "$c_reset" "$*"; }
info() { printf '    %s\n' "$*"; }
warn() { printf '%s[!]%s %s\n' "$c_ylw" "$c_reset" "$*" >&2; }
die()  { printf '%s[x]%s %s\n' "$c_red" "$c_reset" "$*" >&2; exit 1; }
# explain "text": a dimmed paragraph before a prompt, re-wrapped to 78 columns
explain() {
  [ "$ASSUME_YES" = 1 ] || [ "$QUIET" = 1 ] && return 0
  printf '\n%s' "$c_dim"; printf '%s' "$*" | tr '\n' ' ' | tr -s ' ' | fold -s -w 78; printf '%s\n' "$c_reset"
}

# ---------------------------------------------------------------- prompting
# Between use_defaults and ask_again, ask, ask_secret and confirm take the default
# without a prompt (the previous .env, then the built-in default). --ask-all turns
# that off.
QUIET=0
use_defaults() { [ "$ASK_ALL" = 1 ] || QUIET=1; }
ask_again() { QUIET=0; }
# Values from the previous .env, used as defaults on a reinstall
declare -A OLD=()

confirm() {   # confirm "Question" [default y|n]
  local def="${2:-n}" a
  if [ "$ASSUME_YES" = 1 ] || [ "$QUIET" = 1 ]; then [ "$def" = y ]; return; fi
  if [ "$def" = y ]; then read -r -p "$1 [Y/n]: " a; a="${a:-y}"
  else read -r -p "$1 [y/N]: " a; fi
  [[ "$a" =~ ^[Yy] ]]
}

# ask VAR "Question" "default" [validator [validator args...]]
# Order: a preset environment variable (no prompt), the previous .env, the default.
ask() {
  local var="$1" q="$2" def="$3" validator="${4:-}"; shift 4 || shift $#
  local preset="${!var:-}" ans
  if [ -n "$preset" ]; then
    if [ -n "$validator" ] && ! "$validator" "$preset" "$@"; then
      die "$var=$preset (from the environment) is not valid"
    fi
    info "$q: $preset (from the environment)"
    return
  fi
  [ -n "${OLD[$var]:-}" ] && def="${OLD[$var]}"
  while true; do
    if [ "$ASSUME_YES" = 1 ] || [ "$QUIET" = 1 ]; then ans="$def"
    elif [ -n "$def" ]; then read -r -p "$q [$def]: " ans; ans="${ans:-$def}"
    else read -r -p "$q: " ans; fi
    if [ -z "$validator" ] || "$validator" "$ans" "$@"; then
      [ "$ASSUME_YES" = 1 ] && info "$q: ${ans:-(empty)}"
      break
    fi
    if [ "$ASSUME_YES" = 1 ] || [ "$QUIET" = 1 ]; then die "$var: '$ans' is not valid (run again with --ask-all to enter another)"; fi
  done
  printf -v "$var" '%s' "$ans"
}

# ask_secret VAR "Question" [required]   (hidden; keeps the previous value on Enter)
ask_secret() {
  local var="$1" q="$2" required="${3:-required}" preset="${!1:-}" ans old="${OLD[$1]:-}"
  if [ -n "$preset" ]; then info "$q: (from the environment)"; return; fi
  if [ "$ASSUME_YES" = 1 ] || [ "$QUIET" = 1 ]; then
    printf -v "$var" '%s' "$old"
    [ -n "$old" ] || [ "$required" != required ] || die "$var is required with --yes"
    return
  fi
  while true; do
    if [ -n "$old" ]; then read -r -s -p "$q [Enter keeps the current value]: " ans; echo; ans="${ans:-$old}"
    else read -r -s -p "$q: " ans; echo; fi
    [ -n "$ans" ] || [ "$required" != required ] && break
    warn "A value is required."
  done
  printf -v "$var" '%s' "$ans"
}

# ---------------------------------------------------------------- validators
v_int() {    # v_int value min max
  [[ "$1" =~ ^[0-9]+$ ]] && [ "$1" -ge "$2" ] && [ "$1" -le "$3" ] && return
  warn "Enter a whole number from $2 to $3."; return 1
}
v_choice() { # v_choice value choice...
  local v="$1"; shift
  for c in "$@"; do [ "$v" = "$c" ] && return; done
  warn "Enter one of: $*"; return 1
}
v_bool() { v_choice "$1" true false; }
v_rule_list() {  # empty, none, or free text: names contain spaces and wildcards
  [ -z "$1" ] || [ "$1" = none ] && return
  case "$1" in
    *$'\n'*|*$'\r'*) warn "Enter the names on one line." ; return 1 ;;
    =*) warn "The value cannot start with =." ; return 1 ;;
    *\'*) warn "Use ? in place of a single quote in a name." ; return 1 ;;
  esac
}
v_cidrs() {  # empty, none, or comma-separated IP addresses and CIDR ranges
  [ -z "$1" ] || [ "$1" = none ] && return
  "$PY" -c 'import ipaddress,sys
for x in sys.argv[1].split(","):
    if x.strip(): ipaddress.ip_network(x.strip(), strict=False)' "$1" 2>/dev/null && return
  warn "Enter IP addresses or CIDR ranges separated by commas, such as 198.51.100.0/24,203.0.113.7."; return 1
}
v_suffixes() {  # empty, none, or comma-separated domain suffixes
  [ -z "$1" ] || [ "$1" = none ] && return
  [[ "$1" =~ ^[[:space:]]*\.?[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*[[:space:]]*(,[[:space:]]*\.?[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*[[:space:]]*)*$ ]] && return
  warn "Enter domain suffixes separated by commas, such as example.edu,corp,local."; return 1
}
v_url() {    # https, or http to this machine only (the scripts enforce the same rule)
  local u="$1" host
  [[ "$u" =~ ^https?://[^/]+$ ]] || { warn "Enter a URL like https://host:9200, without a path or trailing slash."; return 1; }
  [[ "$u" =~ ^https:// ]] && return
  host="${u#http://}"; host="${host%:*}"; host="${host#[}"; host="${host%]}"
  case "$host" in localhost|127.*|::1|*.localhost) return ;; esac
  warn "Plain http:// is allowed only for this machine (localhost, 127.0.0.1, ::1). Use https://."
  return 1
}
v_url_or_empty() { [ -z "$1" ] || [ "$1" = none ] || v_url "$1"; }
v_llm_url() {   # like v_url, but a path is allowed
  local host
  [[ "$1" =~ ^https?://[^[:space:]/]+(/[^[:space:]]*)?$ ]] \
    || { warn "Enter a URL like http://localhost:11434 or https://litellm.example.com."; return 1; }
  [[ "$1" =~ ^https:// ]] && return
  host="${1#http://}"; host="${host%%/*}"; host="${host%:*}"; host="${host#[}"; host="${host%]}"
  case "$host" in localhost|127.*|::1|*.localhost) return ;; esac
  warn "Plain http:// is allowed only for a model server on this machine: prompts carry host
    names, users and command lines. Use https:// (with LLM_CA_CERT for a private CA)."
  return 1
}
v_file_or_empty() {   # readable, or readable through sudo (copied with sudo later)
  [ -z "$1" ] || [ "$1" = none ] && return
  [ -r "$1" ] && return
  sudo test -r "$1" 2>/dev/null && return
  warn "Cannot read $1."; return 1
}
v_nonempty() { [ -n "$1" ] && return; warn "A value is required."; return 1; }

# ---------------------------------------------------------------- preflight
log "SIEM AI analyst pipeline installer"
[ "$(id -u)" -ne 0 ] || die "Do not run this installer as root or with sudo. Run it as the account
    that will run the scripts; it calls sudo itself for the few privileged steps
    (packages, the install directory, log files)."
for f in "${FILES[@]}" "$DASHBOARD"; do
  [ -f "$HERE/$f" ] || die "$f not found next to install.sh ($HERE)."
done
# The interpreter the scheduled jobs use; the distribution packages install into it
PY="${PYTHON:-/usr/bin/python3}"
[ -x "$PY" ] || PY="$(command -v python3 || true)"
[ -n "$PY" ] || die "python3 is required."
"$PY" -c 'import sys; sys.exit(sys.version_info < (3, 9))' \
  || die "Python 3.9 or later is required (found $("$PY" -V 2>&1))."
command -v sudo >/dev/null || die "sudo is required."
command -v crontab >/dev/null || warn "crontab not found: the jobs cannot be scheduled."
RUN_USER="$(id -un)"; RUN_GROUP="$(id -gn)"
info "Run account: $RUN_USER    Install directory: $INSTALL_DIR"

# ---------------------------------------------------------------- install directory
# The installer creates the directory, or takes ownership of it, for the run
# account. Refuse anything that could be a system or shared directory.
case "$INSTALL_DIR" in /*) ;; *) die "--dir needs an absolute path, such as /opt/siem_ai_investigator." ;; esac
INSTALL_DIR="$(realpath -m -- "$INSTALL_DIR")"
case "$INSTALL_DIR" in
  /|/[!/]*/*) ;;
  *) die "$INSTALL_DIR is a top-level directory. Use a directory of its own, such as /opt/siem_ai_investigator." ;;
esac
[ "$INSTALL_DIR" = / ] && die "Refusing to install into /."
[ "$INSTALL_DIR" = "$(realpath -m -- "$HOME")" ] && die "Refusing to install into the home directory itself. Use a directory of its own."
[ -e "$INSTALL_DIR" ] && [ ! -d "$INSTALL_DIR" ] && die "$INSTALL_DIR exists and is not a directory."
is_installation() {   # an earlier installation by this installer or by the guide
  [ -f "$1/.env" ] && [ -f "$1/correlate.py" ] && grep -q '^ELASTIC_URL=' "$1/.env" 2>/dev/null
}
if [ -d "$INSTALL_DIR" ] && ! is_installation "$INSTALL_DIR"; then
  # Allow an empty directory, or one holding only files this installer writes
  # (an earlier run that stopped before writing .env).
  foreign="$(find "$INSTALL_DIR" -mindepth 1 -maxdepth 1 ! -name 'backup-*' \
    ! -name certs ! -name memory ! -name __pycache__ ! -name MEMORY.md \
    ! -name .correlate_state.json ! -name .investigate_state.json ! -name .analyst_notes.json ! -name .standing_notes.json ! -name .ti_cache.json ! -name .known_users.json ! -name '*.lock' \
    ! -name siem_common.py ! -name work_queue.py ! -name note_scope.py ! -name note_suggest.py ! -name '.note_suggestions.json' ! -name '.standing_notes.json.lock' ! -name '.investigate_queue.*' ! -name correlate.py ! -name investigate.py ! -name replay.py \
    ! -name "$DASHBOARD" -printf '%f\n' 2>/dev/null | head -5)" \
    || die "Cannot read $INSTALL_DIR."
  [ -z "$foreign" ] || die "$INSTALL_DIR is not empty and holds no installation of this pipeline
    (found: $(echo "$foreign" | paste -sd ' ' -)). The installer would take ownership of it for
    $RUN_USER. Choose an empty or new directory with --dir."
fi

# ---------------------------------------------------------------- reinstall
REINSTALL=0; RESET_STATE=0
if is_installation "$INSTALL_DIR"; then
  REINSTALL=1
  log "Existing installation found in $INSTALL_DIR"
  [ -r "$INSTALL_DIR/.env" ] || die "$INSTALL_DIR/.env exists but this account cannot read it.
    Run the installer as the account that runs the scripts."
  while IFS='=' read -r k v; do
    [[ "$k" =~ ^[A-Z_][A-Z0-9_]*$ ]] || continue
    v="${v%$'\r'}"; v="${v#\"}"; v="${v%\"}"; v="${v#\'}"; v="${v%\'}"
    OLD[$k]="$v"
  done < <(grep -E '^[A-Z_][A-Z0-9_]*=' "$INSTALL_DIR/.env")
  explain "A reinstall keeps the current settings as defaults, replaces the scripts,
re-creates the roles, service users and API keys (the old keys are invalidated),
updates the data stream templates and re-imports the dashboard. Settings in .env
that this installer does not ask about are kept. The checkpoints and MEMORY.md
are kept unless you reset them."
  # The name of the hourly limit before v0.2.7
  [ -n "${OLD[MAX_INVESTIGATIONS_PER_HOUR]:-}" ] || OLD[MAX_INVESTIGATIONS_PER_HOUR]="${OLD[MAX_INVESTIGATIONS_PER_RUN]:-}"
  use_defaults
  if confirm "Reset the checkpoints and memory (re-analyze alerts from the last LOOKBACK_HOURS)?" n; then
    RESET_STATE=1
  fi
  ask_again
fi

# ---------------------------------------------------------------- settings
log "Elasticsearch and Kibana"
[ -z "${OLD[ELASTIC_URL]:-}" ] || use_defaults      # a reinstall keeps its addresses
explain "ELASTIC_URL: the Elasticsearch HTTPS endpoint, without a trailing slash.
Plain http:// is accepted only when Elasticsearch runs on this machine."
ask ELASTIC_URL "Elasticsearch URL" "https://localhost:9200" v_url

use_defaults
explain "ES_VERIFY_TLS: keep true. false skips the certificate check and exposes the
API keys to interception; use it only in a test environment."
ask ES_VERIFY_TLS "Verify the Elasticsearch certificate (true/false)" "true" v_bool

ES_CA_CERT_DEFAULT="${OLD[ES_CA_CERT]:-}"
if [ "$REINSTALL" = 1 ] && [ -z "$ES_CA_CERT_DEFAULT" ]; then
  ES_CA_CERT_DEFAULT=none      # keep the previous choice of no CA file
elif [ -z "$ES_CA_CERT_DEFAULT" ] && { [ -r /etc/elasticsearch/certs/http_ca.crt ] \
    || sudo -n test -r /etc/elasticsearch/certs/http_ca.crt 2>/dev/null; }; then
  ES_CA_CERT_DEFAULT=/etc/elasticsearch/certs/http_ca.crt
fi
[ -n "$ES_CA_CERT_DEFAULT" ] || ask_again
if [[ "$ELASTIC_URL" =~ ^https:// ]] && [ "$ES_VERIFY_TLS" = true ]; then
  explain "ES_CA_CERT: the CA certificate that signed the Elasticsearch HTTP certificate,
or the self-signed certificate itself, in PEM format. On a self-managed cluster
this is usually http_ca.crt from the Elasticsearch config/certs directory
(/etc/elasticsearch/certs/http_ca.crt for a package install). Type none if the
certificate is signed by a public CA. The file is copied into the install
directory."
  ask ES_CA_CERT "CA certificate file (none for a public CA)" "$ES_CA_CERT_DEFAULT" v_file_or_empty
  [ "$ES_CA_CERT" = none ] && ES_CA_CERT=""
else
  ES_CA_CERT=""
fi

if [ "$REINSTALL" = 1 ]; then use_defaults; else ask_again; fi
explain "KIBANA_URL: the Kibana endpoint, used to create Security cases and import the
dashboard. Type none to run without cases and without the dashboard."
KIBANA_DEFAULT=https://localhost:5601
[ "$REINSTALL" = 1 ] && KIBANA_DEFAULT=none   # the previous install had no Kibana unless OLD says so
ask KIBANA_URL "Kibana URL (none: no cases or dashboard)" "$KIBANA_DEFAULT" v_url_or_empty
[ "$KIBANA_URL" = none ] && KIBANA_URL=""
if [[ "$KIBANA_URL" =~ ^https:// ]] && [ "$ES_VERIFY_TLS" = true ]; then
  use_defaults
  explain "KIBANA_CA_CERT: only needed when Kibana's certificate is signed by a different CA
than Elasticsearch's. Type none to use ES_CA_CERT (or the system trust store)."
  ask KIBANA_CA_CERT "Kibana CA certificate file (none: same as Elasticsearch)" "none" v_file_or_empty
  [ "$KIBANA_CA_CERT" = none ] && KIBANA_CA_CERT=""
else
  KIBANA_CA_CERT=""
fi
KIBANA_SPACE="${KIBANA_SPACE:-${OLD[KIBANA_SPACE]:-}}"

ask_again
log "Elastic superuser (used only by this installer, never saved)"
explain "The installer signs in with the username and password of an account that can
manage roles, users, API keys and index templates, such as the elastic
superuser. A username and password are needed because Elasticsearch does not let
a request signed with an API key create another key with its own privileges."
[ "$ASSUME_YES" = 1 ] && [ -z "${ELASTIC_SUPERUSER_PASSWORD:-}" ] \
  && die "With --yes, set ELASTIC_SUPERUSER and ELASTIC_SUPERUSER_PASSWORD."
ask ELASTIC_SUPERUSER "Superuser username" "elastic" v_nonempty
ask_secret ELASTIC_SUPERUSER_PASSWORD "Password for $ELASTIC_SUPERUSER"

[ "$ASK_ALL" = 1 ] && log "Correlation (alert triage)"
use_defaults
explain "MAX_DOCS: row limit for each query (the alert pull and each host's linked
events). 1000 suits most environments; the maximum is 10000."
ask MAX_DOCS "MAX_DOCS" "1000" v_int 50 10000
explain "LOOKBACK_HOURS: how far back the first run, or a run after an outage, looks
for alerts and linked events."
ask LOOKBACK_HOURS "LOOKBACK_HOURS" "24" v_int 1 720
explain "INTEGRATION_IGNORE_RULES: integration alert names (Suricata, FortiGate and
other integrations) that triage drops before correlation, separated by commas or
semicolons. * and ? are wildcards, such as SURICATA STREAM *. Press Enter for none,
or type none to clear names kept from an earlier install."
ask INTEGRATION_IGNORE_RULES "INTEGRATION_IGNORE_RULES" "" v_rule_list
[ "$INTEGRATION_IGNORE_RULES" = none ] && INTEGRATION_IGNORE_RULES=""

ask_again
log "Model backend"
explain "LLM_BACKEND: ollama (a local Ollama server; no data leaves this network),
litellm (an OpenAI-compatible proxy), or a cloud provider — anthropic, openai,
gemini, xai (grok), deepseek, moonshot (kimi), mistral, qwen, groq, openrouter,
together, fireworks, or bedrock (Amazon Bedrock's OpenAI-compatible endpoint,
for Amazon Ergo and the other Bedrock models). The cloud providers each have a
built-in default URL, so the installer does not ask for one; to use another
endpoint (for example a region or a China/global endpoint), set LLM_URL in .env
afterwards, and the installer keeps it on later runs. bedrock is region-scoped,
so the installer asks for its URL. With any backend other than ollama, command
lines and event details are sent to that provider; internal IP addresses, host
names and user names are replaced with placeholders first (LLM_PLACEHOLDERS)."
ask LLM_BACKEND "LLM_BACKEND (ollama/litellm/anthropic/openai/gemini/xai/deepseek/moonshot/mistral/qwen/groq/openrouter/together/fireworks/bedrock)" "ollama" \
  v_choice ollama litellm anthropic openai gemini xai grok deepseek moonshot kimi mistral qwen groq openrouter together fireworks bedrock
case "$LLM_BACKEND" in
  ollama)  URL_DEF="http://localhost:11434"; MODEL_DEF="gemma4:31b" ;;
  *)       URL_DEF="";                       MODEL_DEF="" ;;
esac
[ "${OLD[LLM_BACKEND]:-}" = "$LLM_BACKEND" ] || { unset 'OLD[LLM_MODEL]' 'OLD[LLM_API_KEY]' 'OLD[LLM_URL]'; }
LLM_URL="${LLM_URL:-}"
if [ "$LLM_BACKEND" = ollama ] || [ "$LLM_BACKEND" = litellm ] || [ "$LLM_BACKEND" = bedrock ]; then
  case "$LLM_BACKEND" in
    litellm) explain "LLM_URL: the base URL of the litellm server, without /v1 (the script adds it)." ;;
    bedrock) explain "LLM_URL: the Bedrock OpenAI-compatible base URL for your region, including /openai/v1, for example https://bedrock-runtime.us-east-1.amazonaws.com/openai/v1." ;;
    *)       explain "LLM_URL: the base URL of the $LLM_BACKEND server." ;;
  esac
  ask LLM_URL "LLM_URL" "$URL_DEF" v_llm_url
  LLM_URL="${LLM_URL%/}"
  if [ "$LLM_BACKEND" = litellm ] && [[ "$LLM_URL" == */v1 ]]; then
    LLM_URL="${LLM_URL%/v1}"; info "LLM_URL set to $LLM_URL (the script adds /v1 itself)"
  fi
else
  # Not asked: keep an LLM_URL set by hand for this same backend (cleared above
  # when the backend changed); otherwise the backend's built-in default applies.
  LLM_URL="${LLM_URL:-${OLD[LLM_URL]:-}}"
fi
LLM_CA_CERT="${LLM_CA_CERT:-}"
if [[ "$LLM_URL" =~ ^https:// ]]; then
  explain "LLM_CA_CERT: the CA certificate that signed the model server's certificate, in PEM
format, for a server behind a TLS proxy with an internal CA or a self-signed
certificate. Type none if its certificate is signed by a public CA. The file is
copied into the install directory."
  ask LLM_CA_CERT "Model server CA certificate file (none for a public CA)" "none" v_file_or_empty
  [ "$LLM_CA_CERT" = none ] && LLM_CA_CERT=""
fi
OLLAMA_NUM_CTX="${OLLAMA_NUM_CTX:-}"
if [ "$LLM_BACKEND" = ollama ]; then
  use_defaults
  explain "OLLAMA_NUM_CTX: the context window, in tokens, that Ollama loads the model with.
Ollama's own default is much smaller and it silently cuts longer prompts, which
breaks investigations. The default, 262144, is the maximum of the default model,
gemma4:31b. It must not exceed the model's maximum context. A larger window needs
more memory on the Ollama server: gemma4:31b at 262144 needs roughly 40 GB of GPU
or unified memory (about 20 GB of weights and as much again for the context). On
a smaller server, enter a lower value such as 65536."
  ask OLLAMA_NUM_CTX "OLLAMA_NUM_CTX" "262144" v_int 2048 1048576
  ask_again
fi
if [ "$LLM_BACKEND" != ollama ]; then
  explain "LLM_API_KEY: the $LLM_BACKEND API key. It is stored in .env, which only the run
account can read."
  ask_secret LLM_API_KEY "LLM_API_KEY"
else
  LLM_API_KEY="${LLM_API_KEY:-}"
fi
explain "LLM_MODEL: the model ID exactly as the provider lists it$([ "$LLM_BACKEND" = ollama ] && echo ' (ollama list shows the installed models)')$([ "$LLM_BACKEND" = bedrock ] && echo '; for Amazon Ergo use an inference profile ID, us.amazon.ergo-1.0 or global.amazon.ergo-1.0'). The investigation
stage needs a model with native tool calling. A small local model can lose track
over long investigations; a larger model is recommended for production."
ask LLM_MODEL "LLM_MODEL" "$MODEL_DEF" v_nonempty
use_defaults
explain "LLM_MAX_TOKENS: the most output tokens a model reply may use. It must not exceed
the model's output limit, or every call fails with HTTP 400. 128000 suits
current frontier models; use the provider's listed maximum for smaller models
(for example 8192)."
ask LLM_MAX_TOKENS "LLM_MAX_TOKENS" "128000" v_int 256 1000000

[ "$ASK_ALL" = 1 ] && log "Memory, investigation and cases"
explain "MEMORY_CONTEXT_DAYS: how many rotated daily memory files (memory/YYYY-MM-DD.md)
both scripts read in addition to today's MEMORY.md, so incidents that span
midnight UTC keep their context. 0 reads today's file only."
ask MEMORY_CONTEXT_DAYS "MEMORY_CONTEXT_DAYS" "1" v_int 0 30
explain "MAX_INVESTIGATIONS_PER_HOUR: the most investigations started in an hour. Each can
take up to INVESTIGATION_MAX_MINUTES (30) and uses model tokens; the other reports
wait in the queue, the most urgent first. Analyst requests are not limited."
ask MAX_INVESTIGATIONS_PER_HOUR "MAX_INVESTIGATIONS_PER_HOUR" "3" v_int 1 50
explain "CLOSE_MIN_CONFIDENCE: the lowest model confidence at which a benign or false
positive verdict closes the alerts behind it (low, medium or high). Closed alerts
are tagged and can be reopened. high leaves more alerts for an analyst."
ask CLOSE_MIN_CONFIDENCE "CLOSE_MIN_CONFIDENCE (low/medium/high)" "low" v_choice low medium high
if [ -n "$KIBANA_URL" ]; then
  explain "CASE_MIN_VERDICT: the lowest investigation verdict that opens a Security case.
In order: benign, false_positive, inconclusive, likely_malicious,
confirmed_malicious. inconclusive (the default) sends every incident the
automated stages could not settle to an analyst."
  ask CASE_MIN_VERDICT "CASE_MIN_VERDICT" "inconclusive" \
    v_choice benign false_positive inconclusive likely_malicious confirmed_malicious
else
  CASE_MIN_VERDICT="${OLD[CASE_MIN_VERDICT]:-inconclusive}"
fi

[ "$ASK_ALL" = 1 ] && log "Host context and threat intelligence"
if [ -n "$KIBANA_URL" ]; then
  explain "FLEET_HOST_CONTEXT: give both models each host's context from Elastic Fleet:
criticality, environment, role and owner tags (criticality:high, env:production,
role:web, owner:<team>), OS, agent policy and status. Both keys get read-only access
to Fleet agents. false turns it off."
  ask FLEET_HOST_CONTEXT "Use Fleet host context (true/false)" "true" v_bool
else
  FLEET_HOST_CONTEXT=false
fi
explain "ABUSEIPDB_API_KEY and VIRUSTOTAL_API_KEY are optional. Each key you enter lets the
investigation look up the reputation of indicators with that provider, which sends
those indicators to it: public IP addresses (AbuseIPDB and VirusTotal), and SHA-256
file hashes and domain names (VirusTotal). Private addresses, host names, user names
and command lines are never sent. Which public addresses and domains count as your
organization's own is set next, after the connection check. Press Enter to leave a
provider off, or type none to remove a key kept from an earlier install."
ask_secret ABUSEIPDB_API_KEY "ABUSEIPDB_API_KEY (optional)" optional
[ "$ABUSEIPDB_API_KEY" = none ] && ABUSEIPDB_API_KEY=""
ask_secret VIRUSTOTAL_API_KEY "VIRUSTOTAL_API_KEY (optional)" optional
[ "$VIRUSTOTAL_API_KEY" = none ] && VIRUSTOTAL_API_KEY=""

CORRELATION_INDEX="${CORRELATION_INDEX:-${OLD[CORRELATION_INDEX]:-siem-host-correlations}}"
INVESTIGATION_INDEX="${INVESTIGATION_INDEX:-${OLD[INVESTIGATION_INDEX]:-siem-host-investigations}}"

# ---------------------------------------------------------------- review
echo
log "Review"
cat <<EOF
  Install directory   : $INSTALL_DIR   ($([ $REINSTALL = 1 ] && echo "reinstall$([ $RESET_STATE = 1 ] && echo ', checkpoints and memory reset')" || echo "new install"))
  Run account         : $RUN_USER
  Elasticsearch       : $ELASTIC_URL   (verify TLS: $ES_VERIFY_TLS${ES_CA_CERT:+, CA $ES_CA_CERT})
  Kibana              : ${KIBANA_URL:-none (no cases, no dashboard)}${KIBANA_CA_CERT:+   (CA $KIBANA_CA_CERT)}
  Superuser           : $ELASTIC_SUPERUSER
  Correlation         : MAX_DOCS=$MAX_DOCS  LOOKBACK_HOURS=$LOOKBACK_HOURS${INTEGRATION_IGNORE_RULES:+  INTEGRATION_IGNORE_RULES=$INTEGRATION_IGNORE_RULES}
  Model               : $LLM_BACKEND / $LLM_MODEL${LLM_URL:+ at $LLM_URL}  (LLM_MAX_TOKENS=$LLM_MAX_TOKENS${OLLAMA_NUM_CTX:+, OLLAMA_NUM_CTX=$OLLAMA_NUM_CTX})${LLM_CA_CERT:+
                        model server CA $LLM_CA_CERT}
  Memory              : MEMORY_CONTEXT_DAYS=$MEMORY_CONTEXT_DAYS
  Investigation       : MAX_INVESTIGATIONS_PER_HOUR=$MAX_INVESTIGATIONS_PER_HOUR  CLOSE_MIN_CONFIDENCE=$CLOSE_MIN_CONFIDENCE  CASE_MIN_VERDICT=$CASE_MIN_VERDICT
  Context             : FLEET_HOST_CONTEXT=$FLEET_HOST_CONTEXT  reputation lookups: $( { [ -n "$ABUSEIPDB_API_KEY" ] && printf 'AbuseIPDB '; [ -n "$VIRUSTOTAL_API_KEY" ] && printf 'VirusTotal'; } || true)$([ -z "$ABUSEIPDB_API_KEY$VIRUSTOTAL_API_KEY" ] && printf 'off')
  Elastic objects     : API key correlate-runtime; role siem_investigator, user
                        svc-siem-investigator and its API key siem-investigator; data streams
                        $CORRELATION_INDEX and $INVESTIGATION_INDEX$([ -n "$KIBANA_URL" ] && printf '\n%s' "                        detection rules Endpoint Security (Elastic Defend) and External Alerts
                        (installed and enabled when needed)")
EOF
ask_again
[ "$NO_REVIEW" = 1 ] || confirm "Proceed?" y || die "Aborted. Nothing was changed."
use_defaults

# ---------------------------------------------------------------- packages
log "Installing Python dependencies"
if "$PY" -c 'import requests, dotenv' 2>/dev/null; then
  info "requests and python-dotenv are already installed."
elif command -v apt-get >/dev/null && sudo apt-get install -y -q python3-requests python3-dotenv >/dev/null; then
  info "installed python3-requests and python3-dotenv."
else
  warn "apt-get did not install the packages; trying pip for this account."
  "$PY" -m pip install --user -q requests python-dotenv \
    || "$PY" -m pip install --user -q --break-system-packages requests python-dotenv \
    || die "Could not install requests and python-dotenv."
fi

# ---------------------------------------------------------------- Elastic helper
# All Elasticsearch and Kibana calls go through this helper. Credentials reach
# it through the environment, never the command line.
WORK="$(mktemp -d)"; chmod 700 "$WORK"
TEMP_KEY_ID=""
cleanup() {
  if [ -n "$TEMP_KEY_ID" ]; then
    "$PY" "$WORK/admin.py" invalidate-key "$TEMP_KEY_ID" >/dev/null 2>&1 \
      || warn "Could not invalidate the temporary setup key $TEMP_KEY_ID. Invalidate it in Kibana > Stack Management > API keys."
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT

cat > "$WORK/admin.py" <<'PYEOF'
import json, os, secrets, sys, time
import requests, urllib3

ES = os.environ["I_ELASTIC_URL"].rstrip("/")
KB = os.environ.get("I_KIBANA_URL", "").rstrip("/")
SPACE = os.environ.get("I_KIBANA_SPACE", "")

def verify(ca, flag):
    if flag == "false":
        urllib3.disable_warnings()
        return False
    return ca or True

ES_VERIFY = verify(os.environ.get("I_ES_CA", ""), os.environ.get("I_ES_VERIFY", "true"))
KB_VERIFY = verify(os.environ.get("I_KIBANA_CA") or os.environ.get("I_ES_CA", ""),
                   os.environ.get("I_ES_VERIFY", "true"))
AUTH, HEADERS = (os.environ.get("I_SU_USER", ""), os.environ.get("I_SU_PASS", "")), {}

class Fail(Exception):
    pass

def call(method, url, verify_, ok=(200, 201), headers=None, **kw):
    h = dict(HEADERS, **(headers or {}))
    try:
        r = requests.request(method, url, auth=AUTH, headers=h, verify=verify_, timeout=60, **kw)
    except requests.exceptions.SSLError as e:
        raise Fail(f"TLS error talking to {url.split('/')[2]}: check the CA certificate ({e.__class__.__name__})")
    except requests.exceptions.ConnectionError:
        raise Fail(f"Cannot reach {url.split('/')[0]}//{url.split('/')[2]}")
    if r.status_code == 401:
        raise Fail(f"{url.split('/')[2]} rejected the credential (HTTP 401). Check the username "
                   "and password.")
    if r.status_code == 403:
        raise Fail(f"{method} /{url.split('/', 3)[-1]} was refused (HTTP 403): the credential lacks "
                   f"a privilege. {r.text[:300]}")
    if r.status_code not in ok:
        raise Fail(f"{method} /{url.split('/', 3)[-1]} failed ({r.status_code}): {r.text[:400]}")
    return r.json() if r.content and "json" in r.headers.get("content-type", "") else {}

def es(method, path, ok=(200, 201), **kw):
    return call(method, ES + path, ES_VERIFY, ok, **kw)

def kb(method, path, ok=(200, 201, 204), **kw):
    spaced = ("/api/saved_objects", "/api/detection_engine", "/internal/detection_engine")
    prefix = f"/s/{SPACE}" if SPACE and path.startswith(spaced) else ""
    headers = dict(kw.pop("headers", None) or {}, **{"kbn-xsrf": "true"})
    return call(method, KB + prefix + path, KB_VERIFY, ok, headers=headers, **kw)

def cmd_check():
    root = es("GET", "/")
    who = es("GET", "/_security/_authenticate")
    need = ["manage_security", "manage_api_key", "manage_index_templates", "read_ilm"]
    priv = es("POST", "/_security/user/_has_privileges", json={"cluster": need})
    missing = [p for p, has in priv.get("cluster", {}).items() if not has]
    print(f"Elasticsearch {root['version']['number']} ({root.get('cluster_name')}), "
          f"authenticated as {who.get('username')}")
    if missing:
        raise Fail("The superuser credential lacks cluster privileges: " + ", ".join(missing))
    if KB:
        status = kb("GET", "/api/status")
        print(f"Kibana {status.get('version', {}).get('number', '?')} reachable")

def cmd_features():
    try:
        ids = [f["id"] for f in kb("GET", "/api/features")]
    except Fail as e:
        print(f"securitySolutionCasesV3 siemV2 none # features not listed: {e}", file=sys.stderr)
        print("securitySolutionCasesV3 siemV2 none")
        return
    def newest(prefix):
        cands = [i for i in ids if i == prefix or (i.startswith(prefix + "V") and i[len(prefix) + 1:].isdigit())]
        return max(cands, key=lambda i: int(i[len(prefix) + 1:] or 0)) if cands else None
    cases, siem = newest("securitySolutionCases"), newest("siem")
    if not cases or not siem:
        raise Fail("Kibana lists no Security or Security Cases feature (is Kibana 8.x with Security?)")
    # Fleet is "fleetv2" in 8.x and 9.x ("fleet" is the Integrations feature)
    fleet = "fleetv2" if "fleetv2" in ids else "none"
    print(cases, siem, fleet)

def cmd_fleet_internal():
    """Defaults for INTERNAL_DOMAIN_SUFFIXES and INTERNAL_IP_RANGES from what
    the installer can see: the registrable domains of the enrolled hosts'
    full names and of the Elasticsearch and Kibana hosts, and the public
    addresses the agents report. Prints two lines: S <suffixes>, A <addresses>."""
    import ipaddress
    from urllib.parse import urlsplit
    names, ips = set(), set()
    for url in (ES, KB):
        if url:
            names.add((urlsplit(url).hostname or "").lower())
    if KB:
        try:
            page = 1
            while page <= 20:
                found = kb("GET", f"/api/fleet/agents?perPage=1000&page={page}")
                items = found.get("items") or found.get("list") or []
                for a in items:
                    host = (a.get("local_metadata") or {}).get("host") or {}
                    names.update(str(n).lower() for n in (host.get("hostname"), host.get("name")) if n)
                    ips.update(str(i).split("/")[0] for i in host.get("ip") or [])
                if len(items) < 1000:
                    break
                page += 1
        except Fail as e:
            print(f"Fleet not readable for defaults: {e}", file=sys.stderr)
    second = {"co", "com", "ac", "edu", "gov", "org", "net", "ne", "or", "go", "mil", "sch"}
    internal_tlds = {"local", "lan", "corp", "internal", "intranet", "home", "localdomain"}
    suffixes = set()
    for n in names:
        labels = [l for l in n.rstrip(".").split(".") if l]
        if len(labels) < 2 or labels[-1].isdigit():
            continue                     # a short host name or an IP address
        domain = labels[1:]              # drop the host label
        keep = 3 if len(domain) >= 3 and len(domain[-1]) == 2 and domain[-2] in second else 2
        domain = domain[-keep:]
        if len(domain) == 1 and domain[0] not in internal_tlds:
            continue                     # never suggest a public top-level domain
        suffixes.add(".".join(domain))
    public = set()
    for ip in ips:
        try:
            addr = ipaddress.ip_address(ip)
            if getattr(addr, "ipv4_mapped", None):
                addr = addr.ipv4_mapped
            if addr.is_global and not addr.is_multicast:
                public.add(str(addr))
        except ValueError:
            pass
    print("S " + ",".join(sorted(s for s in suffixes if s)))
    print("A " + ",".join(sorted(public)))

def cmd_es_role(name, path):
    es("PUT", f"/_security/role/{name}", json=json.load(open(path)))

def cmd_kibana_role(name, path):
    kb("PUT", f"/api/security/role/{name}", json=json.load(open(path)))

def cmd_service_key(user, role, full_name, key_name):
    """Set a fresh random password on the service user, invalidate its old
    API keys and grant a new one. The password is not kept."""
    password = secrets.token_urlsafe(32)
    es("PUT", f"/_security/user/{user}", json={"password": password, "roles": [role],
                                               "full_name": full_name})
    old = es("DELETE", "/_security/api_key", json={"username": user})
    n = len(old.get("invalidated_api_keys", []))
    key = es("POST", "/_security/api_key/grant", json={
        "grant_type": "password", "username": user, "password": password,
        "api_key": {"name": key_name}})
    print(key["encoded"])
    print(f"invalidated {n} old key(s)", file=sys.stderr)

def cmd_runtime_key(name, path):
    """Invalidate the keys of this name and create a new one with the role in
    `path`, as Section 5.2 does by hand."""
    old = es("DELETE", "/_security/api_key", json={"name": name})
    key = es("POST", "/_security/api_key", json={
        "name": name, "role_descriptors": {name.replace("-", "_"): json.load(open(path))},
        "metadata": {"managed_by": "siem-ai-install"}})
    print(key["encoded"])
    print(f"invalidated {len(old.get('invalidated_api_keys', []))} old key(s)", file=sys.stderr)

def cmd_setup_key(path):
    """The short-lived setup key of Section 5.1, for the scripts' --setup."""
    key = es("POST", "/_security/api_key", json={
        "name": f"siem-setup-{int(time.time())}", "expiration": "1h",
        "role_descriptors": {"siem_setup": json.load(open(path))}})
    print(key["id"], key["encoded"])

def cmd_invalidate_key(key_id):
    es("DELETE", "/_security/api_key", json={"ids": [key_id]})

def cmd_ds_exists(name):
    es("GET", f"/_data_stream/{name}")

def cmd_template_hash(name):
    """A fingerprint of the index template, to roll over only when it changed."""
    import hashlib
    try:
        t = es("GET", f"/_index_template/{name}")["index_templates"][0]["index_template"]
    except Fail:
        print("none")
        return
    print(hashlib.sha256(json.dumps(t.get("template", {}), sort_keys=True).encode()).hexdigest())

def cmd_rollover(name):
    r = es("POST", f"/{name}/_rollover")
    print(r.get("new_index", ""))

def cmd_import(path):
    with open(path, "rb") as fh:
        r = kb("POST", "/api/saved_objects/_import?overwrite=true",
               files={"file": (os.path.basename(path), fh, "application/ndjson")})
    if not r.get("success"):
        raise Fail("dashboard import reported errors: " + json.dumps(r.get("errors"))[:400])
    print(r.get("successCount", 0))

# The detection rules the pipeline relies on: Endpoint Security copies Elastic
# Defend alerts into the Security alerts index, and External Alerts copies
# the alerts of other security integrations there, so they can be closed
# and attached to cases. IDs are those of Elastic's prebuilt rules.
REQUIRED_RULES = [("9a1a2dae-0b5f-4c3d-8305-a268d404c306", "Endpoint Security (Elastic Defend)"),
                  ("eb079c62-4481-4d6e-9643-3ca499df7aaa", "External Alerts")]
API1 = {"elastic-api-version": "1"}

def rule_state(rule_id):
    r = kb("GET", f"/api/detection_engine/rules?rule_id={rule_id}", ok=(200, 404))
    if not r.get("id"):
        return None, "not installed"
    return r, "enabled" if r.get("enabled") else "disabled"

def cmd_rules(mode="status"):
    """status: print each required rule's state, one per line, as
    rule_id|name|state. enable: install the missing ones from Elastic's
    prebuilt rules and enable those that are off."""
    states = {rid: rule_state(rid) for rid, _ in REQUIRED_RULES}
    if mode == "enable":
        missing = [rid for rid, (_, st) in states.items() if st == "not installed"]
        if missing:
            try:
                versions = {}
                for rid, name in REQUIRED_RULES:
                    if rid not in missing:
                        continue
                    # The name filter matches substrings, one value at a time
                    review = kb("POST", "/internal/detection_engine/prebuilt_rules/installation/_review",
                                headers=API1, json={"page": 1, "per_page": 100, "filter": {
                                    "fields": {"name": {"include": {"values": [name]}}}}})
                    versions.update({r["rule_id"]: r["version"] for r in review.get("rules", [])
                                     if r["rule_id"] == rid})
                if versions:
                    kb("POST", "/internal/detection_engine/prebuilt_rules/installation/_perform",
                       headers=API1, json={"mode": "SPECIFIC_RULES", "rules": [
                           {"rule_id": rid, "version": v} for rid, v in versions.items()]})
            except Fail as e:
                print(f"could not install the prebuilt rules: {e}", file=sys.stderr)
            states = {rid: rule_state(rid) for rid, _ in REQUIRED_RULES}
        off = [r["id"] for r, st in states.values() if st == "disabled"]
        if off:
            kb("POST", "/api/detection_engine/rules/_bulk_action", json={"action": "enable", "ids": off})
            states = {rid: rule_state(rid) for rid, _ in REQUIRED_RULES}
    for rid, name in REQUIRED_RULES:
        print(f"{rid}|{name}|{states[rid][1]}")

def cmd_verify_runtime():
    """Check the new runtime keys with the scripts' own credentials."""
    global AUTH, HEADERS
    for label, var in (("correlation", "I_RT_CORR"), ("investigator", "I_RT_INV")):
        AUTH, HEADERS = None, {"Authorization": "ApiKey " + os.environ[var]}
        who = es("GET", "/_security/_authenticate")
        print(f"{label} key works (user {who.get('username')})")
    if KB:
        AUTH, HEADERS = None, {"Authorization": "ApiKey " + os.environ["I_RT_INV"]}
        prefix = f"/s/{SPACE}" if SPACE else ""
        call("GET", KB + prefix + "/api/cases/_find?perPage=1", KB_VERIFY,
             headers={"kbn-xsrf": "true"})
        print("investigator key can read Security cases")
        if os.environ.get("I_FLEET") == "true":
            for label, var in (("correlation", "I_RT_CORR"), ("investigator", "I_RT_INV")):
                AUTH, HEADERS = None, {"Authorization": "ApiKey " + os.environ[var]}
                try:
                    found = call("GET", KB + prefix + "/api/fleet/agents?perPage=1", KB_VERIFY,
                                 headers={"kbn-xsrf": "true"})
                    print(f"{label} key can read Fleet agents ({found.get('total', 0)} enrolled)")
                except Fail as e:
                    print(f"[!] {label} key cannot read Fleet agents, so host context will be "
                          f"missing: {e}")

if __name__ == "__main__":
    name, args = sys.argv[1].replace("-", "_"), sys.argv[2:]
    try:
        globals()["cmd_" + name](*args)
    except Fail as e:
        print(str(e), file=sys.stderr)
        sys.exit(1)
PYEOF

stage_cert() {   # stage_cert source name -> a copy this account can read, for the checks
  local src="$1" dst="$WORK/$2"
  [ -z "$src" ] && return
  # shellcheck disable=SC2024  # the copy belongs to this account on purpose
  if [ -r "$src" ]; then cat "$src" > "$dst"; else sudo cat "$src" > "$dst"; fi
  printf '%s' "$dst"
}
STAGED_ES_CA="$(stage_cert "$ES_CA_CERT" es_ca.crt)"
STAGED_KIBANA_CA="$(stage_cert "$KIBANA_CA_CERT" kibana_ca.crt)"
STAGED_LLM_CA="$(stage_cert "$LLM_CA_CERT" llm_ca.crt)"
export I_ELASTIC_URL="$ELASTIC_URL" I_ES_VERIFY="$ES_VERIFY_TLS" I_ES_CA="$STAGED_ES_CA"
export I_KIBANA_URL="$KIBANA_URL" I_KIBANA_CA="$STAGED_KIBANA_CA" I_KIBANA_SPACE="$KIBANA_SPACE"
export I_SU_USER="$ELASTIC_SUPERUSER" I_SU_PASS="$ELASTIC_SUPERUSER_PASSWORD"
admin() { "$PY" "$WORK/admin.py" "$@"; }
# The scripts run without the superuser credential in their environment
script_env() { env -u I_SU_USER -u I_SU_PASS "$@"; }

log "Checking the connection and the superuser credential"
admin check | sed 's/^/    /' || die "Fix the connection or credential above, then run the installer again."

# ---------------------------------------------------------------- internal ranges for reputation lookups
INTERNAL_IP_RANGES="${INTERNAL_IP_RANGES:-}"; INTERNAL_DOMAIN_SUFFIXES="${INTERNAL_DOMAIN_SUFFIXES:-}"
if [ -z "$ABUSEIPDB_API_KEY$VIRUSTOTAL_API_KEY" ]; then
  # No lookups: keep any earlier values without asking
  INTERNAL_IP_RANGES="${INTERNAL_IP_RANGES:-${OLD[INTERNAL_IP_RANGES]:-}}"
  INTERNAL_DOMAIN_SUFFIXES="${INTERNAL_DOMAIN_SUFFIXES:-${OLD[INTERNAL_DOMAIN_SUFFIXES]:-}}"
else
  log "Your organization's own addresses and domains"
  DEF_SUFFIXES=""; DEF_ADDRESSES=""
  while read -r tag value; do
    case "$tag" in S) DEF_SUFFIXES="$value" ;; A) DEF_ADDRESSES="$value" ;; esac
  done < <(admin fleet-internal 2>/dev/null || true)
  explain "INTERNAL_IP_RANGES: public addresses your organization owns, which must never be
sent to a reputation service, as IP addresses or CIDR ranges separated by commas.
Private, loopback, link-local and similar addresses are always kept back. The
suggestion lists the public addresses your Fleet agents report; add your
organization's registered ranges. Type none for no extra ranges."
  ask INTERNAL_IP_RANGES "INTERNAL_IP_RANGES" "$DEF_ADDRESSES" v_cidrs
  [ "$INTERNAL_IP_RANGES" = none ] && INTERNAL_IP_RANGES=""
  if [ -n "$VIRUSTOTAL_API_KEY" ]; then
    explain "INTERNAL_DOMAIN_SUFFIXES: your organization's domains, separated by commas. A name
ending in one of them is never sent to VirusTotal, so internal names such as
intranet.corp.example.edu stay in the network. The suggestion is taken from the
full names of your enrolled hosts and of the Elasticsearch and Kibana servers. Add
internal-only suffixes such as corp, local or lan, and any other domain you own."
    ask INTERNAL_DOMAIN_SUFFIXES "INTERNAL_DOMAIN_SUFFIXES" "$DEF_SUFFIXES" v_suffixes
    [ "$INTERNAL_DOMAIN_SUFFIXES" = none ] && INTERNAL_DOMAIN_SUFFIXES=""
    if [ -z "$INTERNAL_DOMAIN_SUFFIXES" ]; then
      warn "INTERNAL_DOMAIN_SUFFIXES is empty. Only the domains of enrolled hosts' full names are
    kept back automatically; other internal names can be sent to VirusTotal."
    fi
  fi
fi

# ---------------------------------------------------------------- files
log "Installing the scripts in $INSTALL_DIR"
if [ ! -d "$INSTALL_DIR" ]; then
  sudo mkdir -p "$INSTALL_DIR"
  sudo chown "$RUN_USER:$RUN_GROUP" "$INSTALL_DIR"
fi
[ -w "$INSTALL_DIR" ] || sudo chown "$RUN_USER:$RUN_GROUP" "$INSTALL_DIR"
chmod 750 "$INSTALL_DIR"
STAMP="$(date +%Y%m%d-%H%M%S)"
if [ "$REINSTALL" = 1 ]; then
  BACKUP="$INSTALL_DIR/backup-$STAMP"; mkdir -p "$BACKUP"; chmod 700 "$BACKUP"
  for f in "${FILES[@]}" "$DASHBOARD" .env; do
    [ -f "$INSTALL_DIR/$f" ] && cp -p "$INSTALL_DIR/$f" "$BACKUP/"
  done
  info "previous scripts and .env saved in $BACKUP"
  if [ "$RESET_STATE" = 1 ]; then
    for f in .correlate_state.json .investigate_state.json .investigate_queue.db .investigate_queue.db-wal \
             .investigate_queue.db-shm .investigate_queue.json MEMORY.md .known_users.json; do
      [ -f "$INSTALL_DIR/$f" ] && mv "$INSTALL_DIR/$f" "$BACKUP/"
    done
    [ -d "$INSTALL_DIR/memory" ] && mv "$INSTALL_DIR/memory" "$BACKUP/"
    info "checkpoints and memory moved to $BACKUP"
  fi
fi
for f in "${FILES[@]}" "$DASHBOARD"; do
  [ "$HERE/$f" -ef "$INSTALL_DIR/$f" ] || install -m 640 "$HERE/$f" "$INSTALL_DIR/$f"
done
mkdir -p "$INSTALL_DIR/certs"; chmod 750 "$INSTALL_DIR/certs"
copy_cert() {   # copy_cert staged-copy target-name -> prints the installed path
  local staged="$1" dst="$INSTALL_DIR/certs/$2"
  [ -z "$staged" ] && return
  install -m 640 "$staged" "$dst"
  printf '%s' "$dst"
}
ES_CA_CERT="$(copy_cert "$STAGED_ES_CA" es_ca.crt)"
KIBANA_CA_CERT="$(copy_cert "$STAGED_KIBANA_CA" kibana_ca.crt)"
LLM_CA_CERT="$(copy_cert "$STAGED_LLM_CA" llm_ca.crt)"
[ -n "$ES_CA_CERT" ] && info "CA certificate: $ES_CA_CERT"

# ---------------------------------------------------------------- roles, users, keys
log "Creating the runtime API keys and the investigator role"
CASES_FEATURE=""; SIEM_FEATURE=""; FLEET_FEATURE=none
if [ -n "$KIBANA_URL" ]; then
  read -r CASES_FEATURE SIEM_FEATURE FLEET_FEATURE < <(admin features) || die "Could not read the Kibana features."
  FLEET_FEATURE="${FLEET_FEATURE:-none}"
fi
FLEET_PRIVS=""; FLEET_APP=""
if [ "$FLEET_HOST_CONTEXT" = true ] && [ "$FLEET_FEATURE" = none ]; then
  FLEET_HOST_CONTEXT=false
  info "Kibana has no Fleet feature, so FLEET_HOST_CONTEXT is set to false"
elif [ "$FLEET_HOST_CONTEXT" = true ]; then
  # Fleet "read": read-only for all of Fleet, on every license. (Paid
  # licenses also offer narrower sub-feature privileges; their names are not
  # stable across Kibana versions, so they are not used.)
  FLEET_PRIVS='["read"]'; FLEET_APP='"feature_'"$FLEET_FEATURE"'.read"'
fi
cat > "$WORK/corr_role.json" <<EOF
{
  "cluster": [],
  "indices": [
    {"names": ["logs-*"], "privileges": ["read", "view_index_metadata"]},
    {"names": [".alerts-security.alerts-*", ".internal.alerts-security.alerts-*"],
     "privileges": ["read", "view_index_metadata", "write"]},
    {"names": ["$CORRELATION_INDEX*"], "privileges": ["create_doc", "auto_configure"]}
  ]$([ -n "$FLEET_APP" ] && printf ',\n  "applications": [{"application": "kibana-.kibana", "privileges": [%s], "resources": ["*"]}]' "$FLEET_APP")
}
EOF
CORR_KEY="$(admin runtime-key correlate-runtime "$WORK/corr_role.json" 2>"$WORK/err")" \
  || die "Could not create the correlation key: $(cat "$WORK/err")"
info "API key correlate-runtime ($(cat "$WORK/err"))"

INV_INDICES='"logs-endpoint.alerts-*", "logs-endpoint.events.*", "logs-system.security-*", "logs-system.auth-*", "'"$CORRELATION_INDEX"'*"'
INV_ES_PART='"cluster": [],
    "indices": [
      {"names": ['"$INV_INDICES"'], "privileges": ["read", "view_index_metadata"]},
      {"names": [".alerts-security.alerts-*", ".internal.alerts-security.alerts-*"],
       "privileges": ["read", "view_index_metadata", "write"]},
      {"names": ["'"$INVESTIGATION_INDEX"'*"],
       "privileges": ["read", "create_doc", "auto_configure", "view_index_metadata"]}
    ]'
if [ -n "$KIBANA_URL" ]; then
  SPACES='["*"]'; [ -n "$KIBANA_SPACE" ] && SPACES="[\"$KIBANA_SPACE\"]"
  # Fleet privileges apply to all spaces. Kibana takes one entry per space set,
  # so they join the main entry when that already covers every space.
  FLEET_SAME=""; FLEET_ENTRY=""
  if [ -n "$FLEET_PRIVS" ] && [ -z "$KIBANA_SPACE" ]; then
    FLEET_SAME=", \"$FLEET_FEATURE\": $FLEET_PRIVS"
  elif [ -n "$FLEET_PRIVS" ]; then
    FLEET_ENTRY=$(printf ',\n    {"base": [], "feature": {"%s": %s}, "spaces": ["*"]}' "$FLEET_FEATURE" "$FLEET_PRIVS")
  fi
  cat > "$WORK/inv_role.json" <<EOF
{
  "elasticsearch": {
    $INV_ES_PART
  },
  "kibana": [
    {"base": [], "feature": {"$CASES_FEATURE": ["all"], "$SIEM_FEATURE": ["read"]$FLEET_SAME},
     "spaces": $SPACES}$FLEET_ENTRY
  ],
  "metadata": {"managed_by": "siem-ai-install"}
}
EOF
  admin kibana-role siem_investigator "$WORK/inv_role.json" || die "Could not create the siem_investigator role in Kibana."
  info "role siem_investigator (Kibana features $CASES_FEATURE, $SIEM_FEATURE$([ -n "$FLEET_PRIVS" ] && printf ', %s %s' "$FLEET_FEATURE" "$FLEET_PRIVS"))"
else
  printf '{\n  %s,\n  "metadata": {"managed_by": "siem-ai-install"}\n}\n' "$INV_ES_PART" > "$WORK/inv_role.json"
  admin es-role siem_investigator "$WORK/inv_role.json" || die "Could not create the siem_investigator role."
  info "role siem_investigator (no Kibana: cases disabled)"
fi
INV_KEY="$(admin service-key svc-siem-investigator siem_investigator "SIEM AI investigator" siem-investigator 2>"$WORK/err")" \
  || die "Could not create the investigator service user or key: $(cat "$WORK/err")"
info "user svc-siem-investigator, key siem-investigator ($(cat "$WORK/err"))"

# ---------------------------------------------------------------- .env
log "Writing $INSTALL_DIR/.env"
ENV_FILE="$INSTALL_DIR/.env"
MANAGED=(ELASTIC_URL ELASTIC_API_KEY INVESTIGATE_API_KEY ES_VERIFY_TLS ES_CA_CERT
  KIBANA_URL KIBANA_CA_CERT KIBANA_SPACE MAX_DOCS LOOKBACK_HOURS LLM_BACKEND
  LLM_URL LLM_API_KEY LLM_MODEL LLM_MAX_TOKENS MEMORY_CONTEXT_DAYS MAX_INVESTIGATIONS_PER_HOUR MAX_INVESTIGATIONS_PER_RUN
  CLOSE_MIN_CONFIDENCE CASE_MIN_VERDICT CORRELATION_INDEX INVESTIGATION_INDEX
  LLM_CA_CERT OLLAMA_NUM_CTX FLEET_HOST_CONTEXT ABUSEIPDB_API_KEY VIRUSTOTAL_API_KEY
  INTERNAL_IP_RANGES INTERNAL_DOMAIN_SUFFIXES STANDING_NOTES_FILE INTEGRATION_IGNORE_RULES)
umask_saved="$(umask)"; umask 077
{
  echo "# Written by install.sh on $(date -u +%Y-%m-%dT%H:%M:%SZ). Every setting is described in the setup guide."
  echo "# Elasticsearch and Kibana"
  echo "ELASTIC_URL=$ELASTIC_URL"
  echo "ES_VERIFY_TLS=$ES_VERIFY_TLS"
  [ -n "$ES_CA_CERT" ] && echo "ES_CA_CERT=$ES_CA_CERT"
  echo "ELASTIC_API_KEY=$CORR_KEY"
  echo "INVESTIGATE_API_KEY=$INV_KEY"
  [ -n "$KIBANA_URL" ] && echo "KIBANA_URL=$KIBANA_URL"
  [ -n "$KIBANA_CA_CERT" ] && echo "KIBANA_CA_CERT=$KIBANA_CA_CERT"
  [ -n "$KIBANA_SPACE" ] && echo "KIBANA_SPACE=$KIBANA_SPACE"
  echo
  echo "# Correlation"
  echo "MAX_DOCS=$MAX_DOCS"
  echo "LOOKBACK_HOURS=$LOOKBACK_HOURS"
  # Single quotes keep spaces, wildcards and any # in names literal for python-dotenv
  if [ -n "$INTEGRATION_IGNORE_RULES" ]; then echo "INTEGRATION_IGNORE_RULES='$INTEGRATION_IGNORE_RULES'"; fi
  echo
  echo "# Model backend"
  echo "LLM_BACKEND=$LLM_BACKEND"
  [ -n "$LLM_URL" ] && echo "LLM_URL=$LLM_URL"
  [ -n "$LLM_CA_CERT" ] && echo "LLM_CA_CERT=$LLM_CA_CERT"
  [ -n "$OLLAMA_NUM_CTX" ] && echo "OLLAMA_NUM_CTX=$OLLAMA_NUM_CTX"
  [ -n "$LLM_API_KEY" ] && echo "LLM_API_KEY=$LLM_API_KEY"
  echo "LLM_MODEL=$LLM_MODEL"
  echo "LLM_MAX_TOKENS=$LLM_MAX_TOKENS"
  echo
  echo "# Memory, investigation and cases"
  echo "MEMORY_CONTEXT_DAYS=$MEMORY_CONTEXT_DAYS"
  echo "MAX_INVESTIGATIONS_PER_HOUR=$MAX_INVESTIGATIONS_PER_HOUR"
  echo "CLOSE_MIN_CONFIDENCE=$CLOSE_MIN_CONFIDENCE"
  echo "CASE_MIN_VERDICT=$CASE_MIN_VERDICT"
  [ "$CORRELATION_INDEX" = siem-host-correlations ] || echo "CORRELATION_INDEX=$CORRELATION_INDEX"
  [ "$INVESTIGATION_INDEX" = siem-host-investigations ] || echo "INVESTIGATION_INDEX=$INVESTIGATION_INDEX"
  echo
  echo "# Host context and threat intelligence"
  echo "FLEET_HOST_CONTEXT=$FLEET_HOST_CONTEXT"
  if [ -n "$ABUSEIPDB_API_KEY" ]; then echo "ABUSEIPDB_API_KEY=$ABUSEIPDB_API_KEY"; fi
  if [ -n "$VIRUSTOTAL_API_KEY" ]; then echo "VIRUSTOTAL_API_KEY=$VIRUSTOTAL_API_KEY"; fi
  if [ -n "$INTERNAL_IP_RANGES" ]; then echo "INTERNAL_IP_RANGES=$INTERNAL_IP_RANGES"; fi
  if [ -n "$INTERNAL_DOMAIN_SUFFIXES" ]; then echo "INTERNAL_DOMAIN_SUFFIXES=$INTERNAL_DOMAIN_SUFFIXES"; fi
  # Written by the SIEM AI Assistant, read by the scripts; kept only when not the default
  NOTES_FILE="${STANDING_NOTES_FILE:-${OLD[STANDING_NOTES_FILE]:-}}"
  if [ -n "$NOTES_FILE" ] && [ "$NOTES_FILE" != "$INSTALL_DIR/.standing_notes.json" ]; then
    echo "STANDING_NOTES_FILE=$NOTES_FILE"
  fi
  kept=0
  for k in "${!OLD[@]}"; do
    skip=0; for m in "${MANAGED[@]}"; do [ "$k" = "$m" ] && skip=1; done
    [ "$skip" = 1 ] && continue
    [ "$kept" = 0 ] && { echo; echo "# Kept from the previous .env"; kept=1; }
    echo "$k=${OLD[$k]}"
  done
} > "$ENV_FILE.new"
umask "$umask_saved"
mv "$ENV_FILE.new" "$ENV_FILE"; chmod 600 "$ENV_FILE"
info "mode 600, readable by $RUN_USER only"

# ---------------------------------------------------------------- data streams
log "Creating the data streams"
cat > "$WORK/setup_role.json" <<EOF
{
  "cluster": ["manage_index_templates", "read_ilm"],
  "indices": [
    {"names": ["$CORRELATION_INDEX*", "$INVESTIGATION_INDEX*"],
     "privileges": ["create_index", "view_index_metadata"]}
  ]
}
EOF
read -r TEMP_KEY_ID SETUP_KEY < <(admin setup-key "$WORK/setup_role.json") \
  || die "Could not create the temporary setup key."
EXISTED=(); declare -A BEFORE=()
for ds in "$CORRELATION_INDEX" "$INVESTIGATION_INDEX"; do
  admin ds-exists "$ds" >/dev/null 2>&1 && EXISTED+=("$ds")
  BEFORE[$ds]="$(admin template-hash "$ds")"
done
( cd "$INSTALL_DIR" \
  && script_env ELASTIC_API_KEY="$SETUP_KEY" "$PY" correlate.py --setup \
  && script_env ELASTIC_API_KEY="$SETUP_KEY" INVESTIGATE_API_KEY="$SETUP_KEY" "$PY" investigate.py --setup
) 2>&1 | sed -E 's/^[0-9-]+ [0-9:,]+ (INFO|WARNING) /    /' \
  || die "Data stream setup failed."
for ds in "${EXISTED[@]}"; do
  # Template changes apply only from the next backing index
  if [ "$(admin template-hash "$ds")" = "${BEFORE[$ds]}" ]; then
    info "$ds: template unchanged, no rollover needed"
    continue
  fi
  new="$(admin rollover "$ds")" && info "rolled over $ds to $new so the new mappings apply" \
    || warn "Could not roll over $ds. Run POST $ds/_rollover in Dev Tools."
done
if [ -n "$TEMP_KEY_ID" ]; then
  admin invalidate-key "$TEMP_KEY_ID" && TEMP_KEY_ID=""
fi

# ---------------------------------------------------------------- dashboard
if [ -n "$KIBANA_URL" ]; then
  log "Importing the SIEM AI Investigator dashboard"
  n="$(admin import "$INSTALL_DIR/$DASHBOARD")" && info "$n saved objects imported (existing ones replaced)" \
    || warn "Dashboard import failed. Import $INSTALL_DIR/$DASHBOARD in Kibana > Stack Management > Saved Objects."
fi

# ---------------------------------------------------------------- detection rules
if [ -n "$KIBANA_URL" ]; then
  log "Checking the required detection rules"
  explain "The pipeline relies on two of Elastic's prebuilt detection rules. Endpoint
Security (Elastic Defend) copies Elastic Defend alerts into the Security alerts
index, and External Alerts does the same for the other security integrations.
Without them, those alerts cannot be closed by a verdict or attached to cases."
  if RULES="$(admin rules status 2>"$WORK/err")"; then
    while IFS='|' read -r _ name state; do info "$name: $state"; done <<< "$RULES"
    if grep -qv '|enabled$' <<< "$RULES"; then
      if [ "${ENABLE_RULES:-true}" != false ] && confirm "Install and enable the rules that are missing or off?" y; then
        if RULES="$(admin rules enable 2>"$WORK/err")"; then
          while IFS='|' read -r _ name state; do info "$name: $state"; done <<< "$RULES"
        fi
        if [ -s "$WORK/err" ]; then warn "$(cat "$WORK/err")"; fi
        if grep -qv '|enabled$' <<< "$RULES"; then
          warn "Enable the rules above in Kibana > Security > Rules. If they are not installed, use Add Elastic rules there first."
        fi
      else
        warn "The rules above are not enabled. Enable them in Kibana > Security > Rules."
      fi
    fi
  else
    warn "Could not read the detection rules: $(cat "$WORK/err"). Check in Kibana > Security > Rules that Endpoint Security (Elastic Defend) and External Alerts are enabled."
  fi
else
  warn "No Kibana: check that the Endpoint Security (Elastic Defend) and External Alerts rules are enabled."
fi

# ---------------------------------------------------------------- logs
log "Setting up the log files"
sudo touch /var/log/correlate.log /var/log/investigate.log
sudo chown "$RUN_USER:$RUN_GROUP" /var/log/correlate.log /var/log/investigate.log
sudo tee /etc/logrotate.d/correlate >/dev/null <<EOF
/var/log/correlate.log /var/log/investigate.log {
    weekly
    rotate 8
    compress
    missingok
    notifempty
    create 0640 $RUN_USER $RUN_GROUP
}
EOF
info "/var/log/correlate.log, /var/log/investigate.log, /etc/logrotate.d/correlate"

# ---------------------------------------------------------------- verification
log "Verifying the runtime keys"
I_RT_CORR="$CORR_KEY" I_RT_INV="$INV_KEY" I_FLEET="$FLEET_HOST_CONTEXT" admin verify-runtime | sed 's/^/    /' \
  || warn "A runtime key check failed; see the message above."
if [ "$LLM_BACKEND" = ollama ]; then
  if "$PY" - "$LLM_URL" "$LLM_MODEL" "$LLM_CA_CERT" "$OLLAMA_NUM_CTX" <<'PYEOF'
import sys, requests
url, model, ca, num_ctx = sys.argv[1].rstrip("/"), sys.argv[2], sys.argv[3], sys.argv[4]
try:
    names = [m["name"] for m in requests.get(url + "/api/tags", timeout=10,
                                             verify=ca or True).json().get("models", [])]
except Exception as exc:
    print(f"    Ollama at {url} did not answer: {exc}"); sys.exit(1)
if model not in names and model + ":latest" not in names:
    print(f"    Ollama is running, but {model} is not pulled. Run: ollama pull {model}"); sys.exit(1)
print(f"    Ollama at {url} has {model}")
try:
    info = requests.post(url + "/api/show", json={"model": model}, timeout=10,
                         verify=ca or True).json().get("model_info", {})
    limit = next((v for k, v in info.items() if k.endswith(".context_length")), None)
except Exception:
    limit = None
if limit and num_ctx and int(num_ctx) > int(limit):
    print(f"    [!] OLLAMA_NUM_CTX={num_ctx} is above the {limit} tokens {model} supports. "
          f"Set OLLAMA_NUM_CTX to {limit} or less in .env.")
elif limit:
    print(f"    {model} supports up to {limit} tokens of context (OLLAMA_NUM_CTX={num_ctx})")
PYEOF
  then :; else warn "Fix the model backend before the first run."; fi
fi

log "Checking the model ($LLM_BACKEND, $LLM_MODEL)"
MODEL_OK=1
# shellcheck disable=SC2016  # the Python code is single-quoted on purpose
if ( cd "$INSTALL_DIR" && script_env "$PY" -c '
import sys, siem_common as S
problem = S.model_check(tools=True)
print("    " + (problem or "the model answered and supports tool calling"))
sys.exit(1 if problem else 0)' ); then :; else
  MODEL_OK=0
  warn "The model check failed. Correct LLM_BACKEND, LLM_MODEL, LLM_API_KEY, LLM_URL or LLM_MAX_TOKENS in $INSTALL_DIR/.env,
    or run the installer again. Until then each run stops at the same check without using up
    any alerts, so nothing is lost."
fi

# ---------------------------------------------------------------- first run, cron
# Triage hourly; investigation on its own, every 5 minutes, so an urgent report
# does not wait for triage of the other hosts (a run in progress is left alone)
CRON_LINE="0 * * * * $PY $INSTALL_DIR/correlate.py >> /var/log/correlate.log 2>&1
*/5 * * * * $PY $INSTALL_DIR/investigate.py >> /var/log/investigate.log 2>&1"
if [ "$MODEL_OK" = 0 ]; then
  info "Skipping the first correlation run until the model check passes."
elif [ "$DO_TEST" = 1 ] || { [ -z "$DO_TEST" ] && confirm "Run a first correlation now, to check the data?" y; }; then
  log "Running correlate.py -v (Ctrl+C stops it; the checkpoint only advances when it finishes)"
  ( cd "$INSTALL_DIR" && script_env "$PY" correlate.py -v ) || warn "The first run reported an error; see above."
fi
if command -v crontab >/dev/null; then
  CRON_DEFAULT=y; CRON_Q="Schedule triage (hourly) and investigation (every 5 minutes) in $RUN_USER's crontab?"
  [ "$MODEL_OK" = 0 ] && { CRON_DEFAULT=n; CRON_Q="The model check failed. Schedule the jobs anyway?"; }
  if [ "$DO_CRON" = 1 ] || { [ -z "$DO_CRON" ] && confirm "$CRON_Q" "$CRON_DEFAULT"; }; then
    { crontab -l 2>/dev/null | grep -v -F -e "$INSTALL_DIR/correlate.py" -e "$INSTALL_DIR/investigate.py" || true
      echo "$CRON_LINE"; } | crontab -
    info "scheduled (any previous entry for these scripts was replaced):"
    printf '%s\n' "$CRON_LINE" | sed 's/^/    /'
  else
    info "Not scheduled. To schedule later, add these lines with crontab -e:"
    printf '%s\n' "$CRON_LINE" | sed 's/^/    /'
  fi
fi

echo
log "Installation complete"
cat <<EOF
  Settings      : $ENV_FILE (changes take effect at the next run)
  Run by hand   : cd $INSTALL_DIR && $PY correlate.py -v && $PY investigate.py -v
  Logs          : /var/log/correlate.log, /var/log/investigate.log
  Dashboard     : $([ -n "$KIBANA_URL" ] && echo "$KIBANA_URL/app/dashboards (SIEM AI Investigator)" || echo "not imported (no Kibana URL)")
  Reinstall     : run ./install.sh again; it keeps these settings as defaults
EOF
