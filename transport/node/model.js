// Model backends with tool calling for the Linux and macOS node loop.
//
// A port of the SIEM AI investigator's adapters (siem-investigator/
// siem_common.py), matching the Windows port (transport/windows/
// model.psm1): one request per step (system prompt + user prompt + tool
// declarations), the same backends and setting names (LLM_BACKEND, LLM_URL,
// LLM_MODEL, LLM_API_KEY, LLM_CA_CERT, LLM_TIMEOUT, LLM_MAX_TOKENS,
// OLLAMA_NUM_CTX), and recovery of tool calls written into the reply text.

import fs from 'node:fs';
import path from 'node:path';
import http from 'node:http';
import https from 'node:https';

const BACKENDS = {
  // backend: [default URL, needs an API key, default model, API dialect]
  // The 'openai-compat' dialect posts to {LLM_URL}/chat/completions with a
  // Bearer key and max_tokens — the wire format every cloud below accepts.
  // Cloud providers have no safe default model: set LLM_MODEL. Override LLM_URL
  // for a region or a China/global endpoint (Qwen, Moonshot), or for Bedrock.
  ollama: ['http://localhost:11434', false, 'gemma4:31b', 'ollama'],
  litellm: ['', true, '', 'litellm'],
  anthropic: ['https://api.anthropic.com', true, '', 'anthropic'],
  openai: ['https://api.openai.com/v1', true, '', 'openai'],
  gemini: ['https://generativelanguage.googleapis.com/v1beta', true, '', 'gemini'],
  // OpenAI-compatible clouds.
  xai: ['https://api.x.ai/v1', true, '', 'openai-compat'],
  grok: ['https://api.x.ai/v1', true, '', 'openai-compat'],          // alias of xai
  deepseek: ['https://api.deepseek.com/v1', true, '', 'openai-compat'],
  moonshot: ['https://api.moonshot.ai/v1', true, '', 'openai-compat'],
  kimi: ['https://api.moonshot.ai/v1', true, '', 'openai-compat'],   // alias of moonshot
  mistral: ['https://api.mistral.ai/v1', true, '', 'openai-compat'],
  qwen: ['https://dashscope-intl.aliyuncs.com/compatible-mode/v1', true, '', 'openai-compat'],
  groq: ['https://api.groq.com/openai/v1', true, '', 'openai-compat'],
  openrouter: ['https://openrouter.ai/api/v1', true, '', 'openai-compat'],
  together: ['https://api.together.xyz/v1', true, '', 'openai-compat'],
  fireworks: ['https://api.fireworks.ai/inference/v1', true, '', 'openai-compat'],
  // Amazon Bedrock's OpenAI-compatible endpoint (Bedrock API key as Bearer),
  // for Amazon Ergo and the other Bedrock models. Region-scoped, so LLM_URL is
  // required, e.g. https://bedrock-runtime.us-east-1.amazonaws.com/openai/v1.
  // Ergo is served only through cross-Region inference profiles: set
  // LLM_MODEL to us.amazon.ergo-1.0 or global.amazon.ergo-1.0.
  bedrock: ['', true, '', 'openai-compat'],
  // The orchestrator's model relay (v0.4): model calls go to the poll
  // server's /model route over the node's mutual-TLS channel, and the
  // orchestrator holds the provider key. LLM_URL defaults to POLL_URL with
  // /model in place of /poll; LLM_MODEL is only a label here.
  fleet: ['', false, 'orchestrator', 'fleet'],
};

// Set once an OpenAI-compatible provider has rejected a forced tool call, so
// later steps do not spend a failing request on it.
let forcedChoiceRejected = false;

// The investigator's rule: https:// unless the endpoint is this machine.
export function assertUrl(name, url, what = 'data') {
  let u;
  try { u = new URL(url); } catch { throw new Error(`${name} must be a full http:// or https:// URL, got '${url}'`); }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') throw new Error(`${name} must be a full http:// or https:// URL, got '${url}'`);
  if (u.protocol === 'https:') return;
  const h = u.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (h === 'localhost' || h.endsWith('.localhost') || h === '::1' || /^127\./.test(h)) return;
  throw new Error(`${name} uses plain HTTP to ${h}, which would send ${what} unencrypted. Use https:// (plain HTTP is allowed only for this machine).`);
}

// settings(cfg, readSecret) -> resolved, checked model settings.
// opts.tlsDir: the node's certificate folder (node.key, node.crt, ca.crt), for
// the fleet backend.
export function modelSettings(cfg, readSecret, opts = {}) {
  const backend = String(cfg.LLM_BACKEND || 'ollama').trim().toLowerCase();
  if (!BACKENDS[backend]) throw new Error(`Unknown LLM_BACKEND '${backend}': use ${Object.keys(BACKENDS).sort().join(', ')}`);
  const [defUrl, needsKey, defModel, api] = BACKENDS[backend];
  let url = (String(cfg.LLM_URL || '').trim() || defUrl).replace(/\/+$/, '');
  if (api === 'fleet' && !url) url = String(cfg.POLL_URL || '').trim().replace(/\/poll\/?$/, '/model');
  const model = String(cfg.LLM_MODEL || '').trim() || defModel;
  const key = api === 'fleet' ? null : readSecret('llm-api.key');
  const missing = [];
  if (!url) missing.push(api === 'fleet' ? 'POLL_URL (https://<orchestrator>:8773/poll)' : 'LLM_URL');
  if (needsKey && !key) missing.push('LLM_API_KEY (secrets/llm-api.key)');
  if (!model) missing.push('LLM_MODEL');
  if (missing.length) throw new Error(`LLM_BACKEND=${backend} but these settings are missing: ${missing.join(', ')}`);
  assertUrl('LLM_URL', url, 'prompts (host names, users, command lines) and the API key');
  let timeout = Number(cfg.LLM_TIMEOUT) || 0;
  if (timeout <= 0) timeout = backend === 'ollama' ? 900 : 300;
  const ca = String(cfg.LLM_CA_CERT || '').trim();
  if (ca && !fs.existsSync(ca)) throw new Error(`LLM_CA_CERT file not found: ${ca}`);
  // Prompt caching (LLM_PROMPT_CACHE): auto marks the stable start of each
  // prompt for Claude models through the anthropic or litellm backends; on
  // always; off never. Same rule as the SIEM AI investigator.
  const pc = String(cfg.LLM_PROMPT_CACHE || 'auto').trim().toLowerCase();
  const cache = /^(1|on|true|yes)$/.test(pc) ? true : /^(0|off|false|no)$/.test(pc) ? false
    : (api === 'anthropic' || api === 'litellm') && /claude|anthropic/i.test(model);
  const S = { backend, api, url, model, key, timeout, ca, max_tokens: Number(cfg.LLM_MAX_TOKENS) || 16000,
              num_ctx: Number(cfg.OLLAMA_NUM_CTX) || 0, cache };
  if (api === 'fleet') {
    // The orchestrator's certificate chains to the fleet CA; the node proves
    // itself with its enrolled certificate, as when it polls.
    const dir = opts.tlsDir || '/etc/agentic-fleet/mcp-tls';
    Object.assign(S, { ca: path.join(dir, 'ca.crt'), clientKey: path.join(dir, 'node.key'),
                       clientCert: path.join(dir, 'node.crt'), cache: false });
    if (!/\/model$/.test(url)) throw new Error('LLM_BACKEND=fleet needs POLL_URL (https://<orchestrator>:8773/poll) or LLM_URL ending in /model');
  }
  return S;
}

// A prompt given as a string or as a list of parts (stable first) as text,
// or as text blocks whose stable parts carry a cache mark.
export const promptText = (p) => (Array.isArray(p) ? p.join('') : String(p));
export function promptContent(p, cache) {
  if (!cache || !Array.isArray(p)) return promptText(p);
  const parts = p.filter(Boolean);
  return parts.map((text, i) => (i < parts.length - 1
    ? { type: 'text', text, cache_control: { type: 'ephemeral' } } : { type: 'text', text }));
}
const systemContent = (s, cache) => (cache ? [{ type: 'text', text: s, cache_control: { type: 'ephemeral' } }] : s);
export function cacheTokens(u = {}) {
  const d = u.prompt_tokens_details || {};
  return [Number(u.cache_read_input_tokens || d.cached_tokens || 0), Number(u.cache_creation_input_tokens || d.cache_write_tokens || 0)];
}

const SCHEMA_KEYS = new Set(['type', 'description', 'properties', 'required', 'enum', 'items']);
export function cleanSchema(s) {
  if (!s || typeof s !== 'object' || Array.isArray(s)) return s;
  const out = {};
  for (const [k, v] of Object.entries(s)) {
    if (!SCHEMA_KEYS.has(k)) continue;
    if (k === 'properties') out[k] = Object.fromEntries(Object.entries(v).map(([n, x]) => [n, cleanSchema(x)]));
    else if (k === 'items') out[k] = cleanSchema(v);
    else if (k === 'required' && (!Array.isArray(v) || !v.length)) continue;
    else out[k] = v;
  }
  return out;
}

function toArgs(raw) {
  if (raw == null) return {};
  if (typeof raw === 'string') {
    if (!raw.trim()) return {};
    try { const v = JSON.parse(raw); return v && typeof v === 'object' && !Array.isArray(v) ? v : { _invalid: raw }; }
    catch { return { _invalid: raw }; }
  }
  return typeof raw === 'object' && !Array.isArray(raw) ? raw : { _invalid: String(raw) };
}

// Some models and proxies prefix tool names (functions.x, default_api:x) or
// change their case.
export function matchName(name, known) {
  if (known.includes(name)) return name;
  const bare = String(name).split(/[.:/]/).pop().trim().toLowerCase();
  return known.find(k => k.toLowerCase() === bare) || name;
}

// Tool calls written as JSON in the reply text instead of the tool-call field.
export function callsFromText(text, known) {
  const calls = [];
  if (!text) return calls;
  for (let i = 0, tries = 0; i < text.length && tries < 40; i++) {
    const ch = text[i];
    if (ch !== '{' && ch !== '[') continue;
    const close = ch === '{' ? '}' : ']';
    let v;
    for (let j = text.lastIndexOf(close); j > i && tries < 40; j = text.lastIndexOf(close, j - 1)) {
      tries++;
      try { v = JSON.parse(text.slice(i, j + 1)); break; } catch { v = undefined; }
    }
    if (v === undefined) continue;
    for (let item of Array.isArray(v) ? v : [v]) {
      if (!item || typeof item !== 'object') continue;
      if (item.function && typeof item.function === 'object') item = item.function;
      const name = matchName(item.name || item.tool || '', known);
      const args = item.arguments ?? item.args ?? item.parameters;
      if (known.includes(name)) calls.push({ name, args: toArgs(args) });
    }
    if (calls.length) break;
  }
  return calls;
}

// Why a connection failed. Node.js tries each address of a name and, when all
// fail, raises an error with an empty message: the reasons are inside it.
export function netError(e) {
  const parts = [...new Set((e?.errors || []).map(x => x.message).filter(Boolean))];
  const text = e?.message || parts.join('; ') || 'unknown error';
  return e?.code && !text.includes(e.code) ? `${text} (${e.code})` : text;
}
// An error with a second text, safe: what happened without the provider's
// address or its own words. The model relay sends nodes only that one.
const modelError = (message, safe) => Object.assign(new Error(message), { safe });

function post(S, url, headers, body) {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const data = Buffer.from(JSON.stringify(body));
    const mod = u.protocol === 'https:' ? https : http;
    const opts = { method: 'POST', hostname: u.hostname, port: u.port || (u.protocol === 'https:' ? 443 : 80),
                   path: u.pathname + u.search, timeout: S.timeout * 1000,
                   headers: { 'Content-Type': 'application/json', 'Content-Length': data.length, ...headers } };
    if (S.ca) opts.ca = fs.readFileSync(S.ca);
    if (S.clientKey) { opts.key = fs.readFileSync(S.clientKey); opts.cert = fs.readFileSync(S.clientCert); }
    const req = mod.request(opts, (res) => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        if (res.statusCode >= 400) {
          const t = text.slice(0, 500);
          const hint = res.statusCode === 400 && /max_tokens|max_completion_tokens|maxOutputTokens|max_output_tokens/.test(t)
            ? ` (LLM_MAX_TOKENS=${S.max_tokens} may exceed this model's output limit)` : '';
          return reject(modelError(`model endpoint returned HTTP ${res.statusCode}${hint}: ${t}`, `the model provider returned HTTP ${res.statusCode}`));
        }
        try { resolve(JSON.parse(text)); } catch { reject(modelError('model endpoint returned non-JSON', 'the model provider returned non-JSON')); }
      });
    });
    req.on('timeout', () => { const why = `no reply from the model within ${S.timeout} s`; req.destroy(modelError(why, why)); });
    req.on('error', (e) => reject(modelError(`request to ${url} failed: ${netError(e)}`,
      e.safe || `the model provider could not be reached${e.code ? ` (${e.code})` : ''}`)));
    req.end(data);
  });
}

const CUT_OFF = 'reply cut off at LLM_MAX_TOKENS';
const openaiTools = (tools) => tools.map(t => ({ type: 'function', function: {
  name: t.name, description: t.description, parameters: cleanSchema(t.parameters) } }));

// One tool-calling request. Returns { calls: [{name, args}], text, tokens,
// cacheRead, cacheWrite }. user is a string or a list of parts, stable first.
export async function callModel(S, system, user, tools, force = true) {
  let calls = [], text = '', tokens = 0, cacheRead = 0, cacheWrite = 0;
  const userText = promptText(user);
  if (S.api === 'fleet') {
    // The orchestrator applies its own model settings, prompt caching included
    const d = await post(S, S.url, {}, { system, user,
      tools: tools.map(t => ({ name: t.name, description: t.description, parameters: t.parameters })), force });
    const known = tools.map(t => t.name);
    let fcalls = (Array.isArray(d.calls) ? d.calls : []).map(c => ({ name: matchName(String(c.name || ''), known), args: c.args || {} }));
    if (!fcalls.length && d.text) fcalls = callsFromText(String(d.text), known);
    return { calls: fcalls, text: String(d.text || ''), tokens: Number(d.tokens) || 0,
             cacheRead: Number(d.cacheRead) || 0, cacheWrite: Number(d.cacheWrite) || 0 };
  }
  if (S.api === 'openai' || S.api === 'litellm' || S.api === 'openai-compat') {
    // Official OpenAI takes max_completion_tokens; LiteLLM and the
    // OpenAI-compatible clouds take max_tokens. LiteLLM's base URL omits the
    // version, so its path adds /v1; the clouds' base URLs already carry it.
    // Some OpenAI-compatible models reject tool_choice "required" (for example
    // DeepSeek and Kimi models in thinking mode return 400): ask again with
    // "auto", which the loop handles like an Ollama reply without calls.
    const compat = S.api === 'openai-compat';
    const forced = force && !(compat && forcedChoiceRejected);
    const body = { model: S.model, messages: [{ role: 'system', content: systemContent(system, S.cache) },
                                              { role: 'user', content: promptContent(user, S.cache) }],
                   tools: openaiTools(tools), tool_choice: forced ? 'required' : 'auto' };
    if (S.api === 'openai') body.max_completion_tokens = S.max_tokens; else body.max_tokens = S.max_tokens;
    const path = S.api === 'litellm' ? `${S.url}/v1/chat/completions` : `${S.url}/chat/completions`;
    const headers = { Authorization: `Bearer ${S.key}` };
    let d;
    try {
      d = await post(S, path, headers, body);
    } catch (e) {
      if (!(compat && forced && /HTTP 400/.test(e.message) && /tool_choice|thinking/i.test(e.message))) throw e;
      body.tool_choice = 'auto';
      d = await post(S, path, headers, body);
      forcedChoiceRejected = true;
    }
    const m = d.choices?.[0]?.message || {};
    calls = (m.tool_calls || []).map(c => ({ name: c.function?.name, args: toArgs(c.function?.arguments) }));
    text = m.content || '';
    tokens = (d.usage?.prompt_tokens || 0) + (d.usage?.completion_tokens || 0);
    [cacheRead, cacheWrite] = cacheTokens(d.usage);
  } else if (S.api === 'anthropic') {
    const d = await post(S, `${S.url}/v1/messages`, { 'x-api-key': S.key, 'anthropic-version': '2023-06-01' }, {
      model: S.model, max_tokens: S.max_tokens, system: systemContent(system, S.cache),
      messages: [{ role: 'user', content: promptContent(user, S.cache) }],
      tools: tools.map(t => ({ name: t.name, description: t.description, input_schema: cleanSchema(t.parameters) })),
      tool_choice: { type: force ? 'any' : 'auto' } });
    for (const b of d.content || []) {
      if (b.type === 'tool_use') calls.push({ name: b.name, args: toArgs(b.input) });
      else if (b.type === 'text') text += b.text || '';
    }
    if (d.stop_reason === 'max_tokens' && !calls.length) throw modelError(CUT_OFF, CUT_OFF);
    [cacheRead, cacheWrite] = cacheTokens(d.usage);
    // Anthropic counts cached prompt tokens apart from input_tokens
    tokens = (d.usage?.input_tokens || 0) + (d.usage?.output_tokens || 0) + cacheRead + cacheWrite;
  } else if (S.api === 'gemini') {
    const d = await post(S, `${S.url}/models/${S.model}:generateContent`, { 'x-goog-api-key': S.key }, {
      systemInstruction: { parts: [{ text: system }] }, contents: [{ role: 'user', parts: [{ text: userText }] }],
      tools: [{ functionDeclarations: tools.map(t => ({ name: t.name, description: t.description, parameters: cleanSchema(t.parameters) })) }],
      toolConfig: { functionCallingConfig: { mode: force ? 'ANY' : 'AUTO' } },
      generationConfig: { maxOutputTokens: S.max_tokens } });
    const cand = d.candidates?.[0] || {};
    for (const p of cand.content?.parts || []) {
      if (p.functionCall) calls.push({ name: p.functionCall.name, args: toArgs(p.functionCall.args) });
      else if (p.text) text += p.text;
    }
    if (cand.finishReason === 'MAX_TOKENS' && !calls.length) throw modelError(CUT_OFF, CUT_OFF);
    tokens = d.usageMetadata?.totalTokenCount || 0;
  } else {
    // Ollama cannot force a tool call: the prompt asks for one and the loop
    // handles a reply without calls.
    const body = { model: S.model, stream: false, messages: [{ role: 'system', content: system }, { role: 'user', content: userText }],
                   tools: openaiTools(tools) };
    if (S.num_ctx > 0) body.options = { num_ctx: S.num_ctx };
    const d = await post(S, `${S.url}/api/chat`, {}, body);
    const m = d.message || {};
    calls = (m.tool_calls || []).map(c => ({ name: c.function?.name, args: toArgs(c.function?.arguments) }));
    text = m.content || '';
    tokens = (d.prompt_eval_count || 0) + (d.eval_count || 0);
  }
  if (!tokens) tokens = Math.round((system.length + userText.length + text.length) / 4);
  const known = tools.map(t => t.name);
  for (const c of calls) c.name = matchName(String(c.name || ''), known);
  if (!calls.length && text) calls = callsFromText(text, known);
  return { calls, text, tokens, cacheRead, cacheWrite };
}

// A connection failure or overloaded provider is usually transient. Retrying
// with a growing pause avoids pausing an engagement for a single ETIMEDOUT.
export const MODEL_RETRY_DELAYS_MS = [5000, 15000, 45000];
export function isTransientModelError(message) {
  return /ETIMEDOUT|ENETUNREACH|ECONNRESET|ECONNREFUSED|EAI_AGAIN|EPIPE|socket hang up|other side closed|no reply from the model within|HTTP (?:429|5\d\d)\b/i
    .test(String(message || ''));
}

// callModel with bounded retries for transient failures. onRetry can reapply
// environment rules (for example the scope firewall) before the next attempt.
export async function callModelWithRetry(S, system, user, tools, force = true, onRetry = null) {
  for (let attempt = 0; ; attempt++) {
    try { return await callModel(S, system, user, tools, force); }
    catch (e) {
      if (!isTransientModelError(e?.message) || attempt >= MODEL_RETRY_DELAYS_MS.length) throw e;
      await new Promise((r) => setTimeout(r, MODEL_RETRY_DELAYS_MS[attempt]));
      if (onRetry) await onRetry(attempt + 1, e);
    }
  }
}
