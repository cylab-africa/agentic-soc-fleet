// Model backends with tool calling for the Linux and macOS node loop.
//
// A port of the SIEM AI investigator's adapters (siem-investigator/
// siem_common.py), matching the Windows port (transport/windows/
// model.psm1): one request per step (system prompt + user prompt + tool
// declarations), the same backends and setting names (LLM_BACKEND, LLM_URL,
// LLM_MODEL, LLM_API_KEY, LLM_CA_CERT, LLM_TIMEOUT, LLM_MAX_TOKENS,
// OLLAMA_NUM_CTX), and recovery of tool calls written into the reply text.

import fs from 'node:fs';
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
export function modelSettings(cfg, readSecret) {
  const backend = String(cfg.LLM_BACKEND || 'ollama').trim().toLowerCase();
  if (!BACKENDS[backend]) throw new Error(`Unknown LLM_BACKEND '${backend}': use ${Object.keys(BACKENDS).sort().join(', ')}`);
  const [defUrl, needsKey, defModel, api] = BACKENDS[backend];
  const url = (String(cfg.LLM_URL || '').trim() || defUrl).replace(/\/+$/, '');
  const model = String(cfg.LLM_MODEL || '').trim() || defModel;
  const key = readSecret('llm-api.key');
  const missing = [];
  if (!url) missing.push('LLM_URL');
  if (needsKey && !key) missing.push('LLM_API_KEY (secrets/llm-api.key)');
  if (!model) missing.push('LLM_MODEL');
  if (missing.length) throw new Error(`LLM_BACKEND=${backend} but these settings are missing: ${missing.join(', ')}`);
  assertUrl('LLM_URL', url, 'prompts (host names, users, command lines) and the API key');
  let timeout = Number(cfg.LLM_TIMEOUT) || 0;
  if (timeout <= 0) timeout = backend === 'ollama' ? 900 : 300;
  const ca = String(cfg.LLM_CA_CERT || '').trim();
  if (ca && !fs.existsSync(ca)) throw new Error(`LLM_CA_CERT file not found: ${ca}`);
  return { backend, api, url, model, key, timeout, ca, max_tokens: Number(cfg.LLM_MAX_TOKENS) || 16000,
           num_ctx: Number(cfg.OLLAMA_NUM_CTX) || 0 };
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

function post(S, url, headers, body) {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const data = Buffer.from(JSON.stringify(body));
    const mod = u.protocol === 'https:' ? https : http;
    const opts = { method: 'POST', hostname: u.hostname, port: u.port || (u.protocol === 'https:' ? 443 : 80),
                   path: u.pathname + u.search, timeout: S.timeout * 1000,
                   headers: { 'Content-Type': 'application/json', 'Content-Length': data.length, ...headers } };
    if (S.ca) opts.ca = fs.readFileSync(S.ca);
    const req = mod.request(opts, (res) => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        if (res.statusCode >= 400) {
          const t = text.slice(0, 500);
          const hint = res.statusCode === 400 && /max_tokens|max_completion_tokens|maxOutputTokens|max_output_tokens/.test(t)
            ? ` (LLM_MAX_TOKENS=${S.max_tokens} may exceed this model's output limit)` : '';
          return reject(new Error(`model endpoint returned HTTP ${res.statusCode}${hint}: ${t}`));
        }
        try { resolve(JSON.parse(text)); } catch { reject(new Error('model endpoint returned non-JSON')); }
      });
    });
    req.on('timeout', () => req.destroy(new Error(`no reply from the model within ${S.timeout} s`)));
    req.on('error', (e) => reject(new Error(`request to ${url} failed: ${e.message}`)));
    req.end(data);
  });
}

const openaiTools = (tools) => tools.map(t => ({ type: 'function', function: {
  name: t.name, description: t.description, parameters: cleanSchema(t.parameters) } }));

// One tool-calling request. Returns { calls: [{name, args}], text, tokens }.
export async function callModel(S, system, user, tools, force = true) {
  let calls = [], text = '', tokens = 0;
  if (S.api === 'openai' || S.api === 'litellm' || S.api === 'openai-compat') {
    // Official OpenAI takes max_completion_tokens; LiteLLM and the
    // OpenAI-compatible clouds take max_tokens. LiteLLM's base URL omits the
    // version, so its path adds /v1; the clouds' base URLs already carry it.
    // Some OpenAI-compatible models reject tool_choice "required" (for example
    // DeepSeek and Kimi models in thinking mode return 400): ask again with
    // "auto", which the loop handles like an Ollama reply without calls.
    const compat = S.api === 'openai-compat';
    const forced = force && !(compat && forcedChoiceRejected);
    const body = { model: S.model, messages: [{ role: 'system', content: system }, { role: 'user', content: user }],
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
  } else if (S.api === 'anthropic') {
    const d = await post(S, `${S.url}/v1/messages`, { 'x-api-key': S.key, 'anthropic-version': '2023-06-01' }, {
      model: S.model, max_tokens: S.max_tokens, system, messages: [{ role: 'user', content: user }],
      tools: tools.map(t => ({ name: t.name, description: t.description, input_schema: cleanSchema(t.parameters) })),
      tool_choice: { type: force ? 'any' : 'auto' } });
    for (const b of d.content || []) {
      if (b.type === 'tool_use') calls.push({ name: b.name, args: toArgs(b.input) });
      else if (b.type === 'text') text += b.text || '';
    }
    if (d.stop_reason === 'max_tokens' && !calls.length) throw new Error('reply cut off at LLM_MAX_TOKENS');
    tokens = (d.usage?.input_tokens || 0) + (d.usage?.output_tokens || 0);
  } else if (S.api === 'gemini') {
    const d = await post(S, `${S.url}/models/${S.model}:generateContent`, { 'x-goog-api-key': S.key }, {
      systemInstruction: { parts: [{ text: system }] }, contents: [{ role: 'user', parts: [{ text: user }] }],
      tools: [{ functionDeclarations: tools.map(t => ({ name: t.name, description: t.description, parameters: cleanSchema(t.parameters) })) }],
      toolConfig: { functionCallingConfig: { mode: force ? 'ANY' : 'AUTO' } },
      generationConfig: { maxOutputTokens: S.max_tokens } });
    const cand = d.candidates?.[0] || {};
    for (const p of cand.content?.parts || []) {
      if (p.functionCall) calls.push({ name: p.functionCall.name, args: toArgs(p.functionCall.args) });
      else if (p.text) text += p.text;
    }
    if (cand.finishReason === 'MAX_TOKENS' && !calls.length) throw new Error('reply cut off at LLM_MAX_TOKENS');
    tokens = d.usageMetadata?.totalTokenCount || 0;
  } else {
    // Ollama cannot force a tool call: the prompt asks for one and the loop
    // handles a reply without calls.
    const body = { model: S.model, stream: false, messages: [{ role: 'system', content: system }, { role: 'user', content: user }],
                   tools: openaiTools(tools) };
    if (S.num_ctx > 0) body.options = { num_ctx: S.num_ctx };
    const d = await post(S, `${S.url}/api/chat`, {}, body);
    const m = d.message || {};
    calls = (m.tool_calls || []).map(c => ({ name: c.function?.name, args: toArgs(c.function?.arguments) }));
    text = m.content || '';
    tokens = (d.prompt_eval_count || 0) + (d.eval_count || 0);
  }
  if (!tokens) tokens = Math.round((system.length + user.length + text.length) / 4);
  const known = tools.map(t => t.name);
  for (const c of calls) c.name = matchName(String(c.name || ''), known);
  if (!calls.length && text) calls = callsFromText(text, known);
  return { calls, text, tokens };
}
