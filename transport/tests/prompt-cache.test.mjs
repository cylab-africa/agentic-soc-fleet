// v0.4: node loop prompt caching. The step prompt's stable start (host,
// directive, queue context) is split from the step's state, and Claude models
// get cache marks on the system prompt and the stable start.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { modelSettings, promptContent, promptText, cacheTokens } from '../node/model.js';

const spec = JSON.parse(fs.readFileSync(new URL('../node/loop-spec.json', import.meta.url), 'utf8'));
const read = () => '';

test('auto turns caching on for Claude through litellm or anthropic only', () => {
  const s = (cfg) => modelSettings({ LLM_URL: 'https://gw.example.org', LLM_API_KEY: 'x', ...cfg }, () => 'k').cache;
  assert.equal(s({ LLM_BACKEND: 'litellm', LLM_MODEL: 'us.anthropic.claude-haiku-5-5' }), true);
  assert.equal(s({ LLM_BACKEND: 'anthropic', LLM_MODEL: 'claude-sonnet-5' }), true);
  assert.equal(s({ LLM_BACKEND: 'litellm', LLM_MODEL: 'gemini/gemini-3.5-flash-lite' }), false);
  assert.equal(s({ LLM_BACKEND: 'litellm', LLM_MODEL: 'us.anthropic.claude-haiku-5-5', LLM_PROMPT_CACHE: 'off' }), false);
  assert.equal(s({ LLM_BACKEND: 'ollama', LLM_MODEL: 'gemma4:31b', LLM_URL: 'http://localhost:11434' }), false);
  void read;
});

test('stable parts get marks, the last part does not', () => {
  const c = promptContent(['host and directive\n', 'step 2 state'], true);
  assert.equal(c.length, 2);
  assert.deepEqual(c[0].cache_control, { type: 'ephemeral' });
  assert.equal(c[1].cache_control, undefined);
  assert.equal(promptContent(['a', 'b'], false), 'ab');
  assert.equal(promptText(['a', 'b']), 'ab');
});

test('cache tokens in LiteLLM and Anthropic usage', () => {
  assert.deepEqual(cacheTokens({ prompt_tokens: 2013, prompt_tokens_details: { cached_tokens: 0, cache_write_tokens: 2003 },
                                 cache_creation_input_tokens: 2003, cache_read_input_tokens: 0 }), [0, 2003]);
  assert.deepEqual(cacheTokens({ input_tokens: 10, cache_read_input_tokens: 3000 }), [3000, 0]);
});

test('step prompt: stable start before the cache break, step state after', () => {
  const lines = spec.step_prompt;
  const brk = lines.indexOf('{cache_break}');
  assert.ok(brk > 0, 'the spec has a cache break');
  const head = lines.slice(0, brk).join('\n'), tail = lines.slice(brk + 1).join('\n');
  assert.match(head, /\{directive\}/);
  for (const v of ['{step}', '{now}', '{tool_calls}', '{minutes_left}', '{case_file}', '{latest}']) {
    assert.ok(!head.includes(v), `${v} must come after the cache break`);
    assert.ok(tail.includes(v), `${v} is still in the prompt`);
  }
});
