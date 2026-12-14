// Deterministic policy gate (design rec #1).
//
// Adjudicates a structured intent to ALLOW / ASK / DENY using the policy file,
// OUTSIDE the model. A prompt cannot talk its way past this: the verdict is a
// pure function of the intent and the policy. An intent that fails schema
// validation is DENY (fail closed).

import fs from 'node:fs';
import { validateIntent } from './intent.js';

export function loadPolicy(path) {
  return JSON.parse(fs.readFileSync(path, 'utf8'));
}

export function adjudicate(intent, policy) {
  const v = validateIntent(intent, policy);
  if (!v.ok) return { verdict: 'DENY', reason: v.error };
  const verdict = String(policy.ops[intent.op].verdict || 'deny').toUpperCase();
  if (!['ALLOW', 'ASK', 'DENY'].includes(verdict))
    return { verdict: 'DENY', reason: `invalid policy verdict for ${intent.op}` };
  return { verdict, reason: `policy:${intent.op}` };
}
