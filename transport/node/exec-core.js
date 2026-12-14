// Governed-execution core (design recs #1–#3), shared by the executor CLI and
// the executor service.
//
// handle() is the only path to an OS action. For one {intent, approval} it:
// (1) re-adjudicates against policy.json; (2) verifies the approval is
// HMAC-bound to this exact intent's digest; (3) consumes the approval exactly
// once; and only then (4) runs the mapped argv with execFileSync — no shell,
// args already typed and validated. DENY and ASK never auto-execute.
//
// Execution is DRY-RUN unless `live` is true AND a command mapping exists for
// the op on this platform. contain_host and release_host are handled by
// contain.js (Linux and macOS) after the same checks.

import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { adjudicate } from './gate.js';
import { verifyAndConsume, logExec } from './approvals.js';
import { applyContainment, checkContainment, planContainment, readNodeEnv, readState, releaseContainment,
         writeState, writeStatus } from './contain.js';
import { ACTIONS, runAction } from './actions.js';

export const CODES = { OK: 0, USAGE: 2, DENY: 3, ASK: 4, BAD_APPROVAL: 5, REPLAY: 6, EXEC_ERROR: 7 };

// macOS pf anchor (evaluated by the stock /etc/pf.conf's 'anchor "com.apple/*"')
// and its rules file, which ships next to this module.
export const PF_ANCHOR = 'com.apple/agentic-fleet';
export const PF_RULES = process.env.EXEC_PF_RULES ||
  path.join(path.dirname(fileURLToPath(import.meta.url)), 'pf-anchor.conf');

// Per-platform argv for an op on Linux or macOS, as the executor would run it
// (edits the executor makes itself are listed as pseudo-commands). Windows
// nodes run transport/windows/actions.psm1 (Get-FleetCommandFor). Null when the
// op has no mapping here, so it stays dry-run(no-map).
export function commandFor(op, a, platform = process.platform) {
  const act = ACTIONS[op];
  if (!act || !(act.platforms || []).includes(platform)) return null;
  if (act.commands) return act.commands(a, platform);
  return null;
}

// ctx: { policy, key (Buffer), db, live (bool: false when this host is pinned to
//        dry-run; otherwise the intent's signed mode decides), caller (string, for the log),
//        stateDir, statusFile, nodeEnv (for containment), platform }
// Returns a promise of { code, verdict, outcome, message }.
export async function handle(req, ctx) {
  const { policy, key, db, live = false, caller = null } = ctx;
  const intent = req && req.intent;
  const approval = req && req.approval;
  const tag = caller ? ` [${caller}]` : '';
  const log = (verdict, outcome, detail) =>
    logExec(db, { task_id: intent && intent.task_id, op: intent && intent.op, verdict, outcome, detail: (detail || '') + tag });

  if (!intent || typeof intent !== 'object' || typeof approval !== 'string') {
    log('DENY', 'refused', 'malformed request');
    return { code: CODES.USAGE, verdict: 'DENY', outcome: 'refused', message: 'request must be {intent:{...}, approval:"<hex>"}' };
  }

  // 1. Deterministic adjudication (outside the model).
  const v = adjudicate(intent, policy);
  if (v.verdict === 'DENY') {
    log('DENY', 'refused', v.reason);
    return { code: CODES.DENY, verdict: 'DENY', outcome: 'refused', message: `DENY: ${v.reason}` };
  }
  if (v.verdict === 'ASK') {
    log('ASK', 'refused', 'non-interactive');
    return { code: CODES.ASK, verdict: 'ASK', outcome: 'refused',
             message: `ASK: ${intent.op} requires human approval; not auto-executed.` };
  }

  // 2 + 3. Approval must bind to THIS intent, and is consumed exactly once.
  const res = verifyAndConsume(db, key, intent, approval);
  if (res === 'bad-approval') {
    log('ALLOW', 'refused', 'approval not bound to this intent');
    return { code: CODES.BAD_APPROVAL, verdict: 'ALLOW', outcome: 'refused',
             message: 'bad approval: not HMAC-bound to this exact intent (swapped bytes or wrong key).' };
  }
  if (res === 'replay') {
    log('ALLOW', 'refused', 'approval already consumed');
    return { code: CODES.REPLAY, verdict: 'ALLOW', outcome: 'refused',
             message: 'replay: this approval was already consumed (single-use).' };
  }

  // 4. Execute or dry-run. Protected objects, the prior-state record, the
  // evidence copies and the check afterwards are in actions.js.
  // 4a. Live or dry-run: the orchestrator decides (the mode it signed into the
  // intent), unless this host is pinned to dry-run (ctx.live false).
  const runLive = live && intent.mode === 'live';
  if (intent.op === 'contain_host' || intent.op === 'release_host') return containment(intent, { ...ctx, live: runLive }, log);
  const r = await runAction(intent, { policy, live: runLive, stateDir: ctx.stateDir, platform: ctx.platform, sys: ctx.sys,
                                      env: ctx.nodeEnv, resolvers: ctx.resolvers,
                                      pfRules: PF_RULES });
  const code = r.outcome === 'refused' ? CODES.DENY : r.outcome === 'exec-error' || r.outcome === 'partial'
             ? CODES.EXEC_ERROR : CODES.OK;
  log('ALLOW', r.outcome, r.message);
  return { code, verdict: r.outcome === 'refused' ? 'DENY' : 'ALLOW', outcome: r.outcome, message: r.message };
}

// contain_host / release_host, after the policy and approval checks above.
async function containment(intent, ctx, log) {
  const { live = false, stateDir, statusFile, platform = process.platform } = ctx;
  const ok = (outcome, message) => { log('ALLOW', outcome, message); return { code: CODES.OK, verdict: 'ALLOW', outcome, message }; };
  if (platform !== 'linux' && platform !== 'darwin') return ok('dry-run(no-map)', `DRY-RUN ${intent.op}: not available on ${platform}`);
  if (!stateDir) return ok('dry-run(no-map)', `DRY-RUN ${intent.op}: the executor has no state directory`);
  try {
    if (intent.op === 'release_host') {
      const was = readState(stateDir);
      if (!live) return ok('dry-run', `DRY-RUN release_host: ${was.contained ? 'would release containment' : 'the host is not contained'}`);
      releaseContainment({ platform });
      const st = { contained: false, released_at: new Date().toISOString(), task_id: intent.task_id };
      writeState(stateDir, st); writeStatus(statusFile, { live, st });
      return ok('executed', was.contained ? 'released: normal network access restored' : 'released (the host was not contained)');
    }
    const plan = await planContainment(intent.args.allow, ctx.nodeEnv || readNodeEnv(), { resolvers: ctx.resolvers });
    const allowed = plan.endpoints.map(e => `${e.family === 6 ? `[${e.ip}]` : e.ip}:${e.port} (${e.why})`).join(', ');
    const extra = `${allowed}; DNS ${plan.resolvers.join(', ') || 'none'}` +
                  (plan.unresolved.length ? `; not resolved, so not allowed: ${plan.unresolved.join(', ')}` : '');
    if (!live) return ok('dry-run', `DRY-RUN contain_host: would allow only ${extra}`);
    applyContainment(plan, { platform, stateDir });
    const st = { contained: true, since: new Date().toISOString(), task_id: intent.task_id, plan, confirmed: false };
    writeState(stateDir, st); writeStatus(statusFile, { live, st });
    const after = await checkContainment({ stateDir, statusFile, live, platform, probe: ctx.probe, log: () => {} });
    return ok('executed', `contained: allows only ${extra}. ` + (after.confirmed
      ? 'The orchestrator is reachable.'
      : 'The orchestrator is not reachable yet; the node releases itself if it never is within 10 minutes.'));
  } catch (e) {
    log('ALLOW', 'exec-error', e.message);
    return { code: CODES.EXEC_ERROR, verdict: 'ALLOW', outcome: 'exec-error', message: `execution error: ${e.message}` };
  }
}
