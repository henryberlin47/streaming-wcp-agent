// A hung `wo site update --le` must not hang the operation: woSiteSsl gives up
// after AGENT_SSL_TIMEOUT_S, takes WordOps' child (acme.sh) down with it, and
// reports failure, so a deploy carries on to its remaining steps.
import assert from 'node:assert';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execSync } from 'node:child_process';

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ssl-timeout-'));
const marker = `ssl-timeout-marker-${process.pid}`;
// Stand-in for wo: starts a child that keeps stdout open (like acme.sh), then waits.
fs.writeFileSync(path.join(dir, 'wo'), `#!/bin/sh
if [ "$3" = "ok.test" ]; then echo "issued"; exit 0; fi
echo "Validation: pending"
sh -c 'exec -a ${marker} sleep 300' &
sleep 300
`, { mode: 0o755 });
process.env.PATH = `${dir}:${process.env.PATH}`;
process.env.AGENT_SSL_TIMEOUT_S = '2';

const { woSiteSsl } = await import('./src/lib/site.js');
const lines = [];
const helpers = { log: (l) => lines.push(l), err: (l) => lines.push(l), onCancel() {} };

assert.equal(await woSiteSsl(helpers, 'ok.test', 'nonwww'), true, 'a normal issue still succeeds');

const t0 = Date.now();
assert.equal(await woSiteSsl(helpers, 'hang.test', 'nonwww'), false, 'a hung issue reports failure');
const took = (Date.now() - t0) / 1000;
assert.ok(took < 20, `gave up in ${took}s, expected about 2s`);
assert.ok(lines.some((l) => /Validation: pending/.test(l)), 'WordOps output reaches the job log');
assert.ok(lines.some((l) => /gave up after 2s/.test(l)), 'the log says why it stopped');
await new Promise((r) => setTimeout(r, 500));
let left = '';
try { left = execSync(`pgrep -f ${marker} || true`).toString().trim(); } catch {}
assert.equal(left, '', 'the child WordOps started is gone too');

fs.rmSync(dir, { recursive: true, force: true });
console.log(`PASS: hung SSL gave up in ${took.toFixed(1)}s, child cleaned up, output streamed`);
