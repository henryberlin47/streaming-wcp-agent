import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { run, runOrThrow, pathExists } from '../lib/sys.js';
import { logger } from '../lib/log.js';
import { listJobs } from '../jobs.js';

// ============================================================
//  selfupdate — git pull this agent's checkout and restart it
// ============================================================
// The restart kills the very process running this job, so it is NOT run
// inline: it's handed to systemd as a transient timer that fires a few seconds
// AFTER this job has reported success, giving the portal time to record the
// outcome before the in-memory job store is wiped by the restart.
// ============================================================

// The agent's own checkout (bootstrap installs by `git clone`), wherever it is.
export const INSTALL_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
export const SERVICE = process.env.AGENT_SERVICE_NAME || 'streaming-agent';
const RESTART_DELAY_S = 5;
const TERMINAL = new Set(['succeeded', 'failed', 'timeout', 'cancelled']);

// The restart drops every other in-memory job. Refuse rather than lose work.
export function requireEmptyQueue(job) {
  const others = listJobs().filter((j) => j.id !== job.id && !TERMINAL.has(j.state));
  if (others.length) {
    throw new Error(`${others.length} other job(s) queued or running (${others.map((j) => j.type).join(', ')}) — the restart would drop them. Retry when the queue is empty.`);
  }
}

// Run `systemctl <what…>` a few seconds from now, from OUTSIDE this process.
async function later(helpers, what) {
  let r = await run(helpers, 'systemd-run', ['--quiet', `--on-active=${RESTART_DELAY_S}`, 'systemctl', ...what], { quiet: true });
  if (r.code !== 0) {
    // No systemd-run (unusual): detach a sleeper so it still outlives this process.
    r = await run(helpers, 'bash', ['-c', `setsid nohup sh -c 'sleep ${RESTART_DELAY_S}; systemctl ${what.join(' ')}' >/dev/null 2>&1 &`], { quiet: true });
    if (r.code !== 0) throw new Error(`could not schedule it — run: systemctl ${what.join(' ')}`);
  }
}

// Restart this agent a few seconds from now.
export async function scheduleRestart(helpers) {
  await later(helpers, ['restart', SERVICE]);
  return `${SERVICE} restarts in ~${RESTART_DELAY_S}s`;
}

// ============================================================
//  reboot — restart the whole server
// ============================================================
// Refused while another job is live, and refused if something the sites or the
// panel need is running now but NOT set to start at boot: it would stay down
// after the reboot (and without the agent or Tailscale the panel could not
// even say so). ssh is left out: on Ubuntu 24.04 it is started by its socket.
const MUST_RETURN = /^(nginx|mysql|mariadb|php[\d.]*-fpm|tailscaled)\.service$/;
export async function runReboot(job, helpers) {
  const { ok } = logger(helpers);
  requireEmptyQueue(job);
  const running = (await run(helpers, 'systemctl', ['list-units', '--type=service', '--state=running', '--no-legend', '--plain'], { quiet: true })).stdout
    .split('\n').map((l) => l.trim().split(/\s+/)[0]).filter((u) => MUST_RETURN.test(u));
  const units = [...running, `${SERVICE}.service`]; // the agent last: a unit systemd does not know prints no line
  const state = (await run(helpers, 'systemctl', ['is-enabled', ...units], { quiet: true })).stdout.trim().split('\n');
  const stayDown = units.filter((u, i) => !/^(enabled|enabled-runtime|static|alias|indirect|generated)$/.test(state[i] || ''));
  if (stayDown.length) throw new Error(`not rebooting: ${stayDown.join(', ')} would not start again at boot. Run: systemctl enable ${stayDown.join(' ')}`);
  await later(helpers, ['reboot']);
  ok(`the server reboots in ~${RESTART_DELAY_S}s; its sites are offline until it is back, usually about a minute`);
}

export async function runSelfUpdate(job, helpers) {
  const { log, step, info, ok } = logger(helpers);
  requireEmptyQueue(job);

  step(`Check install (${INSTALL_DIR})`);
  if (!(await pathExists(`${INSTALL_DIR}/.git`))) {
    throw new Error(`${INSTALL_DIR} is not a git checkout — the agent must be installed with git clone (bootstrap does this)`);
  }
  const sha = async () => (await run(helpers, 'git', ['-C', INSTALL_DIR, 'rev-parse', '--short', 'HEAD'], { quiet: true })).stdout.trim();
  const before = await sha();
  info(`current: ${before || 'unknown'}`);

  step('git pull');
  await runOrThrow(helpers, 'git', ['-C', INSTALL_DIR, 'pull', '--ff-only', '--quiet']);
  const after = await sha();
  if (after === before) ok(`already up to date (${after})`);
  else ok(`${before} → ${after}`);

  step('npm install --omit=dev');
  // Don't assume `npm` is on PATH: under systemd it often isn't (e.g. node is a
  // symlink into nvm, whose npm is only on PATH in interactive shells). The npm
  // that belongs to THIS node sits beside the real binary — process.execPath
  // has symlinks resolved, so this works for nvm and NodeSource alike.
  const beside = path.join(path.dirname(process.execPath), 'npm');
  const npm = process.env.AGENT_NPM_BIN || ((await pathExists(beside)) ? beside : 'npm');
  await runOrThrow(helpers, npm, ['install', '--omit=dev', '--no-audit', '--no-fund'], { cwd: INSTALL_DIR });
  ok('dependencies installed');

  step(`Schedule restart of ${SERVICE}`);
  ok(`${await scheduleRestart(helpers)}; the portal re-pings to confirm the new version`);

  log(`Agent update complete: ${after}`);
  return { before, after };
}
