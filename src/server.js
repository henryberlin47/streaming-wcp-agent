import express from 'express';
import config, { validateConfig } from './config.js';
import { requireAuth, clientIp } from './auth.js';
import { getOperation, operations } from './operations/index.js';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { execFileSync, execFile } from 'node:child_process';
import { enqueue, getJob, listJobs, publicView, subscribe, cancelJob } from './jobs.js';
import { woSiteList } from './lib/sys.js';
import { siteRoles } from './lib/site.js';
import { enforceAdminPanelCert } from './lib/panelcert.js';
import { cloneMap, readMapJson } from './lib/map.js';
import { wpUsers } from './lib/wpusers.js';
import { listBackups, testStorage } from './operations/dbbackup.js';
import { reportFor } from './operations/scan.js';
import { phpVersion } from './operations/phpupgrade.js';
import { nginxVersion } from './operations/nginxupgrade.js';
import { SERVICE, INSTALL_DIR } from './operations/selfupdate.js';
import { collectSecurity, addKey, removeKey, removeAccount } from './lib/security.js';
import { closeEnvFiles } from './operations/harden.js';
import { firewallStatus } from './operations/firewall.js';
import fs from 'node:fs';
import { readS3Params } from './lib/s3.js';
import { normDomain } from './operations/index.js';

// Version string the portal displays: package version + git short sha when
// this is a checkout (bootstrap installs by `git clone`), so a self-update
// visibly changes it even when package.json's version doesn't move.
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const PKG = createRequire(import.meta.url)('../package.json');
let GIT_SHA = '';
try {
  GIT_SHA = execFileSync('git', ['-C', ROOT, 'rev-parse', '--short', 'HEAD'], { stdio: ['ignore', 'pipe', 'ignore'] })
    .toString().trim();
} catch { /* not a git checkout */ }
export const VERSION = GIT_SHA ? `${PKG.version}+${GIT_SHA}` : PKG.version;

// --- startup validation -----------------------------------------------------
const problems = validateConfig();
if (problems.length) {
  console.error('Refusing to start due to configuration problems:');
  for (const p of problems) console.error('  - ' + p);
  process.exit(1);
}

// Pin the :22222 admin panel to its self-signed cert and lock it immutable, so
// it can't be repointed at a deletable site cert. Idempotent; best-effort.
enforceAdminPanelCert().catch((e) => console.error('[agent] panel-cert enforce failed:', e));

// The .env holds the agent key and the deploy secrets: owner-only, always.
try { fs.chmodSync(process.env.AGENT_ENV_FILE || `${INSTALL_DIR}/.env`, 0o600); } catch { /* not installed the usual way */ }
process.on('unhandledRejection', (e) => console.error('[agent] unhandled rejection:', e?.stack || e));

const app = express();
app.disable('x-powered-by');
if (config.trustProxy) app.set('trust proxy', true);
app.use(express.json({ limit: '64kb' }));

// --- request log (stdout -> journald; the portal shows it as "Agent log") ----
// One line per request that changes something or is refused: method, path,
// status, caller IP. Successful GETs are skipped — the portal's health checks
// and log polling would drown everything else. Never the body or a header.
app.use((req, res, next) => {
  const t = Date.now();
  res.on('finish', () => {
    if (req.method === 'GET' && res.statusCode < 400) return;
    console.log(`[req] ${req.method} ${req.path} ${res.statusCode} ${clientIp(req)} ${Date.now() - t}ms`);
  });
  next();
});

// --- health (unauthenticated, minimal) --------------------------------------
// Useful for the panel to see the server is up before auth. Reveals nothing.
// The server's PUBLIC IPv4 (what DNS points at), as seen from outside — the
// portal only knows the tailnet address it talks to. Looked up once at start,
// refreshed every 6h; never blocks a request (healthz answers with what it has).
let PUBLIC_IP = null;
async function refreshPublicIp() {
  for (const url of ['https://api.ipify.org', 'https://ipv4.icanhazip.com']) {
    try {
      const r = await fetch(url, { signal: AbortSignal.timeout(5000) });
      const ip = (await r.text()).trim();
      if (/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) { PUBLIC_IP = ip; return; }
    } catch { /* try the next one */ }
  }
}
refreshPublicIp();
setInterval(refreshPublicIp, 6 * 3600 * 1000).unref();
// PHP and nginx versions (php -v, nginx -v), so the portal can show who is patched.
// Re-read hourly and after every job that can change them.
let PHP_VERSION = '', NGINX_VERSION = '';
const refreshPhp = () => Promise.all([
  phpVersion().then((v) => { if (v) PHP_VERSION = v; }),
  nginxVersion().then((v) => { if (v) NGINX_VERSION = v; }),
]).catch(() => {});
refreshPhp();
setInterval(refreshPhp, 3600 * 1000).unref();

app.get('/healthz', (req, res) => {
  res.json({ ok: true, server: config.serverName, version: VERSION, public_ip: PUBLIC_IP, php: PHP_VERSION || null, nginx: NGINX_VERSION || null, time: Date.now() });
});

// Everything below requires auth + passes the IP allowlist.
app.use(requireAuth);

// --- server info ------------------------------------------------------------
app.get('/api/info', (req, res) => {
  res.json({
    server: config.serverName,
    version: VERSION,
    operations: Object.keys(operations), // derived, so new ops can't be forgotten here
    maxConcurrentJobs: config.maxConcurrentJobs,
  });
});

// --- list websites on this server ------------------------------------------
// GET /api/sites  ->  { server, sites: [domain, ...] }
// Read-only; runs `wo site list` directly (not a job).
app.get('/api/sites', async (req, res) => {
  // sys.run expects a helpers object; for a one-shot read we discard output.
  const helpers = { log: () => {}, err: () => {}, onCancel: () => {} };
  try {
    const sites = await woSiteList(helpers);
    const roles = await siteRoles(sites); // { domain: 'pc' | 'mob' } for main/mobile pairs
    res.json({ server: config.serverName, count: sites.length, sites, roles });
  } catch (e) {
    res.status(500).json({ error: 'wo_site_list_failed', message: e?.message || 'failed' });
  }
});

// --- domain map (for the panel's migrate pickers) ---------------------------
// GET /api/map  ->  { domains: [...], servers: [{name, host, port}] }
// Names only: the map holds DB passwords and they must never leave this box.
app.get('/api/map', async (req, res) => {
  const helpers = { log: () => {}, err: () => {}, onCancel: () => {} };
  let m;
  try {
    m = await cloneMap(helpers);
    const map = await readMapJson(m.mapPath, 'domain-map.json');
    const servers = await readMapJson(m.serversPath, 'servers.json');
    res.json({
      domains: Object.keys(map).sort(),
      servers: Object.entries(servers)
        .map(([name, v]) => ({ name, host: (v && v.host) || '', port: (v && v.port) || 3306 }))
        .sort((a, b) => a.name.localeCompare(b.name)),
    });
  } catch (e) {
    res.status(500).json({ error: 'map_unavailable', message: e?.message || 'failed' });
  } finally {
    if (m) await m.dispose();
  }
});

// --- WordPress users --------------------------------------------------------
// POST /api/wp/users           { domain }                        -> { users, roles }
// POST /api/wp/users/:action   { domain, … }   action = create | reset | set-role |
//                              deactivate | activate | delete
//   create {login,email,role} · reset/activate {id} -> include `password` (shown ONCE)
//   set-role {id,role} · deactivate {id} · delete {id, reassign}
// Answered directly, never queued: job logs are stored by the portal, and a new
// password must not be in one. Nothing here is logged.
const WP_DOMAIN_RE = /^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$/;
const wpRoute = (fn) => async (req, res) => {
  const domain = normDomain(req.body?.domain);
  if (!WP_DOMAIN_RE.test(domain)) return res.status(400).json({ error: 'invalid_domain' });
  res.set('Cache-Control', 'no-store');
  try { res.json(await fn(domain, req.body || {})); }
  catch (e) { res.status(e?.status || 500).json({ error: 'wp_users_failed', message: e?.message || 'failed' }); }
};
app.post('/api/wp/users', wpRoute(async (domain) => ({ domain, ...(await wpUsers(domain, 'list')) })));
app.post('/api/wp/users/:action', (req, res) => wpRoute(async (domain, b) => ({ domain, ...(await wpUsers(domain, req.params.action, b)) }))(req, res));

// --- backups: what is in the bucket, and do the credentials work ----------------
// POST /api/backup/list  { s3Endpoint, s3Region, s3Bucket, s3Key, s3Secret, prefix }
//        -> { backups: [{ key, server, db, file, size, modified, safety }], databases: [{ server, db, roots }] }
// POST /api/backup/test  (same body) -> { ok, objects }   — lists, writes and deletes a probe object
// Read-only / harmless, so answered directly. Backups and restores are operations.
const backupRoute = (fn) => async (req, res) => {
  const errors = [];
  const p = readS3Params(req.body || {}, errors);
  if (errors.length) return res.status(400).json({ error: 'invalid_params', errors });
  res.set('Cache-Control', 'no-store');
  try { res.json(await fn(p)); }
  catch (e) { res.status(e?.status === 403 || e?.status === 404 ? 400 : 502).json({ error: 'spaces_failed', message: e?.message || 'failed' }); }
};
app.post('/api/backup/list', backupRoute(listBackups));
app.post('/api/backup/test', backupRoute(testStorage));

// --- ClamAV scan report ---------------------------------------------------------
// GET /api/scan/report/:jobId -> the full text report of that scan job (as a file)
app.get('/api/scan/report/:jobId', async (req, res) => {
  const r = await reportFor(req.params.jobId);
  if (!r) return res.status(404).json({ error: 'no_report', message: 'no report for that scan (reports live on the server that ran it)' });
  res.set('Content-Type', 'text/plain; charset=utf-8');
  res.set('Content-Disposition', `attachment; filename="clamav_${r.name}"`);
  res.set('Cache-Control', 'no-store');
  r.stream().pipe(res);
});

// --- this agent's own log --------------------------------------------------------
// GET /api/agent/log?lines=500 -> the service's journal: starts/stops, crashes,
// refused keys, the request lines above. (Job output is not here — the portal
// keeps that per operation.)
// `sudo` writes three lines for every command the agent runs as www-data (each
// wp-cli call) — hundreds an hour, and "session opened" reads like a break-in.
// They are left out unless ?all=1, and extra lines are read to make up for them.
app.get('/api/agent/log', (req, res) => {
  const lines = Math.min(Math.max(parseInt(req.query.lines, 10) || 500, 1), 5000);
  const all = req.query.all === '1';
  execFile('journalctl', ['-u', SERVICE, '-n', String(all ? lines : Math.min(lines * 8, 40000)), '--no-pager', '-o', 'short-iso'], { maxBuffer: 64 * 1024 * 1024 }, (err, stdout, stderr) => {
    if (err) return res.status(500).json({ error: 'journal_failed', message: String(stderr || err.message).slice(0, 500) });
    const log = all ? stdout : stdout.split('\n').filter((l) => !/ sudo\[\d+\]: /.test(l)).slice(-lines - 1).join('\n');
    res.json({ service: SERVICE, lines, all, log });
  });
});

// --- security audit ---------------------------------------------------------------
// GET /api/security -> facts + findings (read-only; see lib/security.js)
app.get('/api/security', async (req, res) => {
  res.set('Cache-Control', 'no-store');
  try { res.json(await collectSecurity()); }
  catch (e) { console.error('[security] audit failed:', e); res.status(500).json({ error: 'audit_failed', message: e?.message || 'failed' }); }
});
// GET /api/firewall -> { installed, active, rules: [{ n, to, action, from }], staged: [...] }  (changes are the `firewall` operation)
app.get('/api/firewall', async (req, res) => {
  res.set('Cache-Control', 'no-store');
  try { res.json(await firewallStatus()); }
  catch (e) { res.status(500).json({ error: 'firewall_failed', message: e?.message || 'failed' }); }
});
// POST /api/security/keys/add    { key }                 -> install a public key for root
// POST /api/security/keys/remove { user, fingerprint }   -> remove one authorized key
app.post('/api/security/keys/:action', async (req, res) => {
  const b = req.body || {};
  try {
    if (req.params.action === 'add') return res.json({ ok: true, key: await addKey(b.key) });
    if (req.params.action === 'remove') return res.json({ ok: true, key: await removeKey(String(b.user || ''), String(b.fingerprint || '')) });
    res.status(404).json({ error: 'unknown_action' });
  } catch (e) {
    res.status(e?.status || 500).json({ error: 'key_failed', message: e?.message || 'failed' });
  }
});

// POST /api/security/accounts/remove { user } -> an ordinary account is deleted with its keys (home kept);
//   a service account or a second root-id account has its keys removed and its password locked. Never root.
app.post('/api/security/accounts/remove', async (req, res) => {
  try { res.json({ ok: true, ...(await removeAccount(String(req.body?.user || ''))) }); }
  catch (e) { res.status(e?.status || 500).json({ error: 'account_failed', message: e?.message || 'failed' }); }
});

// --- start an operation -----------------------------------------------------
// POST /api/op/:type   body = operation params
// Returns { jobId } immediately; watch logs via SSE or poll the job.
app.post('/api/op/:type', (req, res) => {
  const type = req.params.type;
  const op = getOperation(type);
  if (!op) return res.status(404).json({ error: 'unknown_operation', type });

  const { ok, errors, clean } = op.validate(req.body || {});
  if (!ok) return res.status(400).json({ error: 'validation_failed', errors });

  const job = enqueue(type, clean, (j, helpers) => op.run(j, helpers, clean).finally(() => { if (['phpupgrade', 'nginxupgrade', 'harden'].includes(type)) refreshPhp(); }));
  res.status(202).json({ jobId: job.id, state: job.state, view: publicView(job) });
});

// --- list jobs --------------------------------------------------------------
app.get('/api/jobs', (req, res) => {
  res.json({ jobs: listJobs() });
});

// --- job status -------------------------------------------------------------
app.get('/api/jobs/:id', (req, res) => {
  const job = getJob(req.params.id);
  if (!job) return res.status(404).json({ error: 'not_found' });
  res.json(publicView(job));
});

// --- job logs (full buffer, JSON) -------------------------------------------
app.get('/api/jobs/:id/logs', (req, res) => {
  const job = getJob(req.params.id);
  if (!job) return res.status(404).json({ error: 'not_found' });
  res.json({ id: job.id, state: job.state, log: job.log });
});

// --- job logs (live stream, SSE) --------------------------------------------
// GET /api/jobs/:id/stream
// Emits event: line   data: {t,stream,line}
//       event: state  data: {state,reason}
// Replays existing log lines first, then streams new ones until terminal.
app.get('/api/jobs/:id/stream', (req, res) => {
  const job = getJob(req.params.id);
  if (!job) return res.status(404).json({ error: 'not_found' });

  res.set({
    'Content-Type': 'text/event-stream',
    'Cache-Control': 'no-cache, no-transform',
    Connection: 'keep-alive',
    'X-Accel-Buffering': 'no', // disable nginx buffering if proxied
  });
  res.flushHeaders?.();

  const send = (event, data) => {
    res.write(`event: ${event}\n`);
    res.write(`data: ${JSON.stringify(data)}\n\n`);
  };

  send('hello', { id: job.id, state: job.state });

  const unsub = subscribe(
    job,
    (entry) => send('line', entry),
    (st) => {
      send('state', st);
      if (['succeeded', 'failed', 'timeout', 'cancelled'].includes(st.state)) {
        // Close the stream once the job is done.
        setTimeout(() => res.end(), 50);
      }
    }
  );

  // Heartbeat so proxies/load balancers don't drop the idle connection.
  const hb = setInterval(() => res.write(': ping\n\n'), 15000);
  hb.unref?.();

  req.on('close', () => {
    clearInterval(hb);
    unsub();
  });
});

// --- cancel a job -----------------------------------------------------------
app.post('/api/jobs/:id/cancel', (req, res) => {
  const result = cancelJob(req.params.id);
  if (!result.ok) return res.status(409).json({ error: 'cannot_cancel', reason: result.reason });
  res.json({ ok: true });
});

// --- 404 + error handlers ---------------------------------------------------
app.use((req, res) => res.status(404).json({ error: 'not_found' }));
// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  console.error('unhandled error:', err);
  res.status(500).json({ error: 'internal_error' });
});

// Credentials files are closed to other users without anyone pressing a button: here, each time the agent
// starts (so "Update all agents" does it everywhere), and by every deploy and update from then on.
closeEnvFiles().then((n) => { if (n) console.log(`[security] closed ${n} .env file(s) to other users`); }).catch(() => {});

const server = app.listen(config.port, config.host, () => {
  console.log(
    `[agent] ${config.serverName} listening on http://${config.host}:${config.port} ` +
      `(allowlist: ${config.allowedIps.length ? config.allowedIps.join(',') : 'ANY'}, ` +
      `concurrency: ${config.maxConcurrentJobs})`
  );
});

// Graceful shutdown
for (const sig of ['SIGINT', 'SIGTERM']) {
  process.on(sig, () => {
    console.log(`\n[agent] ${sig} received, shutting down...`);
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 5000).unref();
  });
}