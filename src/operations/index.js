import { runDelete } from './delete.js';
import { runCleanup } from './cleanup.js';
import { runUpdate } from './update.js';
import { runAlias } from './alias.js';
import { runDeploy } from './deploy.js';
import { runCdn } from './cdn.js';
import { runSsl } from './ssl.js';
import { runPurge } from './purge.js';
import { runMigrate } from './migrate.js';
import { runSelfUpdate, runReboot } from './selfupdate.js';
import { runSshCheck } from './sshcheck.js';
import { APP_REPO_DEFAULT } from '../lib/siteConfig.js';
import { tunePhpNow, WWW_MODES, setSiteCron } from '../lib/site.js';
import { runWww } from './www.js';
import { runSecrets, runRotateKey, SECRET_KEYS } from './secrets.js';
import { runDbBackup, runDbRestore } from './dbbackup.js';
import { runScan } from './scan.js';
import { runPhpUpgrade } from './phpupgrade.js';
import { runNginxUpgrade } from './nginxupgrade.js';
import { runDbCreds } from './dbcreds.js';
import { runHarden, ACTIONS as HARDEN_ACTIONS } from './harden.js';
import { validAddress } from '../lib/proxies.js';
import { runFirewall, validateFirewall } from './firewall.js';
import { runSshAccess, validateSshAccess } from './sshaccess.js';
import { readS3Params } from '../lib/s3.js';
import { KINDS as BACKUP_KINDS } from './dbbackup.js';
import { checkCertPair } from '../lib/cert.js';
import { logger } from '../lib/log.js';
import { setEnv } from '../lib/envfile.js';
import { pathExists } from '../lib/sys.js';
import config from '../config.js';

// ============================================================
//  Operation registry
// ============================================================
// Each operation defines:
//   - validate(params) -> { ok, errors[], clean }   (never trust the network)
//   - run(job, helpers, params)                       (the actual work)
//
// The `run` bodies below are STUBS. They currently shell out to the existing
// scripts as a placeholder so the pipeline is testable end-to-end, but they are
// the seam where you port each script's logic into JS incrementally. Replace the
// runProcess(...) call in each with native steps (WordOps calls, .env writing,
// nginx/cron, API calls) as you go. The param schemas are already the real
// contract the control panel will use.
//
// SECURITY: validation is the injection boundary. Domains/branches are checked
// against strict patterns so nothing dangerous reaches a shell even via the
// placeholder script calls. Keep these strict as you port.
// ============================================================

// --- validation primitives -------------------------------------------------

const DOMAIN_RE = /^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$/i;
// git branch: no spaces, no shell metachars, no leading dash
const BRANCH_RE = /^(?!-)[A-Za-z0-9._\/-]{1,200}$/;
const ROOT_RE = DOMAIN_RE;
const MODE_RE = /^(audit|replace|verify|all)$/;

// `git clone` executes `ext::` transports and honours leading-dash options by
// design, and the agent runs as root — so an arbitrary repo URL is root code
// execution. Only known repos are ever cloned. shell:false does not help here.
const REPO_ALLOWLIST = new Set([
  APP_REPO_DEFAULT,
  ...(process.env.AGENT_REPO_ALLOWLIST || '').split(',').map((s) => s.trim()).filter(Boolean),
]);
function optRepo(errors, repo) {
  if (repo == null || repo === '') return;
  if (typeof repo !== 'string' || !REPO_ALLOWLIST.has(repo)) {
    errors.push('repo is not an allowed repository (set AGENT_REPO_ALLOWLIST to permit it)');
  }
}

// Hostnames are case-insensitive and are routinely pasted with a scheme and/or
// a trailing path ("https://Example.COM/"). Normalise instead of rejecting.
export function normDomain(v) {
  return String(v ?? '')
    .trim()
    .replace(/^[A-Za-z][A-Za-z0-9+.-]*:\/\//, '') // strip scheme
    .replace(/\/.*$/, '')                          // drop path / trailing slash
    .toLowerCase();
}

// Every domain-ish parameter, normalised the same way across all operations.
const DOMAIN_FIELDS = ['domain', 'root', 'delete', 'newDomain', 'oldDomain', 'aliasDomain', 'mainDomain'];
// Case-SENSITIVE values: git branches and MySQL identifiers must not be
// lower-cased, so these are only trimmed.
const TRIM_FIELDS = ['branch', 'repo', 'mode', 'destServer', 'destDb', 'file', 'cdnPrefix'];

function sanitize(p) {
  const out = { ...p };
  for (const k of DOMAIN_FIELDS) if (typeof out[k] === 'string') out[k] = normDomain(out[k]);
  for (const k of TRIM_FIELDS) if (typeof out[k] === 'string') out[k] = out[k].trim();
  // "owner/name" (as the site list shows it) means the GitHub SSH URL — the
  // allowlist is still checked against the expanded form.
  if (typeof out.repo === 'string' && /^[\w.-]+\/[\w.-]+$/.test(out.repo)) out.repo = `git@github.com:${out.repo.replace(/\.git$/, '')}.git`;
  return out;
}

function isDomain(v) {
  return typeof v === 'string' && DOMAIN_RE.test(v);
}
function reqDomain(errors, name, v) {
  if (!isDomain(v)) errors.push(`${name} must be a valid domain`);
}
function optWww(errors, v) {
  if (v != null && !WWW_MODES.includes(v)) errors.push(`www must be one of: ${WWW_MODES.join(', ')}`);
}
function optBranch(errors, v) {
  if (v != null && !BRANCH_RE.test(v)) errors.push('branch has invalid characters');
}

// ============================================================
//  deploy
// ============================================================
const deploy = {
  name: 'deploy',
  // params: { domain, root, delete?, branch?, repo?, cleanup? }
  validate(p = {}) {
    p = sanitize(p);
    const errors = [];
    reqDomain(errors, 'domain', p.domain);
    // root is REQUIRED over the API: there's no interactive DB selector, so DB
    // creds + CDN_PREFIX must be resolvable from the map by root domain.
    if (!p.root) errors.push('root is required (API deploys resolve DB creds from the map)');
    else if (!ROOT_RE.test(p.root)) errors.push('root must be a valid domain');
    if (p.delete != null && !isDomain(p.delete)) errors.push('delete must be a valid domain');
    if (p.delete && p.delete === p.domain) errors.push('delete cannot equal domain');
    optBranch(errors, p.branch);
    optRepo(errors, p.repo);
    optWww(errors, p.www);
    const clean = {
      www: p.www || null,   // WWW preference; null = keep the site's / default (nonwww)
      domain: p.domain,
      root: p.root || null,
      delete: p.delete || null,
      branch: p.branch || null,
      repo: p.repo || null,
      cleanup: !!p.cleanup, // rewrite cloned old->new URLs during rotation
      force: !!p.force,     // replace an already-deployed site (its htdocs is kept as .bak)
      backup: !!p.backup,   // standby copy: same DB + code, cron inert until the primary is down
    };
    return { ok: errors.length === 0, errors, clean };
  },
  async run(job, helpers, p) {
    // Native JS implementation — no longer shells out.
    await runDeploy(job, helpers, p);
  },
};

// ============================================================
//  update
// ============================================================
const update = {
  name: 'update',
  // params: { domain, branch?, repo? }  — branch/repo switch the live site's checkout
  validate(p = {}) {
    p = sanitize(p);
    const errors = [];
    reqDomain(errors, 'domain', p.domain);
    optBranch(errors, p.branch);
    optRepo(errors, p.repo);
    return { ok: errors.length === 0, errors, clean: { domain: p.domain, branch: p.branch || null, repo: p.repo || null } };
  },
  async run(job, helpers, p) {
    // Native JS implementation — no longer shells out.
    await runUpdate(job, helpers, p);
  },
};

// ============================================================
//  delete
// ============================================================
const del = {
  name: 'delete',
  // params: { domain, confirm: true }
  validate(p = {}) {
    p = sanitize(p);
    const errors = [];
    reqDomain(errors, 'domain', p.domain);
    // Require an explicit confirm flag in the request body so a stray call can't
    // wipe a site. This replaces the script's interactive YES prompt.
    if (p.confirm !== true) errors.push('confirm:true is required to delete a site');
    return { ok: errors.length === 0, errors, clean: { domain: p.domain } };
  },
  async run(job, helpers, p) {
    // Native JS implementation — no longer shells out to delete-streaming-site.sh.
    await runDelete(job, helpers, p);
  },
};

// ============================================================
//  alias
// ============================================================
const alias = {
  name: 'alias',
  // params: { aliasDomain, mainDomain, branch?, repo? }
  validate(p = {}) {
    p = sanitize(p);
    const errors = [];
    reqDomain(errors, 'aliasDomain', p.aliasDomain);
    reqDomain(errors, 'mainDomain', p.mainDomain);
    if (p.aliasDomain && p.mainDomain && p.aliasDomain === p.mainDomain) {
      errors.push('aliasDomain and mainDomain must differ');
    }
    optBranch(errors, p.branch);
    optRepo(errors, p.repo);
    optWww(errors, p.www);
    const clean = {
      www: p.www || null,
      aliasDomain: p.aliasDomain,
      mainDomain: p.mainDomain,
      branch: p.branch || null,
      repo: p.repo || null,
      force: !!p.force, // replace an already-deployed alias (its htdocs is kept as .bak)
      backup: !!p.backup,
    };
    return { ok: errors.length === 0, errors, clean };
  },
  async run(job, helpers, p) {
    // Native JS implementation — no longer shells out.
    await runAlias(job, helpers, p);
  },
};

// ============================================================
//  cleanup
// ============================================================
const cleanup = {
  name: 'cleanup',
  // params: { newDomain, oldDomain, mode?, cdnOld?, cdnNew? }
  //   cdnOld + cdnNew: also rewrite https://<cdnOld> -> https://<cdnNew> (the site
  //   rewrite matches https://<oldDomain> exactly, so a cdn. host is not covered by it)
  validate(p = {}) {
    p = sanitize(p);
    const errors = [];
    reqDomain(errors, 'newDomain', p.newDomain);
    reqDomain(errors, 'oldDomain', p.oldDomain);
    if (p.cdnOld || p.cdnNew) {
      reqDomain(errors, 'cdnOld', p.cdnOld);
      reqDomain(errors, 'cdnNew', p.cdnNew);
      if (p.cdnOld && p.cdnOld === p.cdnNew) errors.push('cdnOld and cdnNew must differ');
      // rewriting the live site's own host (or the host the first pass already handles) is never what was meant
      if (p.cdnOld && (p.cdnOld === p.newDomain || p.cdnOld === p.oldDomain)) errors.push('cdnOld must be the CDN host, not the site domain');
    }
    if (p.newDomain && p.oldDomain && p.newDomain === p.oldDomain) {
      errors.push('newDomain and oldDomain must differ');
    }
    let mode = p.mode || 'replace'; // API default: no interactive confirm
    if (!MODE_RE.test(mode)) errors.push('mode must be audit|replace|verify|all');
    // 'all' includes an interactive confirm — reject it over the API; use
    // 'replace' (does the work without prompting) or 'audit' (dry run).
    if (mode === 'all') errors.push("mode 'all' is interactive; use 'replace' or 'audit' over the API");
    return { ok: errors.length === 0, errors, clean: { newDomain: p.newDomain, oldDomain: p.oldDomain, mode, cdnOld: p.cdnOld || null, cdnNew: p.cdnNew || null } };
  },
  async run(job, helpers, p) {
    // Native JS implementation — no longer shells out.
    await runCleanup(job, helpers, p);
  },
};

// ============================================================
//  cdn — re-register cdn.<domain> (retry for a failed CDN step)
// ============================================================
const cdn = {
  name: 'cdn',
  // params: { domain }
  validate(p = {}) {
    p = sanitize(p);
    const errors = [];
    reqDomain(errors, 'domain', p.domain);
    return { ok: errors.length === 0, errors, clean: { domain: p.domain } };
  },
  async run(job, helpers, p) {
    await runCdn(job, helpers, p);
  },
};

// ============================================================
//  ssl — re-issue Let's Encrypt cert (retry for a failed SSL step)
// ============================================================
const ssl = {
  name: 'ssl',
  // params: { domain }              -> re-issue Let's Encrypt
  //         { domain, cert, key }   -> install a pasted certificate (PEM)
  validate(p = {}) {
    p = sanitize(p);
    const errors = [];
    reqDomain(errors, 'domain', p.domain);
    if (p.cert == null && p.key == null) return { ok: errors.length === 0, errors, clean: { domain: p.domain } };
    // Checked here, not just in the job, so a bad paste is a 400 the dialog can
    // show at once rather than a failed operation to go and read.
    if (!errors.length) errors.push(...checkCertPair({ cert: p.cert, key: p.key, domain: p.domain }).errors);
    return { ok: errors.length === 0, errors, clean: { domain: p.domain, cert: p.cert, key: p.key } };
  },
  async run(job, helpers, p) {
    await runSsl(job, helpers, p);
  },
};

// ============================================================
//  cron — switch a site's cron on/off (backup sites: on only while the primary is down)
// ============================================================
const cron = {
  name: 'cron',
  // params: { domain, active: boolean }
  validate(p = {}) {
    p = sanitize(p);
    const errors = [];
    reqDomain(errors, 'domain', p.domain);
    if (typeof p.active !== 'boolean') errors.push('active must be true or false');
    return { ok: errors.length === 0, errors, clean: { domain: p.domain, active: p.active } };
  },
  async run(job, helpers, p) {
    const { step, ok } = logger(helpers);
    step(`Cron for ${p.domain}: ${p.active ? 'ON' : 'OFF'}`);
    const state = await setSiteCron(helpers, p.domain, p.active);
    ok(`cron is ${state} for ${p.domain}`);
  },
};

// ============================================================
//  root — set SITE_ROOT_DOMAIN on a site deployed before it was recorded
// ============================================================
const root = {
  name: 'root',
  // params: { domain, root }
  validate(p = {}) {
    p = sanitize(p);
    const errors = [];
    reqDomain(errors, 'domain', p.domain);
    reqDomain(errors, 'root', p.root);
    return { ok: errors.length === 0, errors, clean: { domain: p.domain, root: p.root } };
  },
  async run(job, helpers, p) {
    const { step, ok } = logger(helpers);
    const env = `${config.wwwDir}/${p.domain}/htdocs/src/.env`;
    step(`Root domain for ${p.domain}`);
    if (!(await pathExists(env))) throw new Error(`${p.domain} is not deployed on this server (no ${env})`);
    await setEnv(env, 'SITE_ROOT_DOMAIN', p.root);
    ok(`SITE_ROOT_DOMAIN=${p.root}`);
  },
};

// ============================================================
//  firewall — manage ufw: { action: allow|delete|enable|disable, … }
// ============================================================
const firewall = {
  name: 'firewall',
  validate: validateFirewall,
  async run(job, helpers, p) {
    await runFirewall(job, helpers, p);
  },
};

// ============================================================
//  harden — apply security fixes from the audit: { actions: [...] }
// ============================================================
const harden = {
  name: 'harden',
  validate(p = {}) {
    const actions = Array.isArray(p.actions) ? [...new Set(p.actions.map(String))] : [];
    const bad = actions.filter((a) => !HARDEN_ACTIONS.includes(a));
    const errors = actions.length > 0 && bad.length === 0 ? [] : [`actions must be one or more of: ${HARDEN_ACTIONS.join(', ')}`];
    // optional: the panel's allowlist, stored before the actions run
    let allowlist;
    if (p.allowlist !== undefined) {
      const raw = Array.isArray(p.allowlist) ? p.allowlist : [null];
      const wrong = raw.filter((x) => !validAddress(x));
      if (wrong.length || raw.length > 100) errors.push(`allowlist must be up to 100 IP addresses or networks${wrong.length ? ` (not valid: ${wrong.map(String).slice(0, 3).join(', ')})` : ''}`);
      else allowlist = raw.map(validAddress);
    }
    return { ok: errors.length === 0, errors, clean: { actions, ...(allowlist && { allowlist }) } };
  },
  async run(job, helpers, p) {
    await runHarden(job, helpers, p);
  },
};

// ============================================================
//  dbcreds — re-pull a live site's DB credentials from the map: { domain }
// ============================================================
const dbcreds = {
  name: 'dbcreds',
  validate(p = {}) {
    p = sanitize(p);
    const errors = [];
    reqDomain(errors, 'domain', p.domain);
    return { ok: errors.length === 0, errors, clean: { domain: p.domain } };
  },
  async run(job, helpers, p) {
    await runDbCreds(job, helpers, p);
  },
};

// ============================================================
//  www — a live site's WWW preference: nonwww | www | off
// ============================================================
const www = {
  name: 'www',
  // params: { domain, mode }
  validate(p = {}) {
    p = sanitize(p);
    const errors = [];
    reqDomain(errors, 'domain', p.domain);
    if (!WWW_MODES.includes(p.mode)) errors.push(`mode must be one of: ${WWW_MODES.join(', ')}`);
    return { ok: errors.length === 0, errors, clean: { domain: p.domain, mode: p.mode } };
  },
  async run(job, helpers, p) {
    await runWww(job, helpers, p);
  },
};

// ============================================================
//  purge — clear a site's WP Rocket + object caches
// ============================================================
const purge = {
  name: 'purge',
  // params: { domain }
  validate(p = {}) {
    p = sanitize(p);
    const errors = [];
    reqDomain(errors, 'domain', p.domain);
    return { ok: errors.length === 0, errors, clean: { domain: p.domain } };
  },
  async run(job, helpers, p) {
    await runPurge(job, helpers, p);
  },
};

// ============================================================
//  phpupgrade — apply PHP package updates (patch releases), restart fpm (no params)
// ============================================================
const phpupgrade = {
  name: 'phpupgrade',
  validate() {
    return { ok: true, errors: [], clean: {} };
  },
  async run(job, helpers) {
    await runPhpUpgrade(job, helpers);
  },
};

// ============================================================
//  nginxupgrade — apply nginx package updates, restart nginx (no params)
// ============================================================
const nginxupgrade = {
  name: 'nginxupgrade',
  validate() {
    return { ok: true, errors: [], clean: {} };
  },
  async run(job, helpers) {
    await runNginxUpgrade(job, helpers);
  },
};

// ============================================================
//  scan — ClamAV malware scan of a site's files (report downloadable afterwards)
// ============================================================
const scan = {
  name: 'scan',
  // params: { domain }
  validate(p = {}) {
    p = sanitize(p);
    const errors = [];
    reqDomain(errors, 'domain', p.domain);
    return { ok: errors.length === 0, errors, clean: { domain: p.domain } };
  },
  async run(job, helpers, p) {
    await runScan(job, helpers, p);
  },
};

// ============================================================
//  sshcheck — can root read the private repos on GitHub? (read-only, no params)
// ============================================================
const sshcheck = {
  name: 'sshcheck',
  validate() {
    return { ok: true, errors: [], clean: {} };
  },
  async run(job, helpers) {
    await runSshCheck(job, helpers);
  },
};

// ============================================================
//  tunephp — apply scripts/tune-php.sh to every PHP version now (no params)
// ============================================================
const tunephp = {
  name: 'tunephp',
  validate() {
    return { ok: true, errors: [], clean: {} };
  },
  async run(job, helpers) {
    const { step, info, ok } = logger(helpers);
    step('Tune PHP-FPM (every installed version)');
    await tunePhpNow(helpers, { info, ok });
  },
};

// ============================================================
//  dbbackup / dbrestore — database backups in DigitalOcean Spaces
// ============================================================
const intIn = (errors, name, v, max) => {
  if (v == null || v === '') return 0;
  const n = Number(v);
  if (!Number.isInteger(n) || n < 0 || n > max) { errors.push(`${name} must be a whole number from 0 to ${max}`); return 0; }
  return n;
};
const dbbackup = {
  name: 'dbbackup',
  // params: { s3Endpoint, s3Region, s3Bucket, s3Key, s3Secret, prefix?, kind?: scheduled|manual, roots?: [domain], keepLast?, maxAgeDays? }
  validate(p = {}) {
    const errors = [];
    const s3 = readS3Params(p, errors);
    let roots = null;
    if (p.roots != null) {
      if (!Array.isArray(p.roots) || p.roots.length > 2000) errors.push('roots must be a list of root domains');
      else {
        roots = p.roots.map((r) => normDomain(r));
        if (roots.some((r) => !isDomain(r))) errors.push('roots must all be valid domains');
      }
    }
    const keepLast = intIn(errors, 'keepLast', p.keepLast, 1000);
    const maxAgeDays = intIn(errors, 'maxAgeDays', p.maxAgeDays, 3650);
    const kind = p.kind == null ? 'scheduled' : p.kind;
    if (!BACKUP_KINDS.includes(kind)) errors.push(`kind must be ${BACKUP_KINDS.join(' or ')}`);
    return { ok: errors.length === 0, errors, clean: { ...s3, kind, roots: roots && roots.length ? roots : null, keepLast, maxAgeDays } };
  },
  async run(job, helpers, p) {
    await runDbBackup(job, helpers, p);
  },
};
const dbrestore = {
  name: 'dbrestore',
  // params: { s3…, prefix?, key, root, confirm: <target database name>, safety?: boolean }
  validate(p = {}) {
    const errors = [];
    const s3 = readS3Params(p, errors);
    const key = String(p.key || '');
    if (!/^[A-Za-z0-9._\/-]{1,500}\.sql\.gz$/.test(key) || key.split('/').includes('..')) errors.push('key must be a backup object (….sql.gz)');
    const root = normDomain(p.root);
    reqDomain(errors, 'root', root);
    const confirm = String(p.confirm || '');
    if (!DB_NAME_RE.test(confirm)) errors.push('confirm must be the name of the database being overwritten');
    return { ok: errors.length === 0, errors, clean: { ...s3, key, root, confirm, safety: p.safety !== false } };
  },
  async run(job, helpers, p) {
    await runDbRestore(job, helpers, p);
  },
};

// ============================================================
//  secrets — rotate deploy secrets: { ADVMO_DOS_KEY?, …, sites?: boolean }
// ============================================================
const secrets = {
  name: 'secrets',
  validate(p = {}) {
    const errors = [];
    const clean = { sites: p.sites !== false };
    let n = 0;
    for (const k of SECRET_KEYS) {
      if (p[k] == null || p[k] === '') continue;
      if (typeof p[k] !== 'string' || p[k].length > 500 || /[\r\n]/.test(p[k])) { errors.push(`${k} must be a single-line string`); continue; }
      clean[k] = p[k]; n++;
    }
    if (!n) errors.push(`give at least one of: ${SECRET_KEYS.join(', ')}`);
    return { ok: errors.length === 0, errors, clean };
  },
  async run(job, helpers, p) {
    await runSecrets(job, helpers, p);
  },
};

// ============================================================
//  rotatekey — replace the agent's bearer token: { token }
// ============================================================
const rotatekey = {
  name: 'rotatekey',
  validate(p = {}) {
    // same floor as startup (config.js), and nothing an env file could trip on
    const ok = typeof p.token === 'string' && /^[A-Za-z0-9_-]{32,200}$/.test(p.token);
    return { ok, errors: ok ? [] : ['token must be 32-200 characters of A-Z a-z 0-9 _ -'], clean: { token: p.token } };
  },
  async run(job, helpers, p) {
    await runRotateKey(job, helpers, p);
  },
};

// ============================================================
//  sshaccess — the SSH port and who may reach it: { port?, sources? }
// ============================================================
const sshaccess = {
  name: 'sshaccess',
  validate: validateSshAccess,
  async run(job, helpers, p) {
    await runSshAccess(job, helpers, p);
  },
};

// ============================================================
//  reboot — restart the whole server (no params)
// ============================================================
const reboot = {
  name: 'reboot',
  validate() {
    return { ok: true, errors: [], clean: {} };
  },
  async run(job, helpers) {
    await runReboot(job, helpers);
  },
};

// ============================================================
//  selfupdate — git pull this agent + restart it (no params)
// ============================================================
const selfupdate = {
  name: 'selfupdate',
  validate() {
    return { ok: true, errors: [], clean: {} };
  },
  async run(job, helpers) {
    await runSelfUpdate(job, helpers);
  },
};

// ============================================================
//  migrate — move/clone a domain's database to another DB server
// ============================================================
const MIGRATE_MODE_RE = /^(dump|import|pipe|all)$/;
// A database name: letters, digits, _ and - (real ones here look like
// "socolivetv1-co"). It is only ever passed as a separate command argument or
// inside backticks, so a hyphen is safe; what must be kept out is a backtick, a
// space or quote, and a LEADING hyphen (mysql would read that as an option).
const DB_NAME_RE = /^[A-Za-z0-9_][A-Za-z0-9_-]{0,63}$/;
const SERVER_LABEL_RE = /^[A-Za-z0-9._-]{1,64}$/;
const CDN_PREFIX_RE = /^[A-Za-z0-9-]{1,64}$/;

const migrate = {
  name: 'migrate',
  // params: { domain, destServer, mode?, destDb?, file?, newDomain?, cdnPrefix? }
  validate(p = {}) {
    p = sanitize(p);
    const errors = [];
    reqDomain(errors, 'domain', p.domain);
    if (!p.destServer) errors.push('destServer is required');
    else if (!SERVER_LABEL_RE.test(p.destServer)) errors.push('destServer has invalid characters');

    const mode = p.mode || 'all';
    if (!MIGRATE_MODE_RE.test(mode)) errors.push('mode must be dump|import|pipe|all');

    if (p.destDb && !DB_NAME_RE.test(p.destDb)) errors.push('destDb may only contain letters, digits, _ and - (and must not start with -)');
    if (mode === 'import' && !p.file) errors.push('import mode requires file (path to a dump)');
    if (p.file && !/^\/[\w./-]+$/.test(p.file)) errors.push('file must be an absolute path');
    if (p.newDomain && !isDomain(p.newDomain)) errors.push('newDomain must be a valid domain');
    if (p.cdnPrefix && !CDN_PREFIX_RE.test(p.cdnPrefix)) errors.push('cdnPrefix has invalid characters');
    // A move keeps the DB name; registering it would point the map at the new
    // server while the live .env still writes to the old one.
    if (p.newDomain && !p.destDb) errors.push('newDomain applies to a clone: destDb is required and must differ from the source');

    return {
      ok: errors.length === 0,
      errors,
      clean: {
        domain: p.domain,
        destServer: p.destServer,
        mode,
        destDb: p.destDb || null,
        file: p.file || null,
        newDomain: p.newDomain || null,
        cdnPrefix: p.cdnPrefix || null,
      },
    };
  },
  async run(job, helpers, p) {
    await runMigrate(job, helpers, p);
  },
};

// ---------------------------------------------------------------------------

export const operations = { deploy, update, delete: del, alias, cleanup, cdn, ssl, purge, migrate, selfupdate, reboot, sshcheck, tunephp, www, cron, root, dbcreds, harden, firewall, sshaccess, secrets, rotatekey, dbbackup, dbrestore, scan, phpupgrade, nginxupgrade };

export function getOperation(type) {
  return operations[type] || null;
}