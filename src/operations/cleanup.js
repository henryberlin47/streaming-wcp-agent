import config from '../config.js';
import { fileURLToPath } from 'node:url';
import { pathExists, run, clearWpCaches } from '../lib/sys.js';
import { readEnv } from '../lib/envfile.js';
import { logger } from '../lib/log.js';

// ============================================================
//  cleanup — DB-level URL rewrite (port of cleanup-urls-site.sh)
// ============================================================
// Rewrites https://<old> -> https://<new> straight in MySQL via an embedded
// PHP engine (PDO, serialize-safe, no WordPress bootstrap) — much faster than
// wp-cli search-replace. Modes: audit (count), replace (write + cache flush),
// verify (recount). Refuses to touch a clone/mobile site (shared DB) unless
// allowClone is set. The interactive 'all' mode is rejected by validate().
//
// The rewrite is of the exact text https://<old>, so https://cdn.<old>/… is NOT
// touched by it. cdnOld + cdnNew add a second pass for that host
// (https://<cdnOld> -> https://<cdnNew>), counted and reported on its own line.
// ============================================================

const ENGINE = fileURLToPath(new URL('./url-cleanup.php', import.meta.url));
const PHP_BIN = process.env.PHP_BIN || '/usr/bin/php';

const normHost = (h) => String(h || '').replace(/^https?:\/\//, '').replace(/\/+$/, '');

// params: { newDomain, oldDomain, mode, cdnOld?, cdnNew?, tables?, allowClone? }
export async function runCleanup(job, helpers, p, opts = {}) {
  const { log, info, ok, warn } = logger(helpers, opts);
  const mode = p.mode;
  const newHost = normHost(p.newDomain);
  const oldHost = normHost(p.oldDomain);
  const tables = Array.isArray(p.tables) ? p.tables.join(' ') : String(p.tables || '');

  if (!newHost || !oldHost) throw new Error('newDomain and oldDomain are required');
  if (newHost === oldHost) throw new Error(`new and old domain are identical (${newHost}) — nothing to do`);

  const NEW_URL = `https://${newHost}`;
  const OLD_URL = `https://${oldHost}`;
  const SRC = `${config.wwwDir}/${newHost}/htdocs/src`;
  const WEBROOT = `${SRC}/web`;
  const ENV_FILE = `${SRC}/.env`;

  if (!(await pathExists(SRC))) throw new Error(`site source dir not found: ${SRC} (is <newDomain> correct?)`);
  if (!(await pathExists(ENV_FILE))) throw new Error(`.env not found: ${ENV_FILE} (needed for DB credentials)`);

  // --- DB credentials from the site's Bedrock .env ---
  const DB_NAME = await readEnv(ENV_FILE, 'DB_NAME');
  const DB_USER = await readEnv(ENV_FILE, 'DB_USER');
  const DB_PASSWORD = await readEnv(ENV_FILE, 'DB_PASSWORD');
  const DB_PREFIX = (await readEnv(ENV_FILE, 'DB_PREFIX')) || 'wp_';
  const DB_SSL = await readEnv(ENV_FILE, 'DB_SSL');
  const rawHost = await readEnv(ENV_FILE, 'DB_HOST');
  if (!DB_NAME || !DB_USER || !rawHost) throw new Error(`missing DB_NAME/DB_USER/DB_HOST in ${ENV_FILE}`);
  const [DB_HOST, DB_PORT = '3306'] = rawHost.includes(':') ? rawHost.split(':') : [rawHost];

  // --- Clone/mobile guard: those share the main site's DB; rewriting would
  //     corrupt the main site's URLs too. Refuse unless explicitly overridden. ---
  const role = String((await readEnv(ENV_FILE, 'SITE_ROLE')) || '').toLowerCase();
  if (!p.allowClone && (role === 'clone' || role === 'mobile')) {
    throw new Error(`SITE_ROLE='${role}' shares the main site's database — refusing URL rewrite (pass allowClone to override)`);
  }

  // What gets rewritten: the site's own URL, then (when asked) its CDN host.
  const passes = [{ what: 'site', from: OLD_URL, to: NEW_URL }];
  if (p.cdnOld && p.cdnNew) passes.push({ what: 'CDN', from: `https://${normHost(p.cdnOld)}`, to: `https://${normHost(p.cdnNew)}` });

  const envFor = (m, pass = passes[0]) => ({
    UC_MODE: m,
    UC_OLD_URL: pass.from, UC_NEW_URL: pass.to,
    UC_DB_HOST: DB_HOST, UC_DB_PORT: String(DB_PORT), UC_DB_NAME: DB_NAME,
    UC_DB_USER: DB_USER, UC_DB_PASSWORD: DB_PASSWORD || '',
    UC_DB_PREFIX: DB_PREFIX, UC_DB_SSL: DB_SSL || '', UC_TABLES: tables,
  });

  const runEngine = async (m, pass, quiet = false) => {
    const r = await run(helpers, PHP_BIN, [ENGINE], { env: envFor(m, pass), quiet });
    if (r.code !== 0) throw new Error(`cleanup engine failed (${m}): ${(r.stderr || r.stdout).trim()}`);
    return r.stdout;
  };
  const field = (out, name) => {
    const m = new RegExp(`^SUMMARY .*${name}=(\\d+)`, 'm').exec(out);
    return m ? parseInt(m[1], 10) : 0;
  };

  // Preflight: confirm the DB is reachable and show the current home URL.
  let home = '(unknown)';
  try {
    const r = await run(helpers, PHP_BIN, [ENGINE], { env: envFor('home'), quiet: true });
    if (r.code !== 0) throw new Error((r.stderr || r.stdout).trim());
    home = r.stdout.trim() || '(unknown)';
  } catch (e) {
    throw new Error(`cannot reach ${DB_NAME} @ ${DB_HOST}:${DB_PORT} — ${e.message}`);
  }
  info(`DB ${DB_NAME} @ ${DB_HOST}:${DB_PORT}  ·  home=${home}`);
  for (const pass of passes) info(`${pass.what}: ${pass.from} -> ${pass.to}  ·  mode=${mode}  ·  engine=direct SQL (serialize-safe)`);
  if (mode !== 'audit' && mode !== 'replace' && mode !== 'verify') throw new Error(`unsupported mode over API: ${mode}`);

  for (const pass of passes) {
    if (mode === 'audit') {
      const out = await runEngine('audit', pass);
      ok(`${pass.what}: ${field(out, 'matched')} row(s) contain ${pass.from}`);
    } else if (mode === 'replace') {
      const out = await runEngine('replace', pass);
      const skipped = field(out, 'skipped');
      ok(`${pass.what}: ${field(out, 'updated')} row(s) rewritten, ${field(out, 'serialized')} serialized`);
      if (skipped) {
        warn(`${skipped} row(s) held serialized objects/back-references and were SKIPPED — they still contain ${pass.from}; review by hand.`);
      }
    } else {
      const n = field(await runEngine('audit', pass), 'matched');
      if (n === 0) ok(`${pass.what} verified: 0 remaining rows contain ${pass.from}.`);
      else warn(`${pass.what}: ${n} row(s) still contain ${pass.from} — re-run replace, or review skipped rows.`);
    }
  }
  if (mode === 'replace') {
    const cache = await clearWpCaches(helpers, SRC, WEBROOT);
    ok(`cache: rocket ${cache.rocketOk ? 'cleared' : 'skipped'}, object ${cache.objectFlushed ? 'flushed' : 'skipped'}`);
    ok('Replace + flush complete.');
  }

  log(`Cleanup (${mode}) done for ${newHost}`);
}

