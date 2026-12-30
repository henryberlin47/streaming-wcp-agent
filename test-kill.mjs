// Kill (or the time limit) must END an operation, not only mark it cancelled: the
// runner used to carry on with its next step — a killed backup dumped the remaining
// databases, a restore killed while downloading went on to import, and a killed
// delete went on to remove the site's files.
import assert from 'node:assert';
import fs from 'node:fs'; import os from 'node:os'; import path from 'node:path'; import http from 'node:http';

const base = fs.mkdtempSync(path.join(os.tmpdir(), 'kill-'));
const at = (...p) => path.join(base, ...p);
for (const d of ['bin', 'www', 'nginx/conf.d', 'nginx/sites-available', 'certs']) fs.mkdirSync(at(d), { recursive: true });
const calls = at('calls');
const ran = () => (fs.existsSync(calls) ? fs.readFileSync(calls, 'utf8') : '');
const stub = (n, body) => fs.writeFileSync(at('bin', n), `#!/bin/bash\necho "${n} $*" >> "${calls}"\n${body}\n`, { mode: 0o755 });
const db = (n) => ({ DB_HOST: '10.0.0.1:3306', DB_NAME: n, DB_USER: 'app', DB_PASSWORD: 'x' });
stub('git', `dir="\${@: -1}"; mkdir -p "$dir"; echo '${JSON.stringify({ 'a.tv': db('a_db'), 'b.tv': db('b_db') })}' > "$dir/domain-map.json"; echo '{"db1":{"host":"10.0.0.1","port":3306}}' > "$dir/servers.json"`);
stub('mysql', 'exit 0');
stub('mysqldump', '[ "$1" = --version ] && exit 0; echo "-- half a dump"; exec sleep 20');
stub('wo', 'exec sleep 20');
stub('nginx', 'exec sleep 20');
stub('systemctl', 'exit 0');
Object.assign(process.env, { PATH: `${at('bin')}:${process.env.PATH}`, BACKUP_DIR: at('work'), AGENT_WWW_DIR: at('www'), AGENT_CRON_DIR: at('cron'), AGENT_NGINX_DIR: at('nginx'), AGENT_CERT_DIR: at('certs') });

// a Spaces that starts to send the backup and finishes only when told to
const seen = []; let finish;
const spaces = http.createServer((req, res) => { seen.push(req.method); req.resume(); res.writeHead(200); res.write('partial'); finish = () => res.end(); });
await new Promise((r) => spaces.listen(0, '127.0.0.1', r));
const S3 = { s3Endpoint: `http://127.0.0.1:${spaces.address().port}`, s3Region: 'sgp1', s3Bucket: 'backups', s3Key: 'K', s3Secret: 'S', prefix: 'wcp' };

const { enqueue, cancelJob, STATE } = await import('./src/jobs.js');
const { operations } = await import('./src/operations/index.js');
const { installCustomCert } = await import('./src/lib/cert.js');
const until = async (what, ok) => { for (const t0 = Date.now(); !ok(); ) { if (Date.now() - t0 > 4000) throw new Error(`waited too long for: ${what}\n${ran()}`); await new Promise((r) => setTimeout(r, 20)); } };

// Start it, press Kill once `when` is true, and wait for the RUNNER itself to end.
async function killed(type, run, when) {
  fs.rmSync(calls, { force: true });
  let over = false;
  const job = enqueue(type, {}, (j, h) => { const p = run(j, h); p.then(() => { over = true; }, () => { over = true; }); return p; });
  await until(`${type} to get going`, when);
  assert.deepEqual(cancelJob(job.id), { ok: true });
  finish?.();
  await until(`the killed ${type} to end`, () => over);
  assert.equal(job.state, STATE.CANCELLED);
}
const op = (type, params) => { const v = operations[type].validate(params); assert.ok(v.ok, v.errors?.join()); return (j, h) => operations[type].run(j, h, v.clean); };

await killed('dbbackup', op('dbbackup', S3), () => /mysqldump --def.* a_db/.test(ran()));
assert.ok(!/ b_db/.test(ran()), 'the next database is not touched');
assert.deepEqual(seen, [], 'nothing is uploaded');
assert.deepEqual(fs.readdirSync(at('work')), [], 'no half dump is left behind');
console.log('1. a killed backup stops: no further database, no upload, no leftover file');

await killed('dbrestore', op('dbrestore', { ...S3, key: 'wcp/db1/a_db/manual/a_db_1.sql.gz', root: 'a.tv', confirm: 'a_db', safety: false }), () => seen.length === 1);
assert.ok(!/mysql .*--force/.test(ran()), 'NOTHING is imported after a kill');
assert.deepEqual(fs.readdirSync(at('work')), []);
console.log('2. a restore killed while downloading never imports');

const file = at('www', 'site.com', 'htdocs', 'index.php');
fs.mkdirSync(path.dirname(file), { recursive: true }); fs.writeFileSync(file, 'x');
await killed('delete', op('delete', { domain: 'site.com', confirm: true }), () => /wo site list/.test(ran()));
assert.ok(fs.existsSync(file), 'the files of the site are still there');
console.log('3. a delete killed before the files are removed leaves them');

fs.mkdirSync(at('www', 'site.com', 'conf', 'nginx'), { recursive: true });
const ssl = at('www', 'site.com', 'conf', 'nginx', 'ssl.conf'); fs.writeFileSync(ssl, 'OLD');
const quiet = { info() {}, ok() {}, warn() {} };
await killed('ssl', (j, h) => installCustomCert(h, { domain: 'site.com', fullchain: 'C', key: 'K' }, quiet), () => /nginx -t/.test(ran()));
assert.equal(fs.readFileSync(ssl, 'utf8'), 'OLD', 'an untested config is taken out again');
console.log('4. a kill during the nginx test still puts the old config back');

console.log('\nPASS: Kill ends the operation');
fs.rmSync(base, { recursive: true, force: true });
process.exit(0);
