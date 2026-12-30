// A database backup (hours) must not leave other operations "pending": it has its
// own slot. Site work stays one at a time, a second backup waits for the first, a
// restart is refused while a backup runs, and a backup and a restore never overlap.
import assert from 'node:assert';
const { enqueue, getJob, cancelJob, STATE } = await import('./src/jobs.js');
const { requireEmptyQueue } = await import('./src/operations/selfupdate.js');
const { runDbBackup, runDbRestore } = await import('./src/operations/dbbackup.js');

const until = async (job, state) => {
  const t0 = Date.now();
  while (getJob(job.id).state !== state) {
    if (Date.now() - t0 > 3000) throw new Error(`${job.type} stuck in '${getJob(job.id).state}', wanted '${state}'`);
    await new Promise((r) => setTimeout(r, 10));
  }
};
const held = (type) => { let end; const p = new Promise((r) => { end = r; }); return Object.assign(enqueue(type, {}, () => p), { end }); };

const backup = held('dbbackup');
const deploy = held('deploy');
assert.equal(backup.state, STATE.RUNNING);
assert.equal(deploy.state, STATE.RUNNING, 'a deploy starts at once while a backup runs');
const update = held('update');
const backup2 = held('dbbackup');
assert.equal(update.state, STATE.QUEUED, 'site work is still one at a time');
assert.equal(backup2.state, STATE.QUEUED, 'one backup at a time');
console.log('1. a deploy runs beside a backup; each lane is still one at a time');

deploy.end(); await until(update, STATE.RUNNING);
assert.equal(backup2.state, STATE.QUEUED, 'a finished deploy frees no backup slot');
update.end(); await until(update, STATE.SUCCEEDED);
backup.end(); await until(backup2, STATE.RUNNING);
console.log('2. each lane starts its own next job');

assert.throws(() => requireEmptyQueue({ id: 'x' }), /1 other job\(s\) queued or running \(dbbackup\)/, 'a restart would kill the backup');
await assert.rejects(() => runDbRestore({ id: 'x' }, {}, {}), /a backup is running/);
cancelJob(backup2.id); await until(backup2, STATE.CANCELLED);
requireEmptyQueue({ id: 'x' });
const restore = held('dbrestore');
await assert.rejects(() => runDbBackup({ id: 'x' }, {}, {}), /a restore is running/);
restore.end(); await until(restore, STATE.SUCCEEDED);
console.log('3. restart and restore are refused while a backup runs, and a backup while a restore does');

// 4) apt run by any operation must not let needrestart restart this agent under a backup
const { run } = await import('./src/lib/sys.js');
assert.equal((await run({}, 'sh', ['-c', 'echo $NEEDRESTART_MODE'], { env: { DEBIAN_FRONTEND: 'noninteractive' } })).stdout.trim(), 'l');
console.log('4. package installs only list services to restart, never restart the agent');

console.log('\nPASS: a backup never holds up other operations');
process.exit(0);
