import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import config from './config.js';

// Job states
export const STATE = {
  QUEUED: 'queued',
  RUNNING: 'running',
  SUCCEEDED: 'succeeded',
  FAILED: 'failed',
  TIMEOUT: 'timeout',
  CANCELLED: 'cancelled',
};

const TERMINAL = new Set([STATE.SUCCEEDED, STATE.FAILED, STATE.TIMEOUT, STATE.CANCELLED]);

// In-memory job store. For a single-server agent this is fine; jobs are
// ephemeral operational records, not durable state. Restarting the agent
// forgets history (acceptable — the control panel is the system of record).
const jobs = new Map();

// Two lanes, each with its own slots and its own queue. Everything that touches
// this server's sites, nginx or PHP shares `main`, one at a time. A database
// backup only reads the database servers and writes its own temp file, and runs
// for up to hours: in `main` it left every deploy behind it "pending" until it
// was done. A job in one lane never waits for a job in the other.
const lanes = {
  main: { running: 0, queue: [], max: config.maxConcurrentJobs },
  backup: { running: 0, queue: [], max: 1 },
};
const laneOf = (job) => (job.type === 'dbbackup' ? lanes.backup : lanes.main);

// Each job gets its own emitter for log/line + state events (SSE subscribes).
function makeJob(type, params) {
  const id = crypto.randomUUID();
  const job = {
    id,
    type,
    params,
    state: STATE.QUEUED,
    createdAt: Date.now(),
    startedAt: null,
    finishedAt: null,
    exitReason: null, // human string on failure
    // Ring buffer of log lines (cap to avoid unbounded memory).
    log: [],
    logCap: 5000,
    _emitter: new EventEmitter(),
    _abort: null, // set to the cancel/teardown function for the job's whole run
  };
  job._emitter.setMaxListeners(50); // many SSE clients could attach
  jobs.set(id, job);
  return job;
}

export function getJob(id) {
  return jobs.get(id);
}

export function listJobs() {
  return [...jobs.values()]
    .sort((a, b) => b.createdAt - a.createdAt)
    .map(publicView);
}

// What we expose over the API (no emitter, no internals).
export function publicView(job) {
  return {
    id: job.id,
    type: job.type,
    params: redactParams(job.params),
    state: job.state,
    createdAt: job.createdAt,
    startedAt: job.startedAt,
    finishedAt: job.finishedAt,
    exitReason: job.exitReason,
    logLines: job.log.length,
  };
}

// Never echo secrets (DB passwords, tokens) back in job views.
function redactParams(params = {}) {
  const clone = { ...params };
  for (const k of Object.keys(clone)) {
    if (/pass|secret|token|key/i.test(k)) clone[k] = '***';
  }
  return clone;
}

// Append a log line, emit it, and trim the ring buffer.
export function appendLog(job, line, stream = 'stdout') {
  const entry = { t: Date.now(), stream, line: String(line) };
  job.log.push(entry);
  if (job.log.length > job.logCap) job.log.shift();
  job._emitter.emit('line', entry);
}

// What a job is about, for the journal: its domain if it has one. Never a param value that could be secret.
const subject = (job) => job.params?.domain || job.params?.aliasDomain || '';

function setState(job, state, reason = null) {
  job.state = state;
  if (reason) job.exitReason = reason;
  if (TERMINAL.has(state)) job.finishedAt = Date.now();
  if (state === STATE.RUNNING) console.log(`[job] start ${job.type} ${job.id.slice(0, 8)} ${subject(job)}`.trimEnd());
  if (TERMINAL.has(state)) console.log(`[job] end ${job.type} ${job.id.slice(0, 8)} ${subject(job)} ${state} ${Math.round((job.finishedAt - (job.startedAt || job.createdAt)) / 1000)}s${reason ? ` — ${String(reason).slice(0, 200)}` : ''}`.replace(/  +/g, ' '));
  job._emitter.emit('state', { state, reason });
  if (TERMINAL.has(state)) scheduleCleanup(job);
}

function scheduleCleanup(job) {
  setTimeout(() => {
    jobs.delete(job.id);
  }, config.jobRetentionMs).unref?.();
}

// Subscribe to a job's live events. Returns an unsubscribe function.
// Immediately replays existing log lines so a late SSE client sees full history.
export function subscribe(job, onLine, onState) {
  for (const entry of job.log) onLine(entry);
  if (TERMINAL.has(job.state)) {
    onState({ state: job.state, reason: job.exitReason });
    return () => {};
  }
  job._emitter.on('line', onLine);
  job._emitter.on('state', onState);
  return () => {
    job._emitter.off('line', onLine);
    job._emitter.off('state', onState);
  };
}

/**
 * Enqueue a new job.
 * @param {string} type  operation name (deploy/update/delete/alias/cleanup)
 * @param {object} params validated params for the operation
 * @param {function} runner  async (job, helpers) => void ; throws on failure
 * @returns {object} the job (public view via publicView)
 */
export function enqueue(type, params, runner) {
  const job = makeJob(type, params);
  job._runner = runner;
  laneOf(job).queue.push(job);
  drain(laneOf(job));
  return job;
}

// Attempt to start a lane's queued jobs up to its concurrency limit.
function drain(lane) {
  while (lane.running < lane.max && lane.queue.length > 0) {
    const job = lane.queue.shift();
    if (job.state === STATE.CANCELLED) continue;
    void startJob(job);
  }
}

async function startJob(job) {
  const lane = laneOf(job);
  lane.running += 1;
  job.startedAt = Date.now();
  setState(job, STATE.RUNNING);

  // Every child an operation spawns registers a cancel fn. Keep ALL of them
  // (not only the latest) so a cancel kills whichever child is actually live.
  const cancels = new Set();
  let cancelReason = null;
  let abortRun;
  const abort = new Promise((_, reject) => { abortRun = reject; });

  // Cancel = kill live children AND reject the runner. The rejection is what
  // matters: a job stuck in a non-child await has no child to kill, and before
  // this the timeout only flipped a flag — the runner never settled, `finally`
  // never ran, and the single concurrency slot was held forever, wedging every
  // job queued behind it until the agent was restarted.
  const cancel = (reason) => {
    if (cancelReason) return;
    cancelReason = reason;
    for (const fn of cancels) { try { fn(reason); } catch {} }
    abortRun(new Error(reason === 'timeout' ? 'operation exceeded time limit' : 'cancelled by request'));
  };
  job._abort = cancel;

  const timeoutMs = config.opTimeouts?.[job.type] || config.jobTimeoutMs;
  const timer = setTimeout(() => cancel('timeout'), timeoutMs);
  timer.unref?.();

  const helpers = {
    log: (line) => appendLog(job, line, 'stdout'),
    err: (line) => appendLog(job, line, 'stderr'),
    // Register BEFORE starting anything. Once the job is cancelled this throws, so
    // the runner cannot go on to its next step: rejecting the race above does not
    // stop it, and a killed restore used to carry on and import.
    onCancel: (fn) => {
      if (cancelReason) throw new Error('the job was cancelled');
      cancels.add(fn);
    },
    cancelled: () => !!cancelReason, // logger's step() asks: no next step after a kill, even one that starts no command
  };

  try {
    await Promise.race([job._runner(job, helpers), abort]);
    setState(job, STATE.SUCCEEDED);
  } catch (e) {
    if (cancelReason === 'timeout') {
      setState(job, STATE.TIMEOUT, 'operation exceeded time limit');
    } else if (cancelReason === 'cancelled') {
      // Distinct from FAILED so the panel can tell "I stopped it" from "it broke".
      setState(job, STATE.CANCELLED, 'cancelled by request');
    } else {
      appendLog(job, `ERROR: ${e?.message || e}`, 'stderr');
      setState(job, STATE.FAILED, e?.message || 'operation failed');
    }
  } finally {
    clearTimeout(timer);
    cancels.clear();
    job._abort = null;
    lane.running -= 1;
    drain(lane);
  }
}

// Cancel a queued or running job. Running jobs need a cooperative cancel fn.
export function cancelJob(id) {
  const job = jobs.get(id);
  if (!job) return { ok: false, reason: 'not_found' };
  if (TERMINAL.has(job.state)) return { ok: false, reason: 'already_finished' };
  if (job.state === STATE.QUEUED) {
    setState(job, STATE.CANCELLED, 'cancelled while queued');
    return { ok: true };
  }
  // A running job always has _abort (set for its whole lifetime), so running
  // jobs are always cancellable — even when no child process is mid-flight.
  if (typeof job._abort === 'function') {
    job._abort('cancelled');
    return { ok: true };
  }
  return { ok: false, reason: 'not_cancellable' };
}