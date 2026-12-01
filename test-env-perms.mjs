import assert from "node:assert";
import fs from "node:fs"; import os from "node:os"; import path from "node:path";
import { fileURLToPath } from "node:url";
const A = path.dirname(fileURLToPath(import.meta.url));

// A fake /var/www with two deployed sites, exactly as a deploy leaves the files before permissions are applied.
const base = fs.mkdtempSync(path.join(os.tmpdir(), "envperms-"));
const www = path.join(base, "www"), agentEnv = path.join(base, "agent.env");
const put = (rel, mode, body = "x") => { const f = path.join(www, rel); fs.mkdirSync(path.dirname(f), { recursive: true }); fs.writeFileSync(f, body); fs.chmodSync(f, mode); return f; };
const mode = (f) => (fs.statSync(f).mode & 0o777).toString(8);
const env = put("a.com/htdocs/src/.env", 0o644, "DB_PASSWORD='secret'\n");
const kept = put("a.com/htdocs/src/.env.before-dbcreds", 0o600);
const example = put("a.com/htdocs/src/.env.example", 0o664);
const php = put("a.com/htdocs/src/web/index.php", 0o600);
const upload = put("a.com/htdocs/src/web/app/uploads/2026/pic.jpg", 0o777);
const nested = put("a.com/htdocs/src/vendor/pkg/.env.dist", 0o644);
const env2 = put("b.com/htdocs/src/.env", 0o666);
fs.mkdirSync(path.join(www, "22222/htdocs"), { recursive: true }); // WordOps' own folder: not a deployed site
fs.chmodSync(path.join(www, "a.com/htdocs/src/web"), 0o700);
fs.writeFileSync(agentEnv, "AGENT_TOKEN=x\n"); fs.chmodSync(agentEnv, 0o644);
Object.assign(process.env, { AGENT_WWW_DIR: www, AGENT_ENV_FILE: agentEnv, AGENT_TOKEN: "t".repeat(64) });

const { chmodSite } = await import(path.join(A, "src/lib/sys.js"));
const { closeEnvFiles } = await import(path.join(A, "src/operations/harden.js"));
const helpers = { log() {}, err() {}, onCancel() {} };

// ---- 1) what every deploy and update runs: 755 / 644 for the site, but never an open .env ----------------
await chmodSite(helpers, path.join(www, "a.com"));
assert.equal(mode(env), "640", "the .env is no longer re-opened to every user");
assert.equal(mode(kept), "600", "a kept copy that was private stays private (the blanket 644 used to open it)");
assert.equal(mode(php), "644"); assert.equal(mode(upload), "644"); assert.equal(mode(path.join(www, "a.com/htdocs/src/web")), "755");
assert.equal(mode(example), "664", ".env.example holds no secrets: left as git made it");
assert.equal(mode(nested), "640", "any .env* file, wherever it sits");
assert.equal(fs.readFileSync(env, "utf8"), "DB_PASSWORD='secret'\n", "contents untouched");
// run again (the next update): nothing opens back up
await chmodSite(helpers, path.join(www, "a.com")); assert.equal(mode(env), "640"); assert.equal(mode(kept), "600");
console.log("1. deploy/update permissions: files 644, folders 755, .env and its kept copies closed to other users — and they stay closed");

// ---- 2) at agent start (and the Security fix): whatever was open before is closed, everywhere --------------
fs.chmodSync(env, 0o644); fs.chmodSync(kept, 0o644);
assert.equal(await closeEnvFiles(), 4, "a.com .env + its kept copy, b.com .env, the agent's own .env");
assert.equal(mode(env), "640"); assert.equal(mode(kept), "640"); assert.equal(mode(env2), "660", "only 'other' access is taken away"); assert.equal(mode(agentEnv), "600");
assert.equal(mode(example), "664"); assert.equal(mode(php), "644", "nothing but .env files is touched");
assert.equal(await closeEnvFiles(), 0, "a second run finds nothing to do");
console.log("2. agent start / Security fix: every open .env is closed (the agent's own to 600), nothing else is touched, and it is idempotent");

fs.rmSync(base, { recursive: true, force: true });
console.log("\nPASS: site .env files are closed to other users automatically and are not re-opened by deploys or updates");
