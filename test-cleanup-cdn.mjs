import assert from "node:assert";
import fs from "node:fs"; import os from "node:os"; import path from "node:path";
import { fileURLToPath } from "node:url";
const A = path.dirname(fileURLToPath(import.meta.url));

// Fake box: one deployed site and a stand-in for the PHP engine that records each run (mode, old, new)
// and answers with the counts a real run prints. The engine itself is unchanged — what is tested here
// is that the CDN host gets its OWN pass, with its own counts, and only when asked.
const base = fs.mkdtempSync(path.join(os.tmpdir(), "cleancdn-"));
const www = path.join(base, "www");
const site = (d, extra = "") => { fs.mkdirSync(path.join(www, d, "htdocs/src/web"), { recursive: true }); fs.writeFileSync(path.join(www, d, "htdocs/src/.env"), `DB_HOST='10.0.0.9:3306'\nDB_NAME='new_db'\nDB_USER='app'\nDB_PASSWORD='secret-db-password'\n${extra}`); };
site("new.tv"); site("m.new.tv", "SITE_ROLE='clone'\n");
const php = path.join(base, "php");
fs.writeFileSync(php, `#!/bin/bash
[ "$UC_MODE" = home ] && { echo "https://new.tv"; exit 0; }
echo "$UC_MODE $UC_OLD_URL $UC_NEW_URL" >> "${base}/runs"
case "$UC_OLD_URL" in *cdn.*) n=7;; *) n=42;; esac
[ -f "${base}/clean" ] && n=0
echo "SUMMARY matched=$n updated=$n serialized=1 skipped=0"
`); fs.chmodSync(php, 0o755);
Object.assign(process.env, { PHP_BIN: php, AGENT_WWW_DIR: www });

const { operations } = await import(path.join(A, "src/operations/index.js"));
const lines = []; const helpers = { log: (l) => lines.push(String(l)), err: (l) => lines.push(String(l)), onCancel() {} };
const go = (p) => { const v = operations.cleanup.validate(p); assert.ok(v.ok, v.errors.join()); lines.length = 0; fs.rmSync(path.join(base, "runs"), { force: true }); return operations.cleanup.run({ id: "j" }, helpers, v.clean); };
const runs = () => fs.readFileSync(path.join(base, "runs"), "utf8").trim().split("\n");
const out = () => lines.join("\n");
const P = { newDomain: "new.tv", oldDomain: "old.tv" }, CDN = { cdnOld: "cdn.old.tv", cdnNew: "cdn.new.tv" };

// ---- 1) validation ------------------------------------------------------------------------
for (const bad of [{ ...P, cdnOld: "cdn.old.tv" }, { ...P, cdnNew: "cdn.new.tv" }, { ...P, cdnOld: "cdn.old.tv; rm -rf /", cdnNew: "cdn.new.tv" }, { ...P, cdnOld: "cdn.x.tv", cdnNew: "cdn.x.tv" },
  { ...P, cdnOld: "new.tv", cdnNew: "cdn.new.tv" }, { ...P, cdnOld: "old.tv", cdnNew: "cdn.new.tv" }]) assert.equal(operations.cleanup.validate(bad).ok, false, JSON.stringify(bad));
assert.deepEqual(operations.cleanup.validate({ ...P, mode: "audit" }).clean, { ...P, mode: "audit", cdnOld: null, cdnNew: null });
console.log("1. validate: both CDN hosts or neither, real domains, different, and never the site's own domain");

// ---- 2) without the option nothing changes: one pass, the site URL only -------------------------
await go({ ...P, mode: "audit" });
assert.deepEqual(runs(), ["audit https://old.tv https://new.tv"]); assert.ok(!/CDN/.test(out()));
console.log("2. no CDN hosts given: one pass, exactly as before");

// ---- 3) audit / replace / verify each run a second pass for the CDN host, reported separately ----
await go({ ...P, ...CDN, mode: "audit" });
assert.deepEqual(runs(), ["audit https://old.tv https://new.tv", "audit https://cdn.old.tv https://cdn.new.tv"]);
assert.match(out(), /site: 42 row\(s\) contain https:\/\/old\.tv/); assert.match(out(), /CDN: 7 row\(s\) contain https:\/\/cdn\.old\.tv/);
await go({ ...P, ...CDN, mode: "replace" });
assert.deepEqual(runs(), ["replace https://old.tv https://new.tv", "replace https://cdn.old.tv https://cdn.new.tv"], "site first, then CDN");
assert.match(out(), /site: 42 row\(s\) rewritten/); assert.match(out(), /CDN: 7 row\(s\) rewritten/);
assert.equal(out().match(/cache: rocket/g).length, 1, "caches are cleared once, after both passes");
await go({ ...P, ...CDN, mode: "verify" });
assert.match(out(), /site: 42 row\(s\) still contain https:\/\/old\.tv/); assert.match(out(), /CDN: 7 row\(s\) still contain https:\/\/cdn\.old\.tv/);
fs.writeFileSync(path.join(base, "clean"), "");
await go({ ...P, ...CDN, mode: "verify" });
assert.match(out(), /site verified: 0 remaining/); assert.match(out(), /CDN verified: 0 remaining rows contain https:\/\/cdn\.old\.tv/);
assert.ok(!out().includes("secret-db-password"), "the database password is never logged");
console.log("3. with CDN hosts: audit, replace and verify each do the site, then the CDN host, with separate counts; one cache clear");

// ---- 4) the shared-database guard still stands ------------------------------------------------
await assert.rejects(go({ newDomain: "m.new.tv", oldDomain: "old.tv", ...CDN, mode: "replace" }), /shares the main site's database/);
assert.ok(!fs.existsSync(path.join(base, "runs")), "nothing ran");
console.log("4. a mobile/clone site is still refused before anything runs");

fs.rmSync(base, { recursive: true, force: true });
console.log("\nPASS: cleanup can also rewrite the CDN host, as its own counted pass");
