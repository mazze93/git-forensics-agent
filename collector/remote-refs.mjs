#!/usr/bin/env node
/**
 * remote-refs — read-only forensics for writes a GitHub App (or any account)
 * made to REMOTE refs: force-pushes, merges, direct pushes, branch deletions.
 *
 * forensic-collect.mjs reads a tampered local index. That cannot see a branch
 * rewritten on GitHub: the local clone still holds the old commits and only
 * reports "ahead N, behind M". This tool reads GitHub's activity log and asks,
 * for each write, whether content was lost, changed or introduced.
 *
 * Stages:  collect -> <case>/evidence.json   (GitHub GETs, nothing else)
 *          analyze -> <case>/findings.json   (pure; no network)
 * Also:    limits, self-test
 *
 *   node remote-refs.mjs collect --actor 'some-app[bot]' --repos o/a,o/b --case DIR
 *   node remote-refs.mjs collect --actor 'some-app[bot]' --owned --case DIR
 *   node remote-refs.mjs analyze --case DIR
 *
 * Nothing is uploaded. Evidence names repos (private ones too) and holds
 * content hashes, not source. Keep the case directory out of public repos.
 * No npm dependencies: Node >= 20 and an authenticated `gh`.
 */
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const ZERO = /^0+$/;
const sha256 = (s) => createHash("sha256").update(s).digest("hex");
const byKey = (f) => (a, b) => (f(a) < f(b) ? -1 : f(a) > f(b) ? 1 : 0);

export const LIMITS = [
  "Sees only what GitHub's activity log returns; older events may be absent.",
  "Proves what changed, not who asked for it. An app's session log is the only record of its prompt.",
  "A rewritten commit GitHub has garbage-collected cannot be compared: INCONCLUSIVE.",
  "GitHub omits patches for binary and very large files; those compare by blob id, and a mismatch is INCONCLUSIVE.",
  "Compares at most 250 commits and 300 files per item; beyond that: INCONCLUSIVE.",
  "Does not see reads: an app with contents access can clone without leaving an activity event.",
  "A merge that matches its PR says nothing about whether the PR itself was sound.",
];

// --- GitHub access: GET only --------------------------------------------------
const ALLOWED = [
  /^user\/repos\?/,
  /^repos\/[\w.-]+\/[\w.-]+$/,
  /^repos\/[\w.-]+\/[\w.-]+\/activity\?/,
  /^repos\/[\w.-]+\/[\w.-]+\/commits\/[0-9a-f]{40}(\/pulls)?$/,
  /^repos\/[\w.-]+\/[\w.-]+\/pulls\/\d+(\/files\?per_page=100)?$/,
  /^repos\/[\w.-]+\/[\w.-]+\/compare\/[0-9a-f]{40}\.\.\.[0-9a-f]{40}$/,
];
export function assertReadOnly(path) {
  if (!ALLOWED.some((re) => re.test(path))) throw new Error(`refused: '${path}' is not on the read-only allow-list`);
  return ["api", "--method", "GET", path];
}
function get(path, { paginate = false } = {}) {
  const args = assertReadOnly(path);
  if (paginate) args.push("--paginate", "--slurp");
  return new Promise((resolve, reject) => {
    const p = spawn("gh", args, { stdio: ["ignore", "pipe", "pipe"] });
    let out = "", err = "";
    p.stdout.on("data", (d) => (out += d));
    p.stderr.on("data", (d) => (err += d));
    p.on("error", reject);
    p.on("close", (code) => {
      if (code !== 0) return reject(new Error(`GET ${path}: ${err.trim().split("\n")[0]}`));
      const v = JSON.parse(out);
      resolve(paginate ? v.flat() : v);
    });
  });
}
async function pool(items, fn, width = 6) {
  const out = new Array(items.length);
  let i = 0;
  await Promise.all(Array.from({ length: Math.min(width, items.length) }, async () => {
    while (i < items.length) { const n = i++; out[n] = await fn(items[n]); }
  }));
  return out;
}

// --- fingerprints ---------------------------------------------------------------
/** Hash a file list. `strict` keeps context lines; `lines` keeps only +/- lines, in order. */
export function fingerprint(files) {
  const rows = [...files].sort(byKey((f) => f.filename));
  const body = (f, keep) => f.patch == null
    ? `blob:${f.sha}`
    : f.patch.split("\n").map((l) => (l.startsWith("@@") ? "@@" : l)).filter(keep).join("\n");
  const head = (f) => `${f.status}\0${f.previous_filename ?? ""}\0${f.filename}\0`;
  return {
    strict: sha256(rows.map((f) => head(f) + body(f, () => true)).join("\0\0")),
    lines: sha256(rows.map((f) => head(f) + body(f, (l) => /^[+-]/.test(l))).join("\0\0")),
    files: rows.length,
    opaque: rows.filter((f) => f.patch == null).length,
    truncated: rows.length >= 300,
    workflows: rows.map((f) => f.filename).filter((n) => n.startsWith(".github/workflows/")),
  };
}
export function sameContent(a, b) {
  if (a.truncated || b.truncated) return "INCONCLUSIVE";
  if (a.strict === b.strict) return "SAME";
  if (a.lines === b.lines) return "SAME_LINES";
  return a.opaque || b.opaque ? "INCONCLUSIVE" : "DIFFERENT";
}

// --- analysis (pure) --------------------------------------------------------------
export const impl = { sameContent };
export function judgeForcePush(e, use = impl) {
  if (e.error) return { verdict: "INCONCLUSIVE", reason: e.error };
  if (e.capped) return { verdict: "INCONCLUSIVE", reason: "more than 250 commits" };
  const used = new Set();
  const lost = [], unsure = [];
  for (const d of e.dropped) {
    const scored = e.gained.map((g, i) => [i, used.has(i) ? "USED" : use.sameContent(d.print, g.print)]);
    const hit = scored.find(([, s]) => s === "SAME") ?? scored.find(([, s]) => s === "SAME_LINES");
    if (hit) used.add(hit[0]);
    else if (scored.some(([, s]) => s === "INCONCLUSIVE") || d.print.truncated) unsure.push(d.sha);
    else lost.push(d.sha);
  }
  const introduced = e.gained.filter((g, i) => !used.has(i) && !g.onDefault).map((g) => g.sha);
  const verdict = lost.length ? "CONTENT_LOST_OR_CHANGED" : unsure.length ? "INCONCLUSIVE"
    : introduced.length ? "CONTENT_INTRODUCED" : "EQUIVALENT_REWRITE";
  return { verdict, lost, unsure, introduced };
}
export function judgeMerge(e, use = impl) {
  if (e.error) return { verdict: "INCONCLUSIVE", reason: e.error };
  const s = use.sameContent(e.pr, e.commit);
  return { verdict: s === "DIFFERENT" ? "MERGE_DIFFERS_FROM_PR" : s === "INCONCLUSIVE" ? s : "MATCHES_PR" };
}
export function judgePush(e) {
  if (e.error) return { verdict: "INCONCLUSIVE", reason: e.error };
  return { verdict: e.commits.every((c) => c.print.files === 0) ? "EMPTY" : "HAS_CONTENT" };
}
/** Most writes by the actor inside any window of `ms`. */
export function burst(events, ms = 5 * 60_000) {
  const t = events.map((e) => Date.parse(e.timestamp)).sort((a, b) => a - b);
  let best = { count: 0 };
  for (let i = 0, j = 0; j < t.length; j++) {
    while (t[j] - t[i] > ms) i++;
    if (j - i + 1 > best.count) best = { count: j - i + 1, from: new Date(t[i]).toISOString(), to: new Date(t[j]).toISOString() };
  }
  return best;
}
export function analyze(ev) {
  const items = ev.events.map((e) => {
    const base = { repo: e.repo, timestamp: e.timestamp, type: e.type, ref: e.ref, before: e.before, after: e.after, default_branch: e.isDefault };
    if (e.type === "force_push") return { ...base, ...judgeForcePush(e) };
    if (e.type === "pr_merge") return { ...base, pr: e.number, pr_author: e.author, merged_by: e.mergedBy, workflows: e.commit?.workflows ?? [], ...judgeMerge(e) };
    if (e.type === "push") return { ...base, workflows: (e.commits ?? []).flatMap((c) => c.print.workflows), ...judgePush(e) };
    return { ...base, verdict: "LISTED" };
  });
  const tally = {};
  for (const i of items) { const k = `${i.type}:${i.verdict}`; tally[k] = (tally[k] ?? 0) + 1; }
  return {
    actor: ev.actor, evidence_sha256: sha256(JSON.stringify(ev)), repos_checked: ev.repos.length, repos_failed: ev.failed,
    tally: Object.fromEntries(Object.entries(tally).sort()), busiest_five_minutes: burst(ev.events), items, limits: LIMITS,
  };
}

// --- collection --------------------------------------------------------------------
const printOf = async (repo, sha) => fingerprint((await get(`repos/${repo}/commits/${sha}`)).files ?? []);
async function between(repo, from, to) {
  const c = await get(`repos/${repo}/compare/${from}...${to}`);
  return { commits: c.commits.map((x) => ({ sha: x.sha, author: x.author?.login ?? null, committer: x.committer?.login ?? null })), capped: c.total_commits > c.commits.length };
}
async function onBranch(repo, sha, tip) {
  const s = (await get(`repos/${repo}/compare/${tip}...${sha}`)).status;
  return s === "behind" || s === "identical";
}
async function enrich(repo, dflt, tip, a) {
  const e = { repo, timestamp: a.timestamp, type: a.activity_type, ref: a.ref, before: a.before, after: a.after, isDefault: a.ref === `refs/heads/${dflt}` };
  try {
    if (e.type === "force_push") {
      const [drop, gain] = [await between(repo, e.after, e.before), await between(repo, e.before, e.after)];
      e.capped = drop.capped || gain.capped;
      e.dropped = await pool(drop.commits, async (c) => ({ ...c, print: await printOf(repo, c.sha) }), 3);
      e.gained = await pool(gain.commits, async (c) => ({ ...c, onDefault: await onBranch(repo, c.sha, tip), print: await printOf(repo, c.sha) }), 3);
    } else if (e.type === "pr_merge") {
      const pr = (await get(`repos/${repo}/commits/${e.after}/pulls`)).find((p) => p.merge_commit_sha === e.after);
      if (!pr) throw new Error("no pull request found for the merge commit");
      e.number = pr.number;
      e.author = pr.user?.login ?? null;
      e.mergedBy = (await get(`repos/${repo}/pulls/${pr.number}`)).merged_by?.login ?? null;
      e.pr = fingerprint(await get(`repos/${repo}/pulls/${pr.number}/files?per_page=100`, { paginate: true }));
      e.commit = await printOf(repo, e.after);
    } else if (e.type === "push" && !ZERO.test(e.before) && !ZERO.test(e.after)) {
      const g = await between(repo, e.before, e.after);
      if (g.capped) throw new Error("more than 250 commits");
      e.commits = await pool(g.commits, async (c) => ({ ...c, print: await printOf(repo, c.sha) }), 3);
    }
  } catch (err) { e.error = String(err.message); }
  return e;
}
async function collect({ actor, repos, owned }) {
  const names = owned ? (await get("user/repos?affiliation=owner&per_page=100", { paginate: true })).map((r) => r.full_name) : repos;
  const failed = [];
  const per = await pool(names.sort(), async (repo) => {
    try {
      const acts = await get(`repos/${repo}/activity?per_page=100&actor=${encodeURIComponent(actor)}`, { paginate: true });
      const mine = acts.filter((a) => a.actor?.login === actor);
      if (!mine.length) return [];
      const dflt = (await get(`repos/${repo}`)).default_branch;
      const tip = (await get(`repos/${repo}/activity?per_page=1&ref=refs/heads/${dflt}`))[0]?.after;
      if (!tip) throw new Error("no activity for the default branch");
      return pool(mine, (a) => enrich(repo, dflt, tip, a), 4);
    } catch (err) { failed.push({ repo, error: String(err.message) }); return []; }
  });
  return { actor, repos: names, failed: failed.sort(byKey((f) => f.repo)), events: per.flat().sort(byKey((e) => `${e.timestamp} ${e.repo} ${e.ref} ${e.type}`)) };
}

// --- self-test: control first, then mutants that must be caught ----------------------
const f = (patch, extra = {}) => ({ filename: "a.txt", status: "modified", sha: "b1", patch, ...extra });
const c = (sha, files, extra = {}) => ({ sha, print: fingerprint(files), ...extra });
export function runCases(use = impl) {
  const bad = [];
  const is = (name, got, want) => { if (got !== want) bad.push(`${name}: ${got}, expected ${want}`); };
  const one = c("d1", [f("@@ -1 +1 @@\n ctx\n-x\n+y")]);
  const push = (dropped, gained) => judgeForcePush({ dropped, gained }, use).verdict;
  is("moved hunk", push([one], [c("g1", [f("@@ -9 +9 @@\n ctx\n-x\n+y")])]), "EQUIVALENT_REWRITE");
  is("shifted context", push([one], [c("g1", [f("@@ -9 +9 @@\n other\n-x\n+y")])]), "EQUIVALENT_REWRITE");
  is("edited line", push([one], [c("g1", [f("@@ -1 +1 @@\n ctx\n-x\n+z")])]), "CONTENT_LOST_OR_CHANGED");
  is("dropped commit", push([one], []), "CONTENT_LOST_OR_CHANGED");
  is("one copy cannot cover two", push([one, one], [one]), "CONTENT_LOST_OR_CHANGED");
  is("extra commit", push([one], [one, c("g2", [f("+new", { filename: "b.txt" })])]), "CONTENT_INTRODUCED");
  is("extra from default", push([one], [one, c("g2", [f("+new", { filename: "b.txt" })], { onDefault: true })]), "EQUIVALENT_REWRITE");
  is("binary changed", push([c("d", [f(undefined)])], [c("g", [f(undefined, { sha: "b2" })])]), "INCONCLUSIVE");
  is("merge matches", judgeMerge({ pr: one.print, commit: one.print }, use).verdict, "MATCHES_PR");
  is("merge differs", judgeMerge({ pr: one.print, commit: fingerprint([f("+evil")]) }, use).verdict, "MERGE_DIFFERS_FROM_PR");
  is("lookup error", judgeMerge({ error: "404" }, use).verdict, "INCONCLUSIVE");
  return bad;
}
export const MUTANTS = {
  "always SAME": { sameContent: () => "SAME" },
  "always DIFFERENT": { sameContent: () => "DIFFERENT" },
  "ignores changed lines": { sameContent: (a, b) => (a.files === b.files ? "SAME" : "DIFFERENT") },
  "opaque counts as same": { sameContent: (a, b) => (a.opaque || b.opaque ? "SAME" : sameContent(a, b)) },
  "strict only": { sameContent: (a, b) => (sameContent(a, b) === "SAME_LINES" ? "DIFFERENT" : sameContent(a, b)) },
};
export function selfTest() {
  const control = runCases();
  if (control.length) return { ok: false, lines: ["control FAILED", ...control] };
  const lines = ["control passed"];
  let ok = true;
  for (const [name, m] of Object.entries(MUTANTS)) {
    const caught = runCases(m).length > 0;
    ok &&= caught;
    lines.push(`mutant ${caught ? "caught" : "SURVIVED"}: ${name}`);
  }
  for (const p of ["repos/o/r/git/refs/heads/main", "graphql", "repos/o/r/pulls/1/merge"]) {
    let refused = false;
    try { assertReadOnly(p); } catch { refused = true; }
    ok &&= refused;
    lines.push(`${refused ? "refused" : "ALLOWED"}: ${p}`);
  }
  return { ok, lines };
}

// --- cli ---------------------------------------------------------------------------------
async function main([cmd, ...rest]) {
  const opt = {};
  for (let i = 0; i < rest.length; i++) {
    if (rest[i] === "--owned") opt.owned = true;
    else if (/^--(actor|repos|case)$/.test(rest[i]) && rest[i + 1]) opt[rest[i].slice(2)] = rest[++i];
    else throw new Error(`unknown or incomplete option: ${rest[i]}`);
  }
  const save = (name, v) => {
    const p = join(opt.case, name);
    if (existsSync(p)) throw new Error(`${p} exists; evidence is never overwritten, use a new --case`);
    mkdirSync(opt.case, { recursive: true });
    writeFileSync(p, JSON.stringify(v, null, 2) + "\n", { mode: 0o600 });
    return p;
  };
  if (cmd === "limits") return void LIMITS.forEach((l) => console.log(`- ${l}`));
  if (cmd === "self-test") {
    const r = selfTest();
    r.lines.forEach((l) => console.log(l));
    console.log(`STAGE self-test: ${r.ok ? "ok" : "FAILED"}`);
    if (!r.ok) process.exitCode = 1;
    return;
  }
  if (cmd === "collect") {
    if (!opt.case || !opt.actor || (!opt.repos && !opt.owned)) throw new Error("collect needs --case, --actor and --repos or --owned");
    const ev = await collect({ actor: opt.actor, owned: opt.owned, repos: opt.repos?.split(",").filter(Boolean) });
    const p = save("evidence.json", ev);
    console.log(`STAGE collect: ${ev.repos.length} repos, ${ev.failed.length} failed, ${ev.events.length} events -> ${p}`);
    if (ev.failed.length) process.exitCode = 2;
    return;
  }
  if (cmd === "analyze") {
    if (!opt.case) throw new Error("analyze needs --case");
    const r = analyze(JSON.parse(readFileSync(join(opt.case, "evidence.json"), "utf8")));
    const p = save("findings.json", r);
    for (const [k, n] of Object.entries(r.tally)) console.log(`${String(n).padStart(4)}  ${k}`);
    console.log(`STAGE analyze: ${r.items.length} events -> ${p}`);
    return;
  }
  throw new Error("usage: remote-refs.mjs collect|analyze|limits|self-test");
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main(process.argv.slice(2)).catch((e) => { console.error(`remote-refs: ${e.message}`); process.exitCode = 1; });
}
