// How good are the category lists? Prints one table. Run by hand, it is not part of the tests.
//   node tests/lists/measure.mjs <folder with the lists> [top sites: tranco csv] [phishing feed, one address per line]
// A listed name also covers every name below it, as in the filter (agent/src/dns/matcher.rs).
import { createHash } from 'node:crypto';
import { readFileSync, readdirSync, statSync, existsSync } from 'node:fs';
import { join } from 'node:path';

const [folder, top, feed] = process.argv.slice(2);
if (!folder) throw new Error('usage: node measure.mjs <folder with the lists> [tranco csv] [phishing feed]');
const BASIC = ['adult', 'gambling', 'malware', 'drugs', 'proxy', 'dating', 'violence'];
const TOP = 5000;

const read = (path) => readFileSync(path, 'utf8').split('\n').map((line) => line.trim());
const names = (path) => read(path).filter((line) => line && !line.startsWith('#'));
/** a.b.example gives a.b.example, b.example and example. */
const above = (name) => name.split('.').map((_, i, parts) => parts.slice(i).join('.'));
const hash = (name) => 'sha256:' + createHash('sha256').update(name).digest('hex');
const covers = (list, name) => above(name).some((n) => list.has(n));

const files = readdirSync(folder).filter((f) => /^[a-z]+\.txt$/.test(f) && f !== 'banks.txt' && f !== 'streaming.txt').map((f) => f.slice(0, -4));
const sets = {};
for (const file of readdirSync(import.meta.dirname).filter((f) => f.endsWith('.txt') && f !== 'allow.txt')) {
  const text = read(join(import.meta.dirname, file));
  const category = text[0].match(/^# Category: (\w+)$/)[1].toLowerCase();
  (sets[category] ??= []).push([file.slice(0, -4), text.filter((line) => line && !line.startsWith('#'))]);
}
if (feed && existsSync(feed)) sets.malware = [['phishing feed', [...new Set(names(feed).map((u) => new URL(u).hostname))]]];
const allow = names(join(import.meta.dirname, 'allow.txt')).flatMap((line) => line.split(/\s+/));
const topSites = top ? read(top).slice(0, TOP).map((line) => line.split(',')[1]) : [];

console.log(`| Category | Test set | Matched | Wrong in ${allow.length} everyday sites | In the top ${TOP} | Names | Size |\n|---|---|---|---|---|---|---|`);
const details = [];
for (const file of [...BASIC, ...files.filter((f) => !BASIC.includes(f)).sort()]) {
  const path = join(folder, `${file}.txt`);
  const list = new Set(names(path));
  const wrong = allow.filter((name) => covers(list, name));
  const inTop = topSites.filter((name) => covers(list, name));
  const hashes = sets[file]?.some(([, set]) => set[0].startsWith('sha256:')) ? new Set([...list].map(hash)) : null;
  const rows = sets[file] ?? [['none', []]];
  rows.forEach(([set, all], i) => {
    const missed = all.filter((name) => !(name.startsWith('sha256:') ? name.split(' ').some((h) => hashes.has(h)) : covers(list, name)));
    const rate = all.length ? `${all.length - missed.length} of ${all.length} (${Math.round(100 * (all.length - missed.length) / all.length)}%)` : 'not measured';
    console.log(`| ${i ? '' : file} | ${set} | ${rate} |${i ? ' | | | |' : ` ${wrong.length} | ${top ? inTop.length : '?'} | ${list.size} | ${(statSync(path).size / 1e6).toFixed(1)} MB |`}`);
    if (missed.length && !missed[0].startsWith('sha256:') && file !== 'malware') details.push(`${set}, missed: ${missed.join(' ')}`);
  });
  if (wrong.length) details.push(`${file}, everyday sites: ${wrong.join(' ')}`);
  if (inTop.length && file !== 'adult') details.push(`${file}, top ${TOP}: ${inTop.join(' ')}`);
}
if (process.env.DETAILS) console.log('\n' + details.join('\n'));
