#!/usr/bin/env node
// Builds the Idlewild Blocklist: fetches the sources, applies the corrections, and writes one name a line with its kinds. Needs only Node 22.
//
//   node build.mjs --out DIR [--from DIR] [--last DIR] [--without ID,ID]
//
// --from reads the sources from files already there (ID.txt) instead of fetching them. --without leaves out the scam names of sources that stopped updating;
// they are fetched all the same, so the day one changes again it can come back. --last holds each source's last good copy, for the day it can't be fetched.
//
// Copyright (C) 2026 Idlewild. Licensed under the GNU General Public License, version 3. See LICENSE.
import { createHash } from 'node:crypto';
import { closeSync, copyFileSync, existsSync, mkdirSync, openSync, readFileSync, statSync, utimesSync, writeFileSync, writeSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { gunzipSync } from 'node:zlib';

export const KINDS = ['adult', 'gambling', 'malware_phishing', 'drugs', 'violence', 'self_harm', 'stranger_chat', 'ai_companions', 'dating', 'piracy',
  'circumvention', 'social', 'games', 'entertainment', 'recovery_adult'];
const NAME = /^(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+(?:[a-z][a-z0-9-]*[a-z0-9])$/;
const IP = /^\d{1,3}(?:\.\d{1,3}){3}$/;

/** One written name as the list keeps it: small letters, no `www.`, no wildcard, no final dot. '' if it isn't a site's name. */
export function clean(written) {
  let name = written.trim().toLowerCase().replace(/^\*\./, '').replace(/\.$/, '');
  if (/[^\x00-\x7f]/.test(name)) try { name = new URL(`http://${name}`).hostname; } catch { return ''; }
  name = name.replace(/^(?:www\.)+(?=[^.]+\.)/, '');
  return NAME.test(name) || IP.test(name) ? name : '';
}

export const lines = text => text.split('\n').map(line => line.replace(/#.*/, '').trim()).filter(Boolean);

/** The name itself and every name above it: a.b.example, b.example. */
export function* above(name) { for (let at = name; at.includes('.'); at = at.slice(at.indexOf('.') + 1)) { yield at; if (IP.test(at)) return; } }

/** `never.txt` and `allow.txt`: `example.com` clears it and all below it, `=example.com` only itself. */
export function clears(text) {
  const tree = new Set(), exact = new Set();
  for (const line of lines(text)) line.startsWith('=') ? exact.add(line.slice(1)) : tree.add(line);
  return { tree, exact, has: name => { if (exact.has(name)) return true; for (const at of above(name)) if (tree.has(at)) return true; return false; } };
}

/** Endings other people's sites sit under (`co.uk`, `github.io`), from the Public Suffix List: its wildcards (`*.ck`), exceptions (`!www.ck`) and foreign letters too. */
export function endings(text) {
  const plain = new Set(), wild = new Set(), except = new Set(), ascii = rule => { try { return new URL(`http://${rule}`).hostname; } catch { return ''; } };
  for (const line of text.split('\n')) {
    const rule = line.trim().split(/\s/)[0];
    if (!rule || rule.startsWith('//')) continue;
    if (rule[0] === '!') except.add(ascii(rule.slice(1))); else if (rule.startsWith('*.')) { wild.add(ascii(rule.slice(2))); plain.add(ascii(rule.slice(2))); } else plain.add(ascii(rule));
  }
  return { size: plain.size, has: name => !except.has(name) && (plain.has(name) || wild.has(name.slice(name.indexOf('.') + 1))) };
}

/** A name's kinds as one number, a bit for each. */
export const bits = kinds => kinds.reduce((sum, kind) => { const at = KINDS.indexOf(kind); if (at < 0) throw new Error(`No such kind: ${kind}`); return sum | (1 << at); }, 0);
export const kindsOf = set => KINDS.filter((_, at) => set & (1 << at));

/** Above the kinds, a bit for each source that gives the name, so what a source really adds to the finished list can be counted. */
const KIND_BITS = (1 << KINDS.length) - 1, from = at => 1 << (KINDS.length + at);

/** Puts names on the list. A name two sources give has the kinds of both. */
export const put = (list, name, set) => { list.set(name, (list.get(name) ?? 0) | set); };

/**
 * Takes off what must stay open. `good`: names of schools, hospitals, charities and the like. `right`: good names that are on the list for a reason.
 * `off`: names read and found ordinary. Returns what was held back, and why.
 */
export function holdBack(list, { allow, good, right, suffixes, off }) {
  const held = [], hold = (name, why) => { if (list.delete(name)) held.push([name, why]); };
  for (const name of list.keys()) {
    const slash = name.search(/[/?]/);
    if (allow.has(slash < 0 ? name : name.slice(0, slash))) hold(name, 'allowed');
    else if (off.has(name)) hold(name, 'read and found ordinary');
    else if (suffixes.has(name)) hold(name, 'an ending other sites sit under');
  }
  // A row blocks everything under it, so it may not sit above a name that must stay open.
  const guard = (names, why) => { for (const name of names) for (const at of above(name)) if (list.has(at) && !right.has(at)) hold(at, `${why}: ${name}`); };
  guard(allow.tree, 'above an allowed site'); guard(allow.exact, 'above an allowed site'); guard(good, 'a good site');
  return held;
}

/** Whether a name says plainly that it's adult. Its ending isn't part of the name, and one in another script can't be read here, so it counts as saying it. */
export function says(words) {
  const word = new RegExp(words.join('|'));
  return name => /(?:^|\.)xn--/.test(name) || word.test(name.replace(/\.[^.]+$/, ''));
}

/** The names a source's text gives, exactly as the build reads them. */
export function* namesIn(text) { for (const line of each(text)) { const name = clean(line.replace(/#.*/, '')); if (name) yield own(name); } }

/** Each line of a text without a copy of the whole in lines. */
export function* each(text) { for (let from = 0, to; from < text.length; from = to + 1) { to = text.indexOf('\n', from); if (to < 0) to = text.length; const line = text.slice(from, to); if (line && line[0] !== '#') yield line; } }
/** A string of its own: a piece cut from a file would keep the whole file in memory. */
const own = piece => Buffer.from(piece, 'latin1').toString('latin1');

/**
 * A source's text. When its own address gives nothing or far too little, its maker's second one is asked. HaGeZi's account at GitHub was suspended on December 31, 2026,
 * for the fourth time. Its address there isn't even asked any more: were the account ever deleted, anybody could take the name and put a list of their own there.
 */
export async function get(url, mirror, enough = () => {}, wait = 5000) {
  for (let tries = 0; ; tries++) {
    try {
      const got = await fetch(url, { headers: { 'user-agent': 'site-list-build/1.0' }, signal: AbortSignal.timeout(120_000) });
      if (!got.ok) throw new Error(`answered ${got.status}`);
      const text = await got.text(); enough(text);
      return text;
    } catch (error) {
      if (tries >= (mirror ? 1 : 3)) { if (mirror) return get(mirror, undefined, enough, wait); throw new Error(`${url}: ${error.message}`); }
      await new Promise(done => setTimeout(done, wait * 3 ** tries));
    }
  }
}

async function main() {
  const args = process.argv.slice(2), value = flag => { const at = args.indexOf(flag); return at < 0 ? undefined : args[at + 1]; };
  const here = fileURLToPath(new URL('.', import.meta.url)), out = value('--out'), saved = value('--from'), last = value('--last');
  if (!out) throw new Error('Expected --out DIR');
  const text = file => readFileSync(join(here, file), 'utf8'), optional = file => (existsSync(join(here, file)) ? text(file) : '');
  const { sources } = JSON.parse(text('sources.json')), list = new Map(), counts = {}, seenPages = new Set(), ADULT = bits(['adult']), SCAM = bits(['malware_phishing']), left = new Set((value('--without') ?? '').split(','));
  mkdirSync(join(out, 'fetched'), { recursive: true });
  // One source that's gone for a day doesn't stop the others: its last good copy stands in, and about.json says so. A file keeps the time it was fetched at, so nobody takes an old copy for a new one.
  const old = {}, copied = (id, file) => { const to = join(out, 'fetched', `${id}.txt`), { mtime } = statSync(file); copyFileSync(file, to); utimesSync(to, mtime, mtime); return readFileSync(to, 'utf8'); };
  const read = async (id, url, mirror, enough) => {
    try {
      if (saved) { if (!existsSync(join(saved, `${id}.txt`))) throw new Error('is missing from the folder given with --from.'); const raw = copied(id, join(saved, `${id}.txt`)); enough(raw); return raw; }
      const raw = await get(url, mirror, enough); writeFileSync(join(out, 'fetched', `${id}.txt`), raw); return raw;
    } catch (error) {
      const kept = last && join(last, `${id}.txt`);
      if (!kept || !existsSync(kept)) throw new Error(`${id}: ${error.message} Nothing was built.`);
      const raw = copied(id, kept); enough(raw); old[id] = { why: error.message, from: statSync(kept).mtime.toISOString() }; return raw;
    }
  };
  // All at once, or sources that hang would add up to hours.
  const asked = Object.fromEntries(sources.filter(source => !source.file).map(({ id, url, mirror, least }) => [id, read(id, url, mirror, raw => { let many = 0; for (const _ of namesIn(raw)) many++; if (many < least) throw new Error(`gave ${many} names, fewer than ${least}.`); })]));
  asked.suffixes = read('suffixes', 'https://publicsuffix.org/list/public_suffix_list.dat', undefined, raw => { if (endings(raw).size < 8000) throw new Error('came back short.'); });
  await Promise.all(Object.values(asked));
  if (KINDS.length + sources.length > 31) throw new Error('Too many sources for one number');
  for (const [at, source] of sources.entries()) {
    const seen = new Set(), ours = from(at);
    if (source.file) {
      const known = new Map();
      for (const line of each(gunzipSync(readFileSync(join(here, source.file))).toString('latin1'))) {
        const tab = line.indexOf('\t'), kinds = line.slice(tab + 1), name = own(line.slice(0, tab));
        put(list, name, (known.get(kinds) ?? known.set(kinds, bits(kinds.split(','))).get(kinds)) | ours); seen.add(name);
      }
    } else {
      const raw = await asked[source.id], set = bits(source.kinds), quiet = left.has(source.id) && set === SCAM;
      for (const kept of namesIn(raw)) { if (!quiet) put(list, kept, set | ours); seen.add(kept); if (source.sawPages) seenPages.add(kept); }
    }
    if (seen.size < source.least) throw new Error(`${source.id} gave ${seen.size} names, fewer than ${source.least}. Nothing was built.`);
    counts[source.id] = seen.size;
  }
  const adult = says(lines(text('adult-words.txt'))), silent = new Set();
  for (const [name, set] of list) if ((set & KIND_BITS) === ADULT && !seenPages.has(name) && !/[/?]/.test(name) && !adult(name)) silent.add(name);
  if (silent.size) for (const site of each(gunzipSync(readFileSync(join(here, 'visited.txt.gz'))).toString('latin1'))) for (const at of above(site)) silent.delete(at);
  for (const name of silent) list.delete(name);
  const silenced = silent.size;
  const suffixes = endings(await asked.suffixes);
  const held = holdBack(list, { allow: clears(`${text('allow.txt')}\n${text('never.txt')}`), good: each(gunzipSync(readFileSync(join(here, 'good.txt.gz'))).toString('latin1')),
    right: new Set(lines(text('good-but-listed.txt'))), suffixes, off: new Set(lines(optional('off.txt'))) });
  const kinds = Object.fromEntries(KINDS.map(kind => [kind, 0])), kept = Object.fromEntries(sources.map(({ id }) => [id, 0])), digest = createHash('sha256'), file = openSync(join(out, 'list.tsv'), 'w'), words = new Map();
  let part = '';
  const flush = () => { digest.update(part); writeSync(file, part); part = ''; };
  for (const name of [...list.keys()].sort()) {
    const all = list.get(name), set = all & KIND_BITS; if (!words.has(set)) words.set(set, kindsOf(set).join(','));
    for (let at = 0; at < KINDS.length; at++) if (set & (1 << at)) kinds[KINDS[at]]++;
    for (let at = 0; at < sources.length; at++) if (all & from(at)) kept[sources[at].id]++;
    part += `${name}\t${words.get(set)}\n`; if (part.length > 1 << 20) flush();
  }
  flush(); closeSync(file);
  writeFileSync(join(out, 'held.tsv'), held.map(row => row.join('\t')).sort().join('\n') + '\n');
  writeFileSync(join(out, 'about.json'), `${JSON.stringify({ built: new Date().toISOString(), names: list.size, sha256: digest.digest('hex'), kinds, sources: counts, kept, held: held.length, silent: silenced, old }, null, 2)}\n`);
  console.log(`${list.size} names, ${held.length} held back, ${silenced} left off because nobody visits them and their name says nothing`);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) await main();
