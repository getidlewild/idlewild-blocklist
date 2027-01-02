// node --test. What must never happen to a site that has to stay open, and what a source's odd spelling may not do.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { test } from 'node:test';
import { bits, clean, clears, each, endings, get, holdBack, kindsOf, put, says } from './build.mjs';

const run = (names, extra = {}) => {
  const list = new Map(); for (const name of names) put(list, name, bits(['adult']));
  const held = holdBack(list, { allow: clears(extra.allow ?? ''), good: extra.good ?? [], right: new Set(extra.right ?? []), suffixes: endings(extra.suffixes ?? ''), off: new Set(extra.off ?? []) });
  return { list, held };
};

test('a school stays open when a source lists it, or anything above it', () => {
  const { list, held } = run(['school.example', 'town.example', 'bad.example'], { good: ['school.example', 'library.town.example'] });
  assert.deepEqual([...list.keys()], ['bad.example']);
  assert.equal(held.length, 2);
});
test('a name below a good site may be listed, and a good site we list on purpose stays listed', () => {
  assert.equal(run(['hacked.school.example'], { good: ['school.example'] }).list.size, 1);
  assert.equal(run(['betting.example'], { good: ['betting.example'], right: ['betting.example'] }).list.size, 1);
});
test('an allowed site opens with all below it; `=` opens only the site itself', () => {
  assert.equal(run(['a.shop.example', 'shop.example'], { allow: 'shop.example' }).list.size, 0);
  assert.deepEqual([...run(['a.host.example', 'host.example'], { allow: '=host.example' }).list.keys()], ['a.host.example']);
  assert.equal(run(['example.net'], { allow: 'deep.under.example.net' }).list.size, 0);
});
test('no ending that other people share is ever a row', () => assert.deepEqual([...run(['co.uk', 'github.io', 'x.github.io'], { suffixes: '// c\nco.uk\n*.ck\ngithub.io\n' }).list.keys()], ['x.github.io']));
test('wildcard endings, their exceptions and endings in foreign letters are read as they are meant', () => {
  const list = endings('// c\n*.ck\n!www.ck\nбг\n公司.cn\ngithub.io // x');
  assert.deepEqual(['ck', 'shops.ck', 'one.shops.ck', 'www.ck', 'xn--90ae', 'xn--55qx5d.cn', 'x.xn--55qx5d.cn', 'github.io'].map(list.has), [true, true, false, false, true, true, false, true]);
});
test('a page of an allowed site goes too', () => assert.equal(run(['shop.example/pay'], { allow: 'shop.example' }).list.size, 0));
test('two sources give one name both kinds, and an unknown kind stops the build', () => {
  const list = new Map(); put(list, 'x.example', bits(['adult'])); put(list, 'x.example', bits(['dating']));
  assert.deepEqual(kindsOf(list.get('x.example')), ['adult', 'dating']);
  assert.throws(() => bits(['knitting']), /No such kind/);
});
test('every line of a file is read, the last one without an ending too, and remarks are not', () => assert.deepEqual([...each('# a\nb\n\nc')], ['b', 'c']));
test('a name read and found ordinary comes off, and the names below it stay', () => assert.deepEqual([...run(['file.example', 'bad.file.example'], { off: ['file.example'] }).list.keys()], ['bad.file.example']));
test('names are cleaned, and what is no name is dropped', () => {
  assert.deepEqual(['WWW.Example.COM.', 'www.www.b.example', 'www.www.com', '*.a.example', 'bücher.example', '1.2.3.4', 'www.com', 'localhost', 'a b.example', '-x.example', 'http://x.example'].map(clean),
    ['example.com', 'b.example', 'www.com', 'a.example', 'xn--bcher-kva.example', '1.2.3.4', 'www.com', '', '', '', '']);
});
test('a name says it is adult with a plain word, and a county or a car does not', () => {
  const adult = says(readFileSync(new URL('./adult-words.txt', import.meta.url), 'utf8').split('\n').filter(line => line && line[0] !== '#'));
  const names = ['freeporn.example', 'xn--80ak6aa92e.example', 'essexcounty.example', 'sussexpolice.example', 'middlesex.example', 'fordescort.example', 'dickens.example', 'cockpit.example', 'analytics.example', 'cafe.sexy', 'nudist-club.example'];
  assert.deepEqual(names.map(adult), [true, true, false, false, false, false, false, false, false, false, true]);
});
test('a source whose address is gone is read from its maker\'s second one, and without a second one the build stops', async () => {
  const server = createServer((asked, answer) => { answer.statusCode = asked.url === '/second' ? 200 : 404; answer.end(asked.url === '/second' ? 'bad.example' : 'Not Found'); });
  await new Promise(done => server.listen(0, '127.0.0.1', done));
  const at = `http://127.0.0.1:${server.address().port}`;
  try {
    assert.equal(await get(`${at}/first`, `${at}/second`, undefined, 1), 'bad.example');
    await assert.rejects(get(`${at}/second`, undefined, () => { throw new Error('too few'); }, 1), /too few/);
    await assert.rejects(get(`${at}/first`, undefined, undefined, 1), /answered 404/);
    await assert.rejects(get(`${at}/first`, `${at}/gone`, undefined, 1), /gone: answered 404/);
  } finally { server.close(); }
});
