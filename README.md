# Idlewild Blocklist

A list of websites children shouldn't meet, sorted by kind: about 1.4 million names, rebuilt every day from community lists, with corrections.

It's made for a filter on a child's phone. That makes it different from a list for a grown-up's home network in one way: **a wrong block matters as much as a
missed one.** A child whose school, clinic or crisis line won't open can't fix it.

## What's in it

One name a line, a tab, then its kinds: `example.com<TAB>gambling`. A name covers everything under it.

The kinds in use today are `adult`, `gambling`, `dating`, `piracy`, `circumvention` (VPNs, proxies, encrypted DNS, search without SafeSearch), `malware_phishing` (scams, fake shops, hacked sites) and `violence`.

## Where the names come from

Most come from people who have done this work for years and give it away. HaGeZi's lists are the largest part. [CREDITS.md](CREDITS.md) names everyone.

## What we do to them

1. **Take off what must stay open.** Every build is checked against about 265,000 addresses of schools, hospitals, charities, banks and public offices (`good.txt.gz`), and
   against crisis lines, health, safety at home, LGBTQ and recovery help (`never.txt`). If a source lists one, it's held back.
2. **Read what people visit.** A name that would close one of the million most visited sites is read before it goes in. What turned out ordinary, or shared by many people, is in `off.txt` and `allow.txt`. This happens before we publish. `build.mjs` doesn't do it, so a list you build yourself also has the names nobody has read yet.
3. **Leave off silent names.** An adult name nobody visits stays only if a source has looked at its page, or the name says it plainly.
4. **Let scam names go again.** Every one comes from a source that keeps rebuilding its list, and leaves the day that source drops it. A shop that was hacked and is clean again opens again.

## Using it

Download `list.tsv` from the latest release. Fetch it once a day at most, and hand it to your own users from your own server.

To build it yourself you need Node 22: `node build.mjs --out out`.

## Something's wrong?

- **A site is blocked that shouldn't be:** open an issue with its address. We take it off and tell the list it came from.
- **A site is missing:** please tell the source that covers it first, so everybody who uses that list gets it.

A name on this list means one of the sources lists it. It's no judgement of the people behind a site, and there are mistakes in it.

## License

GPL-3.0, see [LICENSE](LICENSE). You may use, change and share it, also commercially, under the same terms and with the credits. There is no warranty.
