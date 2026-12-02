import { describe, expect, it } from 'vitest';
import { createPublicKey, verify } from 'node:crypto';
import { addressRecords, buildResponse, handleMessage, keptAnswers, outsideTargets, parseQuery, RCODE, RECORD_TTL, resolve, signAnswer, slipResponse, TYPE, writeName, type ResourceRecord, type Signer, type ZoneData } from '../src/dns/zone';
import { createSigner, dsRecord, generateKeyPem, keyTag } from '../src/dns/dnssec';
import type { WebRecord } from '../src/names/webRecords';

const SITE: WebRecord[] = [
	{ host: '', type: 'A', value: '192.0.2.7' },
	{ host: '', type: 'AAAA', value: '2001:db8::1' },
	{ host: '', type: 'TXT', value: 'hello' },
	{ host: 'www', type: 'CNAME', value: 'example.netlify.app' },
	{ host: '_dnslink', type: 'TXT', value: 'dnslink=/ipfs/bafy' },
	{ host: 'a.deep', type: 'A', value: '192.0.2.51' },
	{ host: 'shop', type: 'NS', value: 'ns1.example.com' },
	{ host: 'shop', type: 'NS', value: 'ns2.example.com' },
	{ host: 'shop', type: 'DS', value: `12345 13 2 ${'ab'.repeat(32)}` }
];
const zone: ZoneData = {
	zones: ['erg', 'ergo'],
	names: new Map([['alice.erg', SITE], ['plain.ergo', []], ['delegated.erg', [{ host: '', type: 'NS', value: 'ns.example.org' }]]]),
	serial: 1_900_000,
	nameservers: ['ns1.example.com', 'ns2.example.com'],
	hostmaster: 'hostmaster.example.com'
};
const ask = (name: string, type: number) => resolve(zone, { name, type, class: 1 });
/** Fixed target addresses, as targets.ts would serve them. */
const targets = (entries: [string, ResourceRecord[]][]) => ({ records: (host: string, type: number) => (new Map(entries).get(host) ?? []).filter((record) => record.type === type) });
const ip4 = (data: Uint8Array) => Array.from(data).join('.');

/** A wire-format query, optionally with an EDNS OPT record. */
function query(name: string, type: number, o: { id?: number; edns?: number; flags?: number } = {}) {
	const qname = name.split('.').flatMap((label) => [label.length, ...Array.from(label, (c) => c.charCodeAt(0))]);
	const opt = o.edns ? [0, 0, 41, o.edns >> 8, o.edns & 0xff, 0, 0, 0, 0, 0, 0] : [];
	const id = o.id ?? 0x1234;
	return Uint8Array.from([id >> 8, id & 0xff, (o.flags ?? 0x0100) >> 8, (o.flags ?? 0x0100) & 0xff, 0, 1, 0, 0, 0, 0, 0, o.edns ? 1 : 0, ...qname, 0, 0, type, 0, 1, ...opt]);
}
const header = (message: Uint8Array) => {
	const view = new DataView(message.buffer, message.byteOffset);
	const flags = view.getUint16(2);
	return { id: view.getUint16(0), qr: !!(flags & 0x8000), aa: !!(flags & 0x0400), tc: !!(flags & 0x0200), rd: !!(flags & 0x0100), rcode: flags & 0xf, an: view.getUint16(6), ns: view.getUint16(8), ar: view.getUint16(10) };
};

describe('zone answers', () => {
	it('answers records at the name itself', () => {
		const a = ask('alice.erg', TYPE.A);
		expect(a.rcode).toBe(RCODE.NOERROR);
		expect(a.aa).toBe(true);
		expect(a.answers.map((r) => ip4(r.data))).toEqual(['192.0.2.7']);
		expect(ask('alice.erg', TYPE.AAAA).answers[0].data).toEqual(Uint8Array.from([0x20, 0x01, 0x0d, 0xb8, ...new Array(11).fill(0), 1]));
		expect(Array.from(ask('alice.erg', TYPE.TXT).answers[0].data)).toEqual([5, ...Array.from('hello', (c) => c.charCodeAt(0))]);
	});

	it('is case-insensitive and keeps the asked case in answers', () => {
		const a = ask('ALICE.Erg', TYPE.A);
		expect(a.answers[0].name).toBe('ALICE.Erg');
		expect(ip4(a.answers[0].data)).toBe('192.0.2.7');
	});

	it('answers a CNAME for any type at that host', () => {
		const a = ask('www.alice.erg', TYPE.A);
		expect(a.answers).toHaveLength(1);
		expect(a.answers[0].type).toBe(TYPE.CNAME);
	});

	it('adds the addresses of a CNAME target outside the zones to A and AAAA answers', () => {
		const external = targets([
			['example.netlify.app', [
				...addressRecords('example.netlify.app', 'A', ['192.0.2.59', 'not an address'], 3600),
				...addressRecords('example.netlify.app', 'AAAA', ['2001:db8::9'], 20)
			]],
			['alice.erg', addressRecords('alice.erg', 'A', ['192.0.2.1'], 300)]
		]);
		const names = new Map([...zone.names, ['inner.erg', [{ host: '', type: 'CNAME', value: 'ALICE.erg.' } as WebRecord]]]);
		const withTargets: ZoneData = { ...zone, names, external };
		const at = (name: string, type: number) => resolve(withTargets, { name, type, class: 1 });
		expect(at('www.alice.erg', TYPE.A).answers.map((r) => r.type)).toEqual([TYPE.CNAME]);
		expect(at('www.alice.erg', TYPE.A).extra?.map((r) => [r.name, ip4(r.data), r.ttl])).toEqual([['example.netlify.app', '192.0.2.59', RECORD_TTL]]);
		expect(at('WWW.alice.erg', TYPE.AAAA).extra?.map((r) => [r.type, r.ttl])).toEqual([[TYPE.AAAA, 20]]);
		// Other types, targets in our zones and targets not looked up get the CNAME alone.
		expect(at('www.alice.erg', TYPE.TXT).extra).toBeUndefined();
		expect(at('inner.erg', TYPE.A).extra).toBeUndefined();
		expect(ask('www.alice.erg', TYPE.A).extra).toBeUndefined();
		expect(outsideTargets(names, zone.zones)).toEqual(['example.netlify.app']);
		// On the wire they follow the CNAME in the answer section.
		const reply = handleMessage(query('www.alice.erg', TYPE.A), 'udp', withTargets)!;
		expect(header(reply)).toMatchObject({ rcode: RCODE.NOERROR, an: 2 });
		expect(Array.from(reply.slice(-4))).toEqual([192, 0, 2, 59]);
	});

	it('distinguishes no data from no such name', () => {
		expect(ask('alice.erg', TYPE.DS)).toMatchObject({ rcode: RCODE.NOERROR, answers: [] });
		expect(ask('alice.erg', TYPE.DS).authority[0].type).toBe(TYPE.SOA);
		expect(ask('plain.ergo', TYPE.A)).toMatchObject({ rcode: RCODE.NOERROR, answers: [] });
		expect(ask('deep.alice.erg', TYPE.A)).toMatchObject({ rcode: RCODE.NOERROR, answers: [] }); // empty non-terminal
		expect(ask('nope.alice.erg', TYPE.A).rcode).toBe(RCODE.NXDOMAIN);
		expect(ask('missing.erg', TYPE.A).rcode).toBe(RCODE.NXDOMAIN);
		expect(ask('missing.erg', TYPE.A).authority[0].type).toBe(TYPE.SOA);
	});

	it('refers delegated hosts to their nameservers, but answers DS at the cut', () => {
		const referral = ask('x.shop.alice.erg', TYPE.A);
		expect(referral).toMatchObject({ rcode: RCODE.NOERROR, aa: false, answers: [] });
		expect(referral.authority.map((r) => [r.name, r.type])).toEqual([['shop.alice.erg', TYPE.NS], ['shop.alice.erg', TYPE.NS]]);
		expect(ask('shop.alice.erg', TYPE.NS).aa).toBe(false);
		const ds = ask('shop.alice.erg', TYPE.DS);
		expect(ds.aa).toBe(true);
		expect(Array.from(ds.answers[0].data)).toEqual([0x30, 0x39, 13, 2, ...new Array(32).fill(0xab)]);
		// A whole name can be delegated.
		expect(ask('www.delegated.erg', TYPE.A).authority[0].name).toBe('delegated.erg');
	});

	it('sends glue for nameservers inside a delegation, from the name\'s own records', () => {
		const glued: WebRecord[] = [
			{ host: '', type: 'NS', value: 'ns1.glue.erg' },
			{ host: '', type: 'NS', value: 'NS2.glue.erg.' },
			{ host: '', type: 'NS', value: 'ns.example.org' },
			{ host: 'ns1', type: 'A', value: '203.0.113.5' },
			{ host: 'ns1', type: 'AAAA', value: '2001:db8::5' },
			{ host: 'ns2', type: 'A', value: '203.0.113.6' },
			{ host: 'www', type: 'A', value: '203.0.113.7' },
			{ host: 'shop', type: 'NS', value: 'ns.shop.glue.erg' },
			{ host: 'shop', type: 'NS', value: 'ns1.glue.erg' }
		];
		const data: ZoneData = { ...zone, names: new Map([...zone.names, ['glue.erg', glued]]) };
		const glueOf = (name: string) => resolve(data, { name, type: TYPE.A, class: 1 }).glue?.map((record) => [record.name, record.type, record.data.length]);
		const expected = [['ns1.glue.erg', TYPE.A, 4], ['ns1.glue.erg', TYPE.AAAA, 16], ['ns2.glue.erg', TYPE.A, 4]];
		for (const name of ['glue.erg', 'ns1.glue.erg', 'x.shop.glue.erg']) expect(glueOf(name), name).toEqual(expected);
		// Nameservers outside the delegated zone get none; neither does a referral without any.
		expect(glueOf('x.shop.alice.erg')).toBeUndefined();
		expect(glueOf('www.delegated.erg')).toBeUndefined();
		// On the wire: in the additional section, before the OPT record.
		const reply = handleMessage(query('www.glue.erg', TYPE.A, { edns: 1232 }), 'udp', data)!;
		expect(header(reply)).toMatchObject({ rcode: RCODE.NOERROR, aa: false, tc: false, an: 0, ns: 3, ar: 4 });
		expect(Array.from(reply.slice(-15, -11))).toEqual([203, 0, 113, 6]);
	});

	it('truncates a UDP referral whose glue does not fit, never leaving glue out', () => {
		const servers = Array.from({ length: 8 }, (_, n) => `ns${n}`);
		const glued: WebRecord[] = servers.flatMap((host, n): WebRecord[] => [
			{ host: '', type: 'NS', value: `${host}.glued.erg` },
			{ host, type: 'A', value: `203.0.113.${n}` },
			{ host, type: 'AAAA', value: `2001:db8::${n}` }
		]);
		const data: ZoneData = { ...zone, names: new Map([...zone.names, ['glued.erg', glued]]) };
		const small = handleMessage(query('glued.erg', TYPE.A), 'udp', data)!;
		expect(header(small)).toMatchObject({ tc: true, an: 0, ns: 0, ar: 0 });
		expect(header(handleMessage(query('glued.erg', TYPE.A, { edns: 1232 }), 'udp', data)!)).toMatchObject({ tc: false, ns: 8, ar: 17 });
		expect(header(handleMessage(query('glued.erg', TYPE.A), 'tcp', data)!)).toMatchObject({ tc: false, ns: 8, ar: 16 });
	});

	it('answers SOA and NS at the zone apex', () => {
		expect(ask('erg', TYPE.SOA).answers[0].type).toBe(TYPE.SOA);
		expect(ask('ergo', TYPE.NS).answers).toHaveLength(2);
		expect(ask('erg', TYPE.A)).toMatchObject({ rcode: RCODE.NOERROR, answers: [] });
	});

	it('refuses other zones and classes, and answers ANY minimally', () => {
		expect(ask('example.com', TYPE.A).rcode).toBe(RCODE.REFUSED);
		expect(resolve(zone, { name: 'alice.erg', type: TYPE.A, class: 3 }).rcode).toBe(RCODE.REFUSED);
		const any = ask('alice.erg', TYPE.ANY);
		expect(any.answers).toHaveLength(1);
		expect(any.answers[0].type).toBe(TYPE.HINFO);
		expect(ask('erg', TYPE.ANY).answers[0].type).toBe(TYPE.HINFO);
		// Only at names that exist, and not inside a delegated zone.
		expect(ask('nobody.erg', TYPE.ANY)).toMatchObject({ rcode: RCODE.NXDOMAIN, answers: [] });
		expect(ask('nope.alice.erg', TYPE.ANY)).toMatchObject({ rcode: RCODE.NXDOMAIN, answers: [] });
		expect(ask('x.delegated.erg', TYPE.ANY)).toMatchObject({ aa: false, answers: [] });
		// At an alias, ANY gets the CNAME (RFC 8482 section 4.2).
		expect(ask('www.alice.erg', TYPE.ANY).answers.map((record) => record.type)).toEqual([TYPE.CNAME]);
	});

	it('answers RRSIG and NXNAME queries with an error', () => {
		expect(ask('alice.erg', TYPE.RRSIG).rcode).toBe(RCODE.NOTIMP);
		expect(ask('alice.erg', TYPE.NXNAME).rcode).toBe(RCODE.FORMERR);
	});
});

describe('wire format', () => {
	it('parses a query and builds a matching answer', () => {
		const message = query('alice.erg', TYPE.A, { id: 0xbeef });
		const parsed = parseQuery(message)!;
		expect(parsed.question).toEqual({ name: 'alice.erg', type: TYPE.A, class: 1 });
		const reply = handleMessage(message, 'udp', zone)!;
		expect(header(reply)).toMatchObject({ id: 0xbeef, qr: true, aa: true, rd: true, rcode: 0, an: 1, ar: 0 });
		// The answer's last 4 bytes are the address.
		expect(Array.from(reply.slice(-4))).toEqual([192, 0, 2, 7]);
	});

	it('echoes EDNS and answers SERVFAIL without fresh chain data', () => {
		const reply = handleMessage(query('alice.erg', TYPE.A, { edns: 4096 }), 'udp', zone)!;
		expect(header(reply).ar).toBe(1);
		expect(header(handleMessage(query('alice.erg', TYPE.A), 'udp', null)!).rcode).toBe(RCODE.SERVFAIL);
	});

	it('refuses other zones even before the first sync', () => {
		const zones = ['erg', 'ergo'];
		expect(header(handleMessage(query('example.com', TYPE.A), 'udp', null, undefined, zones)!).rcode).toBe(RCODE.REFUSED);
		expect(header(handleMessage(query('example.com', TYPE.A), 'tcp', null, undefined, zones)!).rcode).toBe(RCODE.REFUSED);
		expect(header(handleMessage(query('alice.ergo', TYPE.A), 'udp', null, undefined, zones)!).rcode).toBe(RCODE.SERVFAIL);
		expect(header(handleMessage(query('ERG', TYPE.SOA), 'udp', null, undefined, zones)!).rcode).toBe(RCODE.SERVFAIL);
	});

	it('answers FORMERR to names over 255 bytes on the wire', () => {
		const label = (size: number) => 'a'.repeat(size);
		// Three 63-byte labels, one of 59 and "erg": 3 * 64 + 60 + 4 + 1 = 257 bytes.
		const long = [label(63), label(63), label(63), label(59), 'erg'].join('.');
		expect(header(handleMessage(query(long, TYPE.A), 'udp', zone)!).rcode).toBe(RCODE.FORMERR);
		// 256 bytes is one too many as well.
		const over = [label(63), label(63), label(63), label(58), 'erg'].join('.');
		expect(header(handleMessage(query(over, TYPE.A), 'udp', zone)!).rcode).toBe(RCODE.FORMERR);
		// 255 bytes is the most there can be.
		const most = [label(63), label(63), label(63), label(57), 'erg'].join('.');
		expect(header(handleMessage(query(most, TYPE.A), 'udp', zone)!).rcode).toBe(RCODE.NXDOMAIN);
	});

	it('truncates large UDP answers so the client retries over TCP', () => {
		const many: WebRecord[] = Array.from({ length: 40 }, (_, index) => ({ host: '', type: 'A', value: `10.0.0.${index + 1}` }));
		const big = { ...zone, names: new Map([['many.erg', many]]) };
		const message = query('many.erg', TYPE.A);
		const udp = handleMessage(message, 'udp', big)!;
		expect(header(udp)).toMatchObject({ tc: true, an: 0 });
		expect(udp.length).toBeLessThanOrEqual(512);
		expect(header(handleMessage(message, 'tcp', big)!)).toMatchObject({ tc: false, an: 40 });
		// With EDNS the client may take up to 1232 bytes over UDP.
		expect(header(handleMessage(query('many.erg', TYPE.A, { edns: 4096 }), 'udp', big)!)).toMatchObject({ tc: false, an: 40 });
	});

	it('ignores responses and runts, and answers bad queries with an error', () => {
		expect(handleMessage(query('alice.erg', TYPE.A, { flags: 0x8100 }), 'udp', zone)).toBeNull();
		expect(handleMessage(Uint8Array.from([1, 2, 3]), 'udp', zone)).toBeNull();
		expect(header(handleMessage(query('alice.erg', TYPE.A, { flags: 0x2900 }), 'udp', zone)!).rcode).toBe(RCODE.NOTIMP);
		const compressed = Uint8Array.from([0, 7, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 12, 0, 1, 0, 1]);
		expect(header(handleMessage(compressed, 'udp', zone)!)).toMatchObject({ id: 7, rcode: RCODE.FORMERR });

		// A label holding a dot would otherwise be answered as www.alice.erg under a rewritten question.
		const dotted = Uint8Array.from([0, 8, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 9, ...Array.from('www.alicex', (c) => c.charCodeAt(0)), 3, 101, 114, 103, 0, 0, 1, 0, 1]);
		expect(header(handleMessage(dotted, 'udp', zone)!)).toMatchObject({ id: 8, rcode: RCODE.FORMERR, an: 0 });
		expect(header(handleMessage(query('a b.erg', TYPE.A), 'udp', zone)!).rcode).toBe(RCODE.FORMERR);
		expect(header(handleMessage(query('_dnslink.alice.erg', TYPE.TXT), 'udp', zone)!)).toMatchObject({ rcode: RCODE.NOERROR, an: 1 });
	});

	it('builds a header-only answer for an empty result', () => {
		const parsed = parseQuery(query('missing.erg', TYPE.A))!;
		const reply = buildResponse(parsed, resolve(zone, parsed.question), 'udp');
		expect(header(reply)).toMatchObject({ rcode: RCODE.NXDOMAIN, an: 0, ns: 1 });
	});
});

describe('DNSSEC', () => {
	const pem = generateKeyPem();
	const NOW = Date.UTC(2026, 10, 13, 22, 30);
	const signer = createSigner(pem, { now: () => NOW });
	const signed: ZoneData = { ...zone, names: new Map([...zone.names, ['alice.erg', [...SITE, { host: '_443._tcp', type: 'TLSA', value: `3 1 1 ${'ab'.repeat(32)}` }]]]), signer };
	const secure = (name: string, type: number) => signAnswer(resolve(signed, { name, type, class: 1 }), name.split('.').at(-1)!, signer);
	const u16 = (data: Uint8Array, at: number) => (data[at] << 8) | data[at + 1];
	const u32 = (data: Uint8Array, at: number) => ((data[at] << 24) | (data[at + 1] << 16) | (data[at + 2] << 8) | data[at + 3]) >>> 0;
	const publicKey = createPublicKey(pem);

	/** Checks an RRSIG over its RRset the way a validator does, with the public key. */
	function valid(set: ResourceRecord[], signature: ResourceRecord) {
		const data = signature.data;
		const head = data.slice(0, data.length - 64);
		const owner = writeName(set[0].name.toLowerCase());
		const rrs = set.map((record) => record.data).sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)))
			.flatMap((rdata) => [...owner, set[0].type >> 8, set[0].type & 0xff, 0, 1, ...head.slice(4, 8), rdata.length >> 8, rdata.length & 0xff, ...rdata]);
		return verify('sha256', Uint8Array.from([...head, ...rrs]), { key: publicKey, dsaEncoding: 'ieee-p1363' }, data.slice(data.length - 64));
	}
	const typesIn = (nsec: ResourceRecord) => {
		const data = nsec.data;
		let at = 0;
		while (data[at] !== 0) at += data[at] + 1;
		at += 1;
		const types: number[] = [];
		while (at < data.length) {
			const [window, length] = [data[at], data[at + 1]];
			for (let index = 0; index < length; index++) for (let bit = 0; bit < 8; bit++) if (data[at + 2 + index] & (0x80 >> bit)) types.push(window * 256 + index * 8 + bit);
			at += 2 + length;
		}
		return types;
	};

	it('computes the key tag and DS of the RFC 6605 example key', () => {
		const key = Buffer.from('GojIhhXUN/u4v54ZQqGSnyhWJwaubCvTmeexv7bR6edbkrSqQpF64cYbcB7wNcP+e+MAnLr+Wi9xMWyQLc8NAA==', 'base64');
		const dnskey = Uint8Array.from([1, 1, 3, 13, ...key]);
		expect(keyTag(dnskey)).toBe(55648);
		const example = { algorithm: 13, keyTag: 55648, dnskey, sign: () => new Uint8Array() } satisfies Signer;
		expect(dsRecord('example.net', example)).toEqual({ keyTag: 55648, algorithm: 13, digestType: 2, digest: 'b4c8c1fe2e7477127b27115656ad6256f424625bf5c1e2770ce6d6e37df61d17' });
	});

	it('signs answers with a day-long window starting an hour before the current hour', () => {
		const { answers } = secure('ALICE.erg', TYPE.A);
		expect(answers.map((record) => record.type)).toEqual([TYPE.A, TYPE.RRSIG]);
		const rrsig = answers[1].data;
		expect(u16(rrsig, 0)).toBe(TYPE.A);
		expect([rrsig[2], rrsig[3], u16(rrsig, 16)]).toEqual([13, 2, signer.keyTag]);
		expect(u32(rrsig, 12)).toBe(Date.UTC(2026, 10, 13, 21) / 1000);
		expect(u32(rrsig, 8) - u32(rrsig, 12)).toBe((24 + 1) * 3600);
		expect(valid([answers[0]], answers[1])).toBe(true);
	});

	it('serves a signed DNSKEY at each apex and TLSA for DANE', () => {
		const keys = secure('ergo', TYPE.DNSKEY).answers;
		expect(keys[0].data).toEqual(signer.dnskey);
		expect(valid([keys[0]], keys[1])).toBe(true);
		const tlsa = secure('_443._tcp.alice.erg', TYPE.TLSA).answers;
		expect(tlsa[0].type).toBe(TYPE.TLSA);
		expect(Array.from(tlsa[0].data.slice(0, 3))).toEqual([3, 1, 1]);
		expect(valid([tlsa[0]], tlsa[1])).toBe(true);
	});

	it('denies with one signed NSEC at the name: NODATA lists its types, a missing name is NXNAME', () => {
		const nodata = secure('alice.erg', 15 /* MX */);
		const nsec = nodata.authority.find((record) => record.type === TYPE.NSEC)!;
		expect(typesIn(nsec)).toEqual([TYPE.A, TYPE.TXT, TYPE.AAAA, TYPE.RRSIG, TYPE.NSEC]);
		expect(Array.from(nsec.data.slice(0, 2))).toEqual([1, 0]);
		const missing = secure('nobody.erg', TYPE.A);
		expect(missing.rcode).toBe(RCODE.NOERROR);
		expect(typesIn(missing.authority.find((record) => record.type === TYPE.NSEC)!)).toEqual([TYPE.RRSIG, TYPE.NSEC, TYPE.NXNAME]);
		const sets = missing.authority.filter((record) => record.type !== TYPE.RRSIG);
		const sigs = missing.authority.filter((record) => record.type === TYPE.RRSIG);
		sets.forEach((set, index) => expect(valid([set], sigs[index])).toBe(true));
	});

	it('signs the DS at a delegation, or proves there is none, and leaves the NS unsigned', () => {
		const secureCut = secure('x.shop.alice.erg', TYPE.A).authority.map((record) => record.type);
		expect(secureCut).toEqual([TYPE.NS, TYPE.NS, TYPE.DS, TYPE.RRSIG]);
		const insecure = signAnswer(resolve({ ...signed }, { name: 'delegated.erg', type: TYPE.A, class: 1 }), 'erg', signer).authority;
		expect(insecure.map((record) => record.type)).toEqual([TYPE.NS, TYPE.NSEC, TYPE.RRSIG]);
		expect(typesIn(insecure[1])).toEqual([TYPE.NS, TYPE.RRSIG, TYPE.NSEC]);
	});

	it('leaves glue unsigned in a signed referral', () => {
		const glued: WebRecord[] = [{ host: '', type: 'NS', value: 'ns1.glue.erg' }, { host: '', type: 'DS', value: `7 13 2 ${'cd'.repeat(32)}` }, { host: 'ns1', type: 'A', value: '203.0.113.5' }];
		const answer = signAnswer(resolve({ ...signed, names: new Map([['glue.erg', glued]]) }, { name: 'glue.erg', type: TYPE.A, class: 1 }), 'erg', signer);
		expect(answer.authority.map((record) => record.type)).toEqual([TYPE.NS, TYPE.DS, TYPE.RRSIG]);
		expect(answer.glue?.map((record) => record.type)).toEqual([TYPE.A]);
	});

	it('signs only for clients that set DO, and echoes DO', () => {
		const withDo = (name: string) => {
			const plain = query(name, TYPE.A, { edns: 1232 });
			plain[plain.length - 4] = 0x80;
			return plain;
		};
		const signedReply = handleMessage(withDo('nobody.erg'), 'udp', signed)!;
		expect(header(signedReply)).toMatchObject({ rcode: RCODE.NOERROR, ns: 4 });
		expect(signedReply[signedReply.length - 4]).toBe(0x80);
		expect(header(handleMessage(query('nobody.erg', TYPE.A, { edns: 1232 }), 'udp', signed)!)).toMatchObject({ rcode: RCODE.NXDOMAIN, ns: 1 });
		expect(header(handleMessage(withDo('nobody.erg'), 'udp', zone)!)).toMatchObject({ rcode: RCODE.NXDOMAIN, ns: 1 });
	});

	it('signs the CNAME but never the addresses of an outside target', () => {
		const withTargets: ZoneData = { ...signed, external: targets([['example.netlify.app', addressRecords('example.netlify.app', 'A', ['192.0.2.59'], 60)]]) };
		const answer = signAnswer(resolve(withTargets, { name: 'www.alice.erg', type: TYPE.A, class: 1 }), 'erg', signer);
		expect(answer.answers.map((r) => r.type)).toEqual([TYPE.CNAME, TYPE.RRSIG]);
		expect(valid([answer.answers[0]], answer.answers[1])).toBe(true);
		expect(answer.extra?.map((r) => [r.name, r.type, r.ttl])).toEqual([['example.netlify.app', TYPE.A, 60]]);
		const withDo = query('www.alice.erg', TYPE.A, { edns: 1232 });
		withDo[withDo.length - 4] = 0x80;
		const reply = handleMessage(withDo, 'udp', withTargets)!;
		expect(header(reply)).toMatchObject({ rcode: RCODE.NOERROR, an: 3, ns: 0 });
		// The A record sits just before the 11-byte OPT record.
		expect(Array.from(reply.slice(-15, -11))).toEqual([192, 0, 2, 59]);
	});

	it('answers a query for the NSEC itself with the NSEC', () => {
		for (const name of ['alice.erg', 'nobody.erg', 'erg']) {
			const answer = secure(name, TYPE.NSEC);
			expect(answer.rcode).toBe(RCODE.NOERROR);
			expect(answer.authority).toEqual([]);
			expect(answer.answers.map((record) => record.type)).toEqual([TYPE.NSEC, TYPE.RRSIG]);
			expect(valid([answer.answers[0]], answer.answers[1])).toBe(true);
		}
		// At an alias the NSEC is answered too, and lists the CNAME.
		const alias = secure('www.alice.erg', TYPE.NSEC).answers;
		expect(alias.map((record) => record.type)).toEqual([TYPE.NSEC, TYPE.RRSIG]);
		expect(typesIn(alias[0])).toEqual([TYPE.CNAME, TYPE.RRSIG, TYPE.NSEC]);
		// Without DO: the NSEC alone.
		for (const name of ['alice.erg', 'nobody.erg']) {
			const reply = handleMessage(query(name, TYPE.NSEC, { edns: 1232 }), 'udp', signed)!;
			expect(header(reply)).toMatchObject({ rcode: RCODE.NOERROR, an: 1, ns: 0 });
		}
		// Unsigned, there is no NSEC: plain NODATA, and an alias still answers its CNAME.
		expect(ask('alice.erg', TYPE.NSEC)).toMatchObject({ rcode: RCODE.NOERROR, answers: [] });
		expect(ask('www.alice.erg', TYPE.NSEC).answers[0].type).toBe(TYPE.CNAME);
	});

	it('signs the CNAME for ANY at an alias', () => {
		const answers = secure('www.alice.erg', TYPE.ANY).answers;
		expect(answers.map((record) => record.type)).toEqual([TYPE.CNAME, TYPE.RRSIG]);
		expect(valid([answers[0]], answers[1])).toBe(true);
	});

	it('publishes a standby key in the DNSKEY set, signed by the active key', () => {
		const next = createSigner(generateKeyPem());
		const keys = signAnswer(resolve({ ...signed, standbyKeys: [next.dnskey] }, { name: 'erg', type: TYPE.DNSKEY, class: 1 }), 'erg', signer).answers;
		expect(keys.map((record) => record.type)).toEqual([TYPE.DNSKEY, TYPE.DNSKEY, TYPE.RRSIG]);
		expect(keys.map((record) => record.data).slice(0, 2)).toEqual([signer.dnskey, next.dnskey]);
		expect(u16(keys[2].data, 16)).toBe(signer.keyTag);
		expect(valid(keys.slice(0, 2), keys[2])).toBe(true);
	});

	it('answers BADVERS to EDNS versions other than 0', () => {
		const message = query('alice.erg', TYPE.A, { edns: 1232 });
		message[message.length - 5] = 1;
		const reply = handleMessage(message, 'udp', signed)!;
		// BADVERS is 16: 0 in the header, 1 in the OPT extended rcode.
		expect(header(reply)).toMatchObject({ rcode: 0, an: 0, ar: 1 });
		expect(reply[reply.length - 6]).toBe(1);
	});

	it('truncates signed answers past the signing budget, over UDP and TCP alike, and charges only new signatures', () => {
		const message = query('alice.erg', TYPE.A, { edns: 1232 });
		message[message.length - 4] = 0x80;
		// A signer with nothing cached, so each signature has to be made.
		const data: ZoneData = { ...signed, signer: createSigner(pem, { now: () => NOW }) };
		const denied = () => false;
		expect(header(handleMessage(message, 'udp', data, denied)!)).toMatchObject({ tc: true, an: 0 });
		expect(header(handleMessage(message, 'tcp', data, denied)!)).toMatchObject({ tc: true, an: 0 });
		let asked = 0;
		expect(header(handleMessage(message, 'tcp', data, () => (asked += 1, true))!)).toMatchObject({ tc: false, an: 2 });
		expect(asked).toBe(1);
		// Now the signature is cached: it costs nothing, even past the budget.
		expect(header(handleMessage(message, 'udp', data, denied)!)).toMatchObject({ tc: false, an: 2 });
		// Unsigned answers do not use the budget.
		expect(header(handleMessage(query('alice.erg', TYPE.A, { edns: 1232 }), 'udp', data, denied)!)).toMatchObject({ tc: false, an: 1 });
	});

	it('keeps recent signatures, but not those for missing names', () => {
		const fresh = createSigner(pem, { now: () => NOW });
		const kept: boolean[] = [];
		const watching: Signer = { ...fresh, sign: (data, cache) => (kept.push(cache !== false), fresh.sign(data, cache)) };
		signAnswer(resolve(signed, { name: 'nobody.erg', type: TYPE.A, class: 1 }), 'erg', watching);
		// SOA kept, the NXNAME NSEC not.
		expect(kept).toEqual([true, false]);
		// ECDSA signatures are random, so the same object back means it came from the cache.
		const data = Uint8Array.from([1, 2, 3]);
		expect(fresh.sign(data)).toBe(fresh.sign(data));
		const once = Uint8Array.from([4, 5, 6]);
		expect(fresh.sign(once, false)).not.toBe(fresh.sign(once, false));
	});

	it('points NSEC next names past a delegation and keeps them within 255 bytes', () => {
		const nextOf = (nsec: ResourceRecord) => {
			const labels: string[] = [];
			for (let at = 0; nsec.data[at] !== 0; at += nsec.data[at] + 1) labels.push(String.fromCharCode(...nsec.data.slice(at + 1, at + 1 + nsec.data[at])));
			return labels;
		};
		const delegation = signAnswer(resolve(signed, { name: 'www.delegated.erg', type: TYPE.A, class: 1 }), 'erg', signer).authority;
		expect(nextOf(delegation.find((record) => record.type === TYPE.NSEC)!)).toEqual(['delegated\0', 'erg']);
		const below = secure('nobody.erg', TYPE.A).authority.find((record) => record.type === TYPE.NSEC)!;
		expect(nextOf(below)).toEqual(['\0', 'nobody', 'erg']);
		// 253 characters: \000.name would be 257 bytes on the wire.
		const longest = ['a'.repeat(63), 'b'.repeat(63), 'c'.repeat(63), 'd'.repeat(57), 'erg'].join('.');
		const long = secure(longest, TYPE.A).authority.find((record) => record.type === TYPE.NSEC)!;
		const next = nextOf(long);
		expect(next[0]).toBe(`${'a'.repeat(62)}b`);
		expect(next.reduce((size, label) => size + label.length + 1, 1)).toBeLessThanOrEqual(255);
		expect(valid([long], secure(longest, TYPE.A).authority.find((record) => record.type === TYPE.RRSIG && record.data[1] === TYPE.NSEC)!)).toBe(true);
	});

	it('makes the slip answer from the header and question only, never larger than the query', () => {
		for (const message of [query('alice.erg', TYPE.A), query('alice.erg', TYPE.AAAA, { edns: 1232, id: 7 }), query('x.example.com', TYPE.TXT, { flags: 0 })]) {
			const reply = slipResponse(message)!;
			expect(reply.length).toBeLessThanOrEqual(message.length);
			const sent = header(message);
			expect(header(reply)).toEqual({ id: sent.id, qr: true, aa: false, tc: true, rd: sent.rd, rcode: RCODE.NOERROR, an: 0, ns: 0, ar: 0 });
			expect(parseQuery(reply.map((byte, n) => (n === 2 ? byte & 0x7f : byte)))?.question).toEqual(parseQuery(message)?.question);
		}
		// Nothing for a response, a short message, a bad question or another opcode.
		const response = query('alice.erg', TYPE.A, { flags: 0x8000 });
		for (const message of [response, Uint8Array.from([1, 2, 3]), query('bad\x00name.erg', TYPE.A), query('alice.erg', TYPE.A, { flags: 0x2800 })]) {
			expect(slipResponse(message)).toBeNull();
		}
	});
});

describe('answer cache', () => {
	const pem = generateKeyPem();
	let now = Date.UTC(2026, 10, 13, 22, 30);
	const base = createSigner(pem, { now: () => now });
	let signs = 0;
	// Keeps every signature (also for missing names), so fresh answers are byte for byte the same.
	const signer: Signer = { ...base, sign: (data, _cache, budget) => (signs += 1, base.sign(data, true, budget)) };
	const data = (): ZoneData => ({ ...zone, signer });
	const withDo = (message: Uint8Array) => (message[message.length - 4] = 0x80, message);
	const names = ['alice.erg', 'ALICE.Erg', 'www.alice.erg', 'WwW.AlIcE.erg', 'shop.alice.erg', 'SHOP.alice.erg', 'x.shop.alice.erg', 'nope.erg', 'Nope.ERG', 'erg', 'ERG', 'plain.ergo', 'delegated.erg', 'DELEGATED.erg'];
	const types = [TYPE.A, TYPE.AAAA, TYPE.TXT, TYPE.NS, TYPE.DS, TYPE.DNSKEY, TYPE.NSEC, TYPE.SOA, TYPE.ANY, TYPE.CNAME];
	const kinds = [{}, { edns: 1232 }, { edns: 512, do: true }, { edns: 1232, do: true }];

	it('answers a repeated question with the same bytes as a fresh answer, with the id, RD bit and name case of each query', () => {
		const kept = data();
		for (const name of names) for (const type of types) for (const kind of kinds) for (const transport of ['udp', 'tcp'] as const) {
			const make = (asked: string, id: number, flags: number) => {
				const message = query(asked, type, { id, edns: (kind as { edns?: number }).edns, flags });
				return (kind as { do?: boolean }).do ? withDo(message) : message;
			};
			// Asked first in lowercase, with another id and RD bit.
			handleMessage(make(name.toLowerCase(), 7, 0), transport, kept);
			const message = make(name, 0xbeef, 0x0100);
			const fresh = handleMessage(message, transport, data())!;
			const again = handleMessage(message, transport, kept)!;
			expect(Buffer.from(again).equals(Buffer.from(fresh)), `${name} ${type} ${JSON.stringify(kind)} ${transport}`).toBe(true);
			// The question comes back as it was asked, case and all.
			expect(Buffer.from(again.subarray(12, message.length - (kind.edns ? 11 : 0))).equals(Buffer.from(message.subarray(12, message.length - (kind.edns ? 11 : 0))))).toBe(true);
			expect(header(again)).toMatchObject({ id: 0xbeef, rd: true });
		}
		// A repeated signed question is not signed again.
		const message = withDo(query('alice.erg', TYPE.TXT, { edns: 1232 }));
		handleMessage(message, 'udp', kept);
		const before = signs;
		expect(header(handleMessage(message, 'udp', kept)!)).toMatchObject({ an: 2, tc: false });
		expect(signs).toBe(before);
	});

	it('keeps no answer for a missing name, and stays within its bounds', () => {
		const kept = data();
		for (let n = 0; n < 200; n += 1) handleMessage(withDo(query(`gone${n}.erg`, TYPE.A, { edns: 1232 })), 'udp', kept);
		for (let n = 0; n < 200; n += 1) handleMessage(query(`gone${n}.alice.erg`, TYPE.A), 'udp', kept);
		expect(keptAnswers(kept).entries).toBe(0);
		// 25,000 different questions at a name that exists (no data of each type).
		for (let type = 1000; type < 26_000; type += 1) {
			const message = query('alice.erg', 0);
			message.set([type >> 8, type & 0xff], message.length - 4);
			handleMessage(message, 'udp', kept);
		}
		const { entries, bytes } = keptAnswers(kept);
		expect(entries).toBe(20_000);
		expect(bytes).toBeLessThanOrEqual(8 * 1024 * 1024);
	});

	it('keeps no A or AAAA answer at a CNAME outside the zones: its target is looked up again', () => {
		const looked = new Map<string, ResourceRecord[]>();
		const kept: ZoneData = { ...data(), external: { records: (host, type) => (looked.get(host) ?? []).filter((record) => record.type === type) } };
		const message = query('www.alice.erg', TYPE.A);
		// The target is not looked up yet: the CNAME alone.
		expect(header(handleMessage(message, 'udp', kept)!)).toMatchObject({ an: 1 });
		looked.set('example.netlify.app', addressRecords('example.netlify.app', 'A', ['192.0.2.59'], 60));
		expect(header(handleMessage(message, 'udp', kept)!)).toMatchObject({ an: 2 });
		expect(keptAnswers(kept).entries).toBe(0);
	});

	it('starts again when the signatures move to the next hour', () => {
		const kept = data();
		const message = withDo(query('alice.erg', TYPE.A, { edns: 1232 }));
		const first = handleMessage(message, 'udp', kept)!;
		expect(Buffer.from(handleMessage(message, 'udp', kept)!).equals(Buffer.from(first))).toBe(true);
		now += 3_600_000;
		const later = handleMessage(message, 'udp', kept)!;
		expect(Buffer.from(later).equals(Buffer.from(first))).toBe(false);
		expect(later.length).toBe(first.length);
	});
});
