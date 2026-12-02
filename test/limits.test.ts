import { createHmac, createSecretKey, randomBytes } from 'node:crypto';
import net from 'node:net';
import { describe, expect, it } from 'vitest';
import { BUCKETS, createBuckets, createSignBudget, createTcpLimits, createUdpLimiter, networkOf, siteOf, sipHash24, slotOf, take, TCP_MAX_PER_NETWORK, TCP_MAX_PER_SITE } from '../src/dns/limits';

/** The /24 or /56 the slow way, from the fully written address. */
function referenceNetwork(address: string) {
	if (net.isIPv4(address)) return address.split('.').slice(0, 3).join('.');
	const full = expand(address);
	if (full.startsWith('0000:0000:0000:0000:0000:ffff:')) {
		const [a, b] = full.split(':').slice(6).map((group) => parseInt(group, 16));
		return `${a >> 8}.${a & 0xff}.${b >> 8}`;
	}
	return full.slice(0, 17);
}
/** All eight groups, four digits each. */
function expand(address: string) {
	const [head, tail = ''] = address.split('::');
	const part = (text: string) => (text ? text.split(':') : []).flatMap((group) => {
		if (!group.includes('.')) return [group];
		const [a, b, c, d] = group.split('.').map(Number);
		return [((a << 8) | b).toString(16), ((c << 8) | d).toString(16)];
	});
	const left = part(head);
	const right = part(tail);
	const groups = address.includes('::') ? [...left, ...new Array(8 - left.length - right.length).fill('0'), ...right] : left;
	return groups.map((group) => group.padStart(4, '0')).join(':');
}
const randomGroup = () => Math.floor(Math.random() * 0x10000).toString(16);
/** A random IPv6 address in Node's compressed form. */
const randomIpv6 = () => new URL(`http://[${Array.from({ length: 8 }, () => (Math.random() < 0.3 ? '0' : randomGroup())).join(':')}]`).hostname.slice(1, -1);
const byte = () => Math.floor(Math.random() * 256);

describe('client addresses', () => {
	it('reads the /24, /56 and /48 of every address form Node gives', () => {
		const cases: [string, string, string][] = [
			['192.0.2.77', '192.0.2', '192.0.2'],
			['::ffff:192.0.2.77', '192.0.2', '192.0.2'],
			['::ffff:c000:24d', '192.0.2', '192.0.2'],
			['2001:db8:1:23ff::1', '2001:0db8:0001:23', '2001:0db8:0001'],
			['2001:db8::', '2001:0db8:0000:00', '2001:0db8:0000'],
			['::1', '0000:0000:0000:00', '0000:0000:0000'],
			['::', '0000:0000:0000:00', '0000:0000:0000'],
			['fe80::1%eth0', 'fe80:0000:0000:00', 'fe80:0000:0000'],
			['2001:DB8:A:B:C:D:E:F', '2001:0db8:000a:00', '2001:0db8:000a'],
			['64:ff9b::192.0.2.1', '0064:ff9b:0000:00', '0064:ff9b:0000']
		];
		for (const [address, network, site] of cases) expect([networkOf(address), siteOf(address)], address).toEqual([network, site]);
		for (let n = 0; n < 5000; n += 1) {
			const address = n % 3 === 0 ? `${byte()}.${byte()}.${byte()}.${byte()}` : randomIpv6();
			expect(networkOf(address), address).toBe(referenceNetwork(address));
		}
		for (const bad of ['', 'x', '1.2.3', '1.2.3.4.5', '256.1.1.1', '01.2.3.4', ':::', '1::2::3', '1:2:3:4:5:6:7:8:9', '12345::', 'g::1']) {
			expect(networkOf(bad), bad).toBe(bad);
		}
	});
});

describe('SipHash-2-4', () => {
	it('matches the reference test vectors', () => {
		// Key 00 01 … 0f; messages 00 01 … of each length (the SipHash paper and its vectors.h).
		const key = Uint32Array.from([0x03020100, 0x07060504, 0x0b0a0908, 0x0f0e0d0c]);
		const data = Uint8Array.from({ length: 64 }, (_, n) => n);
		const out = new Uint32Array(2);
		const hex = (length: number) => {
			sipHash24(key, data, length, out);
			return out[1].toString(16).padStart(8, '0') + out[0].toString(16).padStart(8, '0');
		};
		expect(hex(0)).toBe('726fdb47dd0e0e31');
		expect(hex(1)).toBe('74f839c593dc67fd');
		expect(hex(15)).toBe('a129ca6149be45e5');
	});
});

describe('client buckets', () => {
	it('spreads networks evenly and picks other buckets in another process', () => {
		const one = createBuckets();
		const other = createBuckets();
		// One address from each of 200,000 different networks.
		const seen = new Map<string, string>();
		while (seen.size < 200_000) {
			const address = seen.size % 2 ? `${byte()}.${byte()}.${byte()}.1` : randomIpv6();
			seen.set(networkOf(address), address);
		}
		const networks = [...seen.values()];
		const counts = new Uint32Array(BUCKETS);
		for (const address of networks) counts[slotOf(one, address)] += 1;
		// About 3 a bucket: no bucket far above that, and most buckets used.
		expect(Math.max(...counts)).toBeLessThan(20);
		expect(counts.filter((count) => count > 0).length).toBeGreaterThan(BUCKETS * 0.9);
		const sample = networks.slice(0, 200);
		expect(sample.filter((address) => slotOf(one, address) === slotOf(other, address)).length).toBeLessThan(5);
		// The /56 picks the bucket: addresses in it share one, the next /56 does not.
		expect(slotOf(one, '2001:db8:1:2300::1')).toBe(slotOf(one, '2001:db8:1:23ff:ffff::9'));
		expect(slotOf(one, '192.0.2.1')).toBe(slotOf(one, '::ffff:192.0.2.200'));
		expect(slotOf(one, '2001:db8:1:2300::1', 'site')).toBe(slotOf(one, '2001:db8:1:ff00::1', 'site'));
	});

	it('picks a bucket in less time than an HMAC of the network, measured in the same run', () => {
		const buckets = createBuckets();
		const key = createSecretKey(randomBytes(32));
		const addresses = Array.from({ length: 20_000 }, (_, n) => (n % 2 ? `${byte()}.${byte()}.${byte()}.1` : randomIpv6()));
		const timeOf = (pick: (address: string) => number) => {
			const started = performance.now();
			for (const address of addresses) pick(address);
			return performance.now() - started;
		};
		// Rounds take turns and the best of each counts, so load on the machine
		// slows both alike. On a laptop the pick takes about a fifth of the HMAC's time.
		let ours = Infinity;
		let hmac = Infinity;
		for (let round = 0; round < 5; round += 1) {
			ours = Math.min(ours, timeOf((address) => slotOf(buckets, address)));
			hmac = Math.min(hmac, timeOf((address) => createHmac('sha256', key).update(networkOf(address)).digest().readUInt32BE(0)));
		}
		expect(ours).toBeLessThan(hmac);
	});

	it('keeps answering new real networks through a flood from 320,000 random networks', () => {
		const buckets = createBuckets();
		const real = ['192.0.2.1', '198.51.100.1', '203.0.113.1', ...Array.from({ length: 10 }, (_, n) => `2001:db8:${n + 1}::1`)];
		expect(new Set(real.map(networkOf)).size).toBe(13);
		const start = Date.now();
		let answered = 0;
		// 16 seconds of 20,000 queries a second from new random networks. After the
		// first 120,000, the real networks start: 5 queries a second each for 10
		// seconds (the default rate is 20).
		for (let ms = 0; ms < 16_000; ms += 1) {
			for (let n = 0; n < 20; n += 1) take(buckets, slotOf(buckets, n % 2 ? `${byte()}.${byte()}.${byte()}.${byte()}` : `2a0${byte() % 10}:${randomGroup()}:${randomGroup()}:${randomGroup()}::1`), 20, start + ms);
			if (ms >= 6000 && ms % 200 === 0) for (const address of real) if (take(buckets, slotOf(buckets, address), 20, start + ms)) answered += 1;
		}
		expect(answered).toBe(50 * 13);
		expect([buckets.tokens.length, buckets.at.length]).toEqual([BUCKETS, BUCKETS]);
		// A network that sends too much is still limited: burst 40, then 20 a second.
		// (Asked once the flood has stopped: a flooding network can share its bucket.)
		let through = 0;
		for (let n = 0; n < 100; n += 1) if (take(buckets, slotOf(buckets, '2001:db8:ff::1'), 20, start + 18_000)) through += 1;
		expect(through).toBe(40);
	});
});

describe('UDP slip', () => {
	it('sends every 2nd query over the limit an empty truncated answer, and the rest nothing', () => {
		const limit = createUdpLimiter(20, 2);
		const now = Date.now();
		const results = Array.from({ length: 1000 }, (_, n) => limit(`192.0.2.${n % 250}`, now));
		expect(results.filter((result) => result === 'answer')).toHaveLength(40);
		expect(results.filter((result) => result === 'slip')).toHaveLength(480);
		expect(results.filter((result) => result === 'drop')).toHaveLength(480);
		// Another network is not affected.
		expect(limit('198.51.100.1', now)).toBe('answer');
	});

	it('drops every query over the limit with slip 0, and slips every 3rd with 3', () => {
		const now = Date.now();
		const off = createUdpLimiter(20, 0);
		expect(Array.from({ length: 100 }, () => off('192.0.2.1', now)).filter((result) => result === 'slip')).toHaveLength(0);
		const third = createUdpLimiter(20, 3);
		expect(Array.from({ length: 100 }, () => third('192.0.2.1', now)).filter((result) => result === 'slip')).toHaveLength(20);
	});

	it('limits UDP queries per IPv6 /48 as well as per /56', () => {
		const limit = createUdpLimiter(20, 0);
		const now = Date.now();
		// 256 /56s in one /48, each sending 40 (its own burst): the /48 answers twice one /56's burst.
		let answered = 0;
		for (let net56 = 0; net56 < 256; net56 += 1) {
			for (let n = 0; n < 40; n += 1) if (limit(`2001:db8:7:${(net56 << 8).toString(16)}::${n + 1}`, now) === 'answer') answered += 1;
		}
		expect(answered).toBe(80);
		// Another /48 is not affected, and its /56 still has its own limit.
		expect(Array.from({ length: 100 }, () => limit('2001:db8:8:100::1', now)).filter((result) => result === 'answer')).toHaveLength(40);
		// A /56 refused by its /48 keeps its own tokens.
		const fresh = createUdpLimiter(20, 0);
		for (let n = 0; n < 80; n += 1) fresh(`2001:db8:9:${(n << 8).toString(16)}::1`, now);
		expect(fresh('2001:db8:9:ff00::1', now)).toBe('drop');
		expect(fresh('2001:db8:9:ff00::1', now + 50)).toBe('answer');
	});
});

describe('signing budget', () => {
	it('gives one network at most a tenth of the budget, and takes nothing when either says no', () => {
		const budget = createSignBudget(100);
		const now = Date.now();
		// One /24 gets a tenth (10 a second, burst 20); one /48 likewise, across its /56s.
		expect(Array.from({ length: 50 }, (_, n) => budget(`192.0.2.${n}`, now)).filter(Boolean)).toHaveLength(20);
		let site = 0;
		for (let net56 = 0; net56 < 256; net56 += 1) if (budget(`2001:db8:b:${(net56 << 8).toString(16)}::1`, now)) site += 1;
		expect(site).toBe(20);
		// Other networks share the rest: 200 in all.
		let others = 0;
		for (let n = 0; n < 40; n += 1) for (let m = 0; m < 30; m += 1) if (budget(`198.51.${n}.1`, now)) others += 1;
		expect(others).toBe(160);
		// With the budget used up, a network's share is not taken.
		const asking = '203.0.113.1';
		expect(Array.from({ length: 30 }, () => budget(asking, now)).some(Boolean)).toBe(false);
		expect(Array.from({ length: 30 }, () => budget(asking, now + 1000)).filter(Boolean)).toHaveLength(20);
	});
});

describe('TCP limits', () => {
	it('limits connections per IPv6 /48 as well as per /56', () => {
		const limits = createTcpLimits({ rate: 20, signRate: 500 });
		// 256 /56s in one /48, each trying 8 connections.
		let accepted = 0;
		for (let net56 = 0; net56 < 256; net56 += 1) {
			for (let n = 0; n < 8; n += 1) if (limits.connect(`2001:db8:7:${(net56 << 8).toString(16)}::${n + 1}`)) accepted += 1;
		}
		expect(accepted).toBe(TCP_MAX_PER_SITE);
		// Another /48 still gets in, up to 8 for one /56.
		const other = Array.from({ length: 10 }, () => limits.connect('2001:db8:8:100::1'));
		expect(other.filter(Boolean)).toHaveLength(TCP_MAX_PER_NETWORK);
		// Closing frees a place.
		other[0]!.end();
		other[0]!.end();
		expect(limits.connect('2001:db8:8:100::2')).not.toBeNull();
		// IPv4 counts per /24.
		expect(Array.from({ length: 10 }, (_, n) => limits.connect(`192.0.2.${n}`)).filter(Boolean)).toHaveLength(TCP_MAX_PER_NETWORK);
	});

	it('makes room by closing the least recently active idle connection in the full group', () => {
		const limits = createTcpLimits({ rate: 20, signRate: 500, maxConnections: 20 });
		const make = (busy = false) => {
			const state = { busy, closed: false };
			return { state, connection: { idle: () => !state.busy, close: () => { state.closed = true; } } };
		};
		// A /24 full of idle connections: the one touched least recently goes.
		const net = Array.from({ length: TCP_MAX_PER_NETWORK }, () => make());
		const handles = net.map(({ connection }, n) => limits.connect(`192.0.2.${n}`, connection)!);
		handles[0].touch();
		const extra = make();
		expect(limits.connect('192.0.2.200', extra.connection)).not.toBeNull();
		expect(net.map(({ state }) => state.closed)).toEqual([false, true, false, false, false, false, false, false]);
		expect(limits.open).toBe(TCP_MAX_PER_NETWORK);
		// Busy connections stay: with none idle, the new one is refused.
		for (const { state } of [...net, extra]) state.busy = true;
		expect(limits.connect('192.0.2.201', make().connection)).toBeNull();
		// The server is full (20) with 12 more from other networks: an idle one there goes, not a busy /24 one.
		const others = Array.from({ length: 12 }, (_, n) => make());
		others.forEach(({ connection }, n) => expect(limits.connect(`198.51.${n}.1`, connection)).not.toBeNull());
		expect(limits.connect('203.0.113.1', make().connection)).not.toBeNull();
		expect(others.map(({ state }) => state.closed)).toEqual([true, ...new Array(11).fill(false)]);
		expect(limits.open).toBe(20);
	});

	it('limits queries per IPv6 /48 as well as per /56', () => {
		const limits = createTcpLimits({ rate: 20, signRate: 500 });
		const now = Date.now();
		// One /56: 5x the rate, burst 200.
		expect(Array.from({ length: 300 }, () => limits.query('2001:db8:9:100::1', now)).filter(Boolean)).toHaveLength(200);
		// Its /48 as a whole: 10x the rate, burst 400; the first /56 used 200 of it.
		let more = 0;
		for (let net56 = 2; net56 < 256; net56 += 1) for (let n = 0; n < 10; n += 1) if (limits.query(`2001:db8:9:${(net56 << 8).toString(16)}::1`, now)) more += 1;
		expect(more).toBe(200);
		expect(limits.query('2001:db8:a::1', now)).toBe(true);
	});

	it('takes no query token from a /56 when its /48 says no', () => {
		const limits = createTcpLimits({ rate: 20, signRate: 500 });
		const now = Date.now();
		// Two /56s use up their /48 (burst 400).
		for (const other of ['2001:db8:c:100::1', '2001:db8:c:200::1']) expect(Array.from({ length: 200 }, () => limits.query(other, now)).every(Boolean)).toBe(true);
		const asking = '2001:db8:c:300::1';
		expect(Array.from({ length: 300 }, () => limits.query(asking, now)).some(Boolean)).toBe(false);
		// A second later the /48 has 200 again, and the /56 still has its whole burst of 200.
		expect(Array.from({ length: 300 }, () => limits.query(asking, now + 1000)).filter(Boolean)).toHaveLength(200);
	});

	it('takes no share of the signing budget from a network when the budget says no', () => {
		const limits = createTcpLimits({ rate: 20, signRate: 100 });
		const now = Date.now();
		// Ten sites use up the budget (burst 200) with their shares (burst 20 each).
		for (let site = 0; site < 10; site += 1) for (let n = 0; n < 20; n += 1) expect(limits.canSign(`2001:db8:${(0x200 + site).toString(16)}::1`, now)).toBe(true);
		const asking = '2001:db8:300::1';
		expect(Array.from({ length: 50 }, () => limits.canSign(asking, now)).some(Boolean)).toBe(false);
		// A second later the budget has 100 again, and the network still has its whole share of 20.
		expect(Array.from({ length: 50 }, () => limits.canSign(asking, now + 1000)).filter(Boolean)).toHaveLength(20);
	});

	it('gives one network at most a tenth of the TCP signing budget', () => {
		const limits = createTcpLimits({ rate: 20, signRate: 100 });
		const now = Date.now();
		// Every /56 of one /48 asks: together they get one share, burst 20.
		let signed = 0;
		for (let net56 = 0; net56 < 256; net56 += 1) for (let n = 0; n < 4; n += 1) if (limits.canSign(`2001:db8:b:${(net56 << 8).toString(16)}::1`, now)) signed += 1;
		expect(signed).toBe(20);
		// Other networks still get theirs, until the whole budget (burst 200) is spent.
		let others = 0;
		for (let site = 0; site < 20; site += 1) for (let n = 0; n < 30; n += 1) if (limits.canSign(`2001:db8:${(0x100 + site).toString(16)}::1`, now)) others += 1;
		expect(others).toBe(180);
		expect(limits.canSign('198.51.100.1', now)).toBe(false);
	});
});
