import { describe, expect, it } from 'vitest';
import { TYPE } from '../src/dns/zone';
import { createTargetCache, isPublicAddress, MAX_STALE_MS, MISSING_RETRY_MS, STALE_TTL, type Family, type LookupResult } from '../src/dns/targets';

/** A cache over a fake upstream and clock; `calls` lists the lookups made. */
function setup(upstream: Record<string, Partial<Record<Family, LookupResult>>>) {
	let at = 1_000_000;
	const calls: string[] = [];
	const cache = createTargetCache({
		now: () => at,
		lookup: async (host, family) => {
			calls.push(`${host} ${family}`);
			return upstream[host]?.[family] ?? { status: 'missing' };
		}
	});
	const ok = (address: string, ttl: number): LookupResult => ({ status: 'ok', addresses: [{ address, ttl }] });
	const served = (host: string, type: number) => cache.records(host, type).map((record) => [Array.from(record.data).join('.'), record.ttl]);
	return { cache, calls, ok, served, advance: (seconds: number) => (at += seconds * 1000) };
}

// Target addresses must be public, so these are public resolvers' addresses (documentation ranges are dropped).
describe('CNAME target addresses', () => {
	it('serves the TTL that is left, never a fresh one', async () => {
		const upstream: Parameters<typeof setup>[0] = {};
		const t = setup(upstream);
		upstream['site.example'] = { A: t.ok('1.1.1.1', 300) };
		await t.cache.refresh(['site.example']);
		expect(t.served('site.example', TYPE.A)).toEqual([['1.1.1.1', 300]]);
		t.advance(100);
		expect(t.served('site.example', TYPE.A)).toEqual([['1.1.1.1', 200]]);
		t.advance(199);
		expect(t.served('site.example', TYPE.A)).toEqual([['1.1.1.1', 1]]);
		// Not due yet a minute before expiry is over: no lookup on a refresh.
		const before = t.calls.length;
		t.advance(-60);
		await t.cache.refresh(['site.example']);
		expect(t.calls.length).toBe(before);
	});

	it('keeps each family on its own: a timeout keeps the last answer, either way round', async () => {
		const upstream: Parameters<typeof setup>[0] = {};
		const t = setup(upstream);
		upstream['dual.example'] = { A: t.ok('149.112.112.112', 90), AAAA: { status: 'ok', addresses: [{ address: '2620:fe::fe', ttl: 300 }] } };
		await t.cache.refresh(['dual.example']);
		t.advance(90);
		upstream['dual.example'] = { A: t.ok('208.67.222.222', 90), AAAA: { status: 'failed' } };
		await t.cache.refresh(['dual.example']);
		expect(t.served('dual.example', TYPE.A)).toEqual([['208.67.222.222', 90]]);
		expect(t.cache.records('dual.example', TYPE.AAAA).map((record) => record.ttl)).toEqual([210]);
		// The other way round: AAAA refreshes, A times out and keeps its address.
		t.advance(80);
		upstream['dual.example'] = { A: { status: 'failed' }, AAAA: { status: 'ok', addresses: [{ address: '2620:fe::9', ttl: 300 }] } };
		await t.cache.refresh(['dual.example']);
		expect(t.served('dual.example', TYPE.A)).toEqual([['208.67.222.222', 10]]);
		expect(Buffer.from(t.cache.records('dual.example', TYPE.AAAA)[0].data).toString('hex')).toBe('262000fe000000000000000000000009');
	});

	it('clears a family on "no such data" and asks again later', async () => {
		const upstream: Parameters<typeof setup>[0] = {};
		const t = setup(upstream);
		upstream['site.example'] = { A: t.ok('1.1.1.1', 300), AAAA: { status: 'ok', addresses: [{ address: '2606:4700:4700::1111', ttl: 300 }] } };
		await t.cache.refresh(['site.example']);
		t.advance(300);
		upstream['site.example'] = { A: t.ok('1.1.1.1', 300), AAAA: { status: 'missing' } };
		await t.cache.refresh(['site.example']);
		expect(t.cache.records('site.example', TYPE.AAAA)).toEqual([]);
		expect(t.served('site.example', TYPE.A)).toEqual([['1.1.1.1', 300]]);
		// A target with no addresses at all is asked again after the negative interval, not every loop.
		upstream['empty.example'] = {};
		await t.cache.refresh(['site.example', 'empty.example']);
		const asked = t.calls.filter((call) => call.startsWith('empty')).length;
		t.advance(MISSING_RETRY_MS / 1000 - 1);
		upstream['site.example'] = { A: t.ok('1.1.1.1', 600) };
		await t.cache.refresh(['site.example', 'empty.example']);
		expect(t.calls.filter((call) => call.startsWith('empty')).length).toBe(asked);
		t.advance(1);
		await t.cache.refresh(['site.example', 'empty.example']);
		expect(t.calls.filter((call) => call.startsWith('empty')).length).toBe(asked + 2);
	});

	it('serves expired addresses with a short TTL while lookups fail, for at most an hour', async () => {
		const upstream: Parameters<typeof setup>[0] = {};
		const t = setup(upstream);
		upstream['site.example'] = { A: t.ok('1.1.1.1', 300) };
		await t.cache.refresh(['site.example']);
		upstream['site.example'] = { A: { status: 'failed' }, AAAA: { status: 'failed' } };
		t.advance(301);
		await t.cache.refresh(['site.example']);
		expect(t.served('site.example', TYPE.A)).toEqual([['1.1.1.1', STALE_TTL]]);
		t.advance(MAX_STALE_MS / 1000);
		expect(t.served('site.example', TYPE.A)).toEqual([]);
	});

	it('serves nothing once addresses expire after a lookup that worked', async () => {
		const upstream: Parameters<typeof setup>[0] = {};
		const t = setup(upstream);
		upstream['short.example'] = { A: t.ok('1.1.1.1', 10) };
		await t.cache.refresh(['short.example']);
		expect(t.served('short.example', TYPE.A)).toEqual([['1.1.1.1', 10]]);
		t.advance(11);
		expect(t.served('short.example', TYPE.A)).toEqual([]);
		// The next lookup brings the new address.
		upstream['short.example'] = { A: t.ok('1.0.0.1', 10) };
		await t.cache.refresh(['short.example']);
		expect(t.served('short.example', TYPE.A)).toEqual([['1.0.0.1', 10]]);
		// A failure before expiry leaves the addresses for their TTL, then serves them stale.
		upstream['short.example'] = { A: { status: 'failed' } };
		t.advance(5);
		await t.cache.refresh(['short.example']);
		expect(t.served('short.example', TYPE.A)).toEqual([['1.0.0.1', 5]]);
		t.advance(10);
		expect(t.served('short.example', TYPE.A)).toEqual([['1.0.0.1', 10]]);
		// A lookup that works again ends stale serving.
		upstream['short.example'] = { A: t.ok('8.8.8.8', 10) };
		await t.cache.refresh(['short.example']);
		t.advance(11);
		expect(t.served('short.example', TYPE.A)).toEqual([]);
	});

	it('says when the next kept family runs out', async () => {
		const upstream: Parameters<typeof setup>[0] = {};
		const t = setup(upstream);
		expect(t.cache.nextExpiry()).toBeNull();
		upstream['a.example'] = { A: t.ok('8.8.4.4', 300), AAAA: { status: 'ok', addresses: [{ address: '2606:4700:4700::1111', ttl: 20 }] } };
		upstream['b.example'] = { A: t.ok('9.9.9.9', 60) };
		await t.cache.refresh(['a.example', 'b.example']);
		const start = t.cache.nextExpiry()!;
		t.advance(20);
		// The AAAA set has run out; the next one is b.example's A, 40 s later.
		expect(t.cache.nextExpiry()).toBe(start + 40_000);
	});

	it('forgets targets no name points at any more, and answers only A and AAAA', async () => {
		const upstream: Parameters<typeof setup>[0] = {};
		const t = setup(upstream);
		upstream['old.example'] = { A: t.ok('1.1.1.1', 300) };
		await t.cache.refresh(['old.example']);
		expect(t.cache.records('old.example', TYPE.TXT)).toEqual([]);
		await t.cache.refresh([]);
		expect(t.cache.records('old.example', TYPE.A)).toEqual([]);
	});

	it('treats a lookup that throws as a failure', async () => {
		let at = 0;
		let fail = false;
		const cache = createTargetCache({
			now: () => at,
			lookup: async () => {
				if (fail) throw new Error('boom');
				return { status: 'ok', addresses: [{ address: '1.1.1.1', ttl: 300 }] };
			}
		});
		await cache.refresh(['site.example']);
		fail = true;
		at += 300_000;
		await cache.refresh(['site.example']);
		expect(cache.records('site.example', TYPE.A).map((record) => record.ttl)).toEqual([STALE_TTL]);
	});

	it('keeps only public addresses', async () => {
		const upstream: Parameters<typeof setup>[0] = {};
		const t = setup(upstream);
		upstream['mixed.example'] = {
			A: { status: 'ok', addresses: ['10.1.2.3', '1.1.1.1', '127.0.0.1', '192.168.1.1'].map((address) => ({ address, ttl: 300 })) },
			AAAA: { status: 'ok', addresses: ['::1', 'fd00::1', '::ffff:10.0.0.1', '2002:a00:1::1', '2001:0:4136:e378:8000:63bf:3fff:fdd2'].map((address) => ({ address, ttl: 300 })) }
		};
		upstream['inside.example'] = { A: t.ok('127.0.0.1', 300) };
		await t.cache.refresh(['mixed.example', 'inside.example']);
		expect(t.served('mixed.example', TYPE.A)).toEqual([['1.1.1.1', 300]]);
		// Nothing public left: as if there were no such data.
		expect(t.cache.records('mixed.example', TYPE.AAAA)).toEqual([]);
		expect(t.cache.records('inside.example', TYPE.A)).toEqual([]);
	});

	it('knows which addresses are not public', () => {
		const notPublic = [
			'0.1.2.3', '10.0.0.1', '100.64.0.1', '100.127.255.255', '127.0.0.1', '127.255.255.254', '169.254.169.254',
			'172.16.0.1', '172.31.255.255', '192.0.0.8', '192.0.2.7', '192.88.99.1', '192.168.0.1', '198.18.0.1', '198.19.255.255',
			'198.51.100.7', '203.0.113.7', '224.0.0.251', '239.255.255.250', '240.0.0.1', '255.255.255.255',
			'::', '::1', '::127.0.0.1', 'fc00::1', 'fd12:3456::1', 'fe80::1', 'febf::1', 'fec0::1', 'ff02::fb', 'ff0e::1',
			'2001:db8::1', '2001:0db8:ffff::1', '3fff::1', '100::1', '64:ff9b::a00:1', '64:ff9b::808:808',
			'::ffff:127.0.0.1', '::ffff:10.0.0.1', '::ffff:192.168.1.1', '::ffff:169.254.169.254', '::ffff:192.0.2.1',
			'::ffff:7f00:1', '0:0:0:0:0:ffff:a00:1', '::ffff:8.8.8.8',
			// 6to4 (here of 10.0.0.1, 127.0.0.1 and 8.8.8.8) and Teredo.
			'2002:a00:1::1', '2002:7f00:1::', '2002:808:808::1', '2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff',
			'2001::1', '2001:0:4136:e378:8000:63bf:3fff:fdd2', '2001:0:ffff:ffff:ffff:ffff:ffff:ffff',
			'not an address', '', '1.1.1', '01.1.1.1'
		];
		for (const address of notPublic) expect(isPublicAddress(address), address).toBe(false);
		for (const address of ['1.1.1.1', '8.8.8.8', '100.63.255.255', '100.128.0.1', '172.15.255.255', '172.32.0.1', '192.0.1.255', '192.169.0.1', '223.255.255.255', '2606:4700:4700::1111', '2620:fe::fe', '2a00:1450:4001::1', '2001:4860:4860::8888', '2003::1', '2001:200::1']) {
			expect(isPublicAddress(address), address).toBe(true);
		}
	});
});
