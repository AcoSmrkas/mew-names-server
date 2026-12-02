import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { ENRS_MANIFEST, handleRequest } from '../src/api/routes';
import { createLimiter, startApiServer } from '../src/api/server';
import type { NameView } from '../src/chain/nameIndex';
import { addressOf, HEIGHT, recordBox, setup } from './fixtures';

const NFT = { alice: 'a1'.repeat(32), old: 'a2'.repeat(32), bob: 'a4'.repeat(32), seized: 'a3'.repeat(32) };
function world() {
	const result = setup({
		names: { 'alice.erg': { tokenId: NFT.alice }, 'old.erg': { tokenId: NFT.old }, 'bob.erg': { tokenId: NFT.bob }, 'seized.erg': { tokenId: NFT.seized } },
		boxes: [
			recordBox({ name: 'alice.erg', tokenId: NFT.alice, controller: 'alice' }),
			recordBox({ name: 'old.erg', tokenId: NFT.old, expiry: HEIGHT }),
			recordBox({ name: 'bob.erg', tokenId: NFT.bob, controller: 'bob' }),
			recordBox({ name: 'seized.erg', tokenId: NFT.seized, creationHeight: HEIGHT - 10, expiry: HEIGHT + 10_000_000 })
		]
	});
	return { ...result, get: (url: string) => handleRequest(result.index, 'GET', url) };
}

describe('ENRS', () => {
	it('answers the wallet standard: manifest, name to address, and its error codes', async () => {
		const { index, get } = world();
		await index.refresh();
		expect((await get('/.well-known/enrs'))).toMatchObject({ status: 200, headers: { 'cache-control': 'public, max-age=300' } });
		expect((await get('/.well-known/enrs'))!.body).toEqual({ versions: [1], network: 'mainnet', name: 'Mew Names', capabilities: { resolution: { suffixes: ['.erg', '.ergo'] } } });
		expect(ENRS_MANIFEST.capabilities.resolution.suffixes.every((suffix) => /[^1-9A-HJ-NP-Za-km-z]/.test(suffix))).toBe(true);
		expect((await get('/v1/names/resolve?name=alice.erg'))).toEqual({ status: 200, body: { name: 'alice.erg', address: addressOf('alice') }, headers: { 'cache-control': 'no-store' } });
		// The name comes back in its canonical form; the wallet shows both when they differ.
		expect((await get('/v1/names/resolve?name=ALICE.ERG'))!.body).toEqual({ name: 'alice.erg', address: addressOf('alice') });
		expect((await get('/v1/names/resolve?name=%20alice.erg%20'))!.body).toEqual({ name: 'alice.erg', address: addressOf('alice') });
		expect((await get('/v1/names/resolve?name=bob.erg'))!.body).toMatchObject({ address: addressOf('bob') });
		expect((await get('/v1/names/resolve?name=nobody.erg'))).toMatchObject({ status: 404, body: { error: { code: 'not_registered' } } });
		expect((await get('/v1/names/resolve?name=old.erg'))).toMatchObject({ status: 410, body: { error: { code: 'expired' } } });
		// Issued, but its record cannot be used: never not_registered, which reads as "free to register".
		expect((await get('/v1/names/resolve?name=seized.erg'))).toMatchObject({ status: 409, body: { error: { code: 'unresolvable' } }, headers: { 'cache-control': 'no-store' } });
		expect((await get('/v1/names/resolve?name=not%20a%20name'))).toMatchObject({ status: 400, body: { error: { code: 'invalid_name' } } });
		expect((await get('/v1/names/resolve?name=$alice'))).toMatchObject({ status: 400, body: { error: { code: 'invalid_name' } } });
		expect((await get('/v1/names/resolve'))).toMatchObject({ status: 400, body: { error: { code: 'invalid_name' } } });
		expect((await handleRequest(index, 'POST', '/v1/names/resolve?name=alice.erg'))).toMatchObject({ status: 405, body: { error: { code: 'method_not_allowed' } }, headers: { allow: 'GET, HEAD' } });
		// Only the exact paths: the rest of /v1/names stays the listing.
		expect((await get('/v1/names/resolve/x'))).toBeNull();
	});

	it('answers unavailable, never an address or not_registered, while the index is not ready or stale', async () => {
		const { get } = world();
		expect((await get('/v1/names/resolve?name=alice.erg'))).toMatchObject({ status: 503, body: { error: { code: 'unavailable' } }, headers: { 'cache-control': 'no-store' } });
		expect((await get('/v1/names/resolve?name=nobody.erg'))).toMatchObject({ status: 503, body: { error: { code: 'unavailable' } } });
		expect((await get('/.well-known/enrs'))).toMatchObject({ status: 200 });
	});
});

describe('routes', () => {
	it('serves only GET and HEAD', async () => {
		const { index } = world();
		expect((await handleRequest(index, 'POST', '/v1/resolve?name=a.erg'))).toMatchObject({ status: 405 });
		expect((await handleRequest(index, 'HEAD', '/v1/health'))).toMatchObject({ status: 503 });
	});

	it('answers only the documented paths', async () => {
		const { index } = world();
		for (const path of ['/', '/health', '/v1', '/v1/', '/v1/go?name=alice.erg', '/v1/resolve/alice.erg', '/v1/names/resolve/alice.erg', '/v6/health', '/v6/v1/resolve?name=alice.erg', '/alice.erg']) {
			for (const method of ['GET', 'POST']) expect((await handleRequest(index, method, path))).toBeNull();
		}
	});
});

describe('API server', () => {
	let server: Awaited<ReturnType<typeof startApiServer>>;
	let base = '';
	const { index } = world();
	beforeAll(async () => {
		await index.refresh();
		server = await startApiServer({ view: index, host: '127.0.0.1', port: 0, log: () => {} });
		base = `http://127.0.0.1:${(server.server.address() as AddressInfo).port}`;
	});
	afterAll(() => server.close());

	it('answers JSON with open CORS and no caching', async () => {
		const response = await fetch(`${base}/v1/resolve?name=alice.erg`);
		expect(response.status).toBe(200);
		expect(response.headers.get('access-control-allow-origin')).toBe('*');
		expect(response.headers.get('cache-control')).toBe('no-store');
		expect(response.headers.get('content-type')).toBe('application/json');
		expect(await response.json()).toMatchObject({ name: 'alice.erg', address: addressOf('alice') });
	});

	it('keeps the manifest cacheable, answers preflight, and 404s anything else', async () => {
		expect((await fetch(`${base}/.well-known/enrs`)).headers.get('cache-control')).toBe('public, max-age=300');
		const preflight = await fetch(`${base}/v1/resolve`, { method: 'OPTIONS' });
		expect(preflight.status).toBe(204);
		expect(preflight.headers.get('access-control-allow-methods')).toBe('GET, HEAD, OPTIONS');
		const unknown = await fetch(`${base}/v1/go?name=alice.erg`, { redirect: 'manual' });
		expect(unknown.status).toBe(404);
		expect(await unknown.json()).toEqual({ error: 'Unknown endpoint.' });
		expect((await fetch(`${base}/v1/resolve?name=alice.erg`, { method: 'POST', body: '{}' })).status).toBe(405);
	});
});

/** A raw GET, so the request target is sent exactly as given. */
function rawGet(port: number, target: string) {
	return new Promise<{ status: number; headers: http.IncomingHttpHeaders; body: string }>((resolve, reject) => {
		const request = http.request({ host: '127.0.0.1', port, path: target, method: 'GET' }, (response) => {
			let body = '';
			response.on('data', (chunk) => (body += chunk));
			response.on('end', () => resolve({ status: response.statusCode ?? 0, headers: response.headers, body }));
		});
		request.on('error', reject);
		request.end();
	});
}

describe('API limits', () => {
	it('refuses a long or malformed address at once, before decoding it', async () => {
		const { index, get } = world();
		await index.refresh();
		// Base58 decoding takes time that grows with the square of the length.
		const long = '2'.repeat(16_000);
		for (const url of [`/v1/reverse?address=${long}`, `/v1/names?controller=${long}`]) {
			const started = performance.now();
			const answer = await get(url);
			// Decoding it took about a second; the check before decoding takes well under a millisecond.
			expect(performance.now() - started).toBeLessThan(250);
			expect(answer).toMatchObject({ status: 400 });
		}
		const almost = addressOf('alice') + '2'.repeat(121 - addressOf('alice').length);
		for (const bad of [almost, `${addressOf('alice').slice(0, -1)}0`, `${addressOf('alice')}!`, 'I'.repeat(51)]) {
			expect(await get(`/v1/reverse?address=${encodeURIComponent(bad)}`)).toMatchObject({ status: 400 });
			expect(await get(`/v1/names?controller=${encodeURIComponent(bad)}`)).toMatchObject({ status: 400 });
		}
		expect(await get(`/v1/reverse?address=${addressOf('alice')}`)).toMatchObject({ status: 200 });
		expect(await get(`/v1/names?controller=${addressOf('alice')}`)).toMatchObject({ status: 200 });
	});

	it('takes limit and offset in decimal digits only', async () => {
		const { index, get } = world();
		await index.refresh();
		for (const bad of ['0x10', '1e1', '+5', ' 5', '5.0', '-0', '0b1', 'Infinity']) {
			expect(await get(`/v1/search?q=al&limit=${encodeURIComponent(bad)}`), bad).toMatchObject({ status: 400 });
			expect(await get(`/v1/names?limit=${encodeURIComponent(bad)}`), bad).toMatchObject({ status: 400 });
			expect(await get(`/v1/names?offset=${encodeURIComponent(bad)}`), bad).toMatchObject({ status: 400 });
		}
		expect(await get('/v1/search?q=al&limit=10')).toMatchObject({ status: 200 });
		expect(await get('/v1/names?offset=0&limit=16')).toMatchObject({ status: 200 });
	});

	it('answers 400 to a request target that is not a plain path, and logs nothing', async () => {
		const { index } = world();
		await index.refresh();
		const lines: string[] = [];
		const server = await startApiServer({ view: index, host: '127.0.0.1', port: 0, log: (line) => lines.push(line) });
		try {
			const port = (server.server.address() as AddressInfo).port;
			for (const target of ['//', '///', '//[', '//x/v1/resolve/batch?names=alice.erg', '//x/v1/health']) {
				const answer = await rawGet(port, target);
				expect(answer.status, target).toBe(400);
				expect(JSON.parse(answer.body)).toEqual({ error: 'Bad request.' });
			}
			expect((await rawGet(port, '/v1/health')).status).toBe(200);
			expect(lines).toEqual([]);
		} finally {
			await server.close();
		}
	});

	it('runs a few heavy requests at once for all clients together, and answers 503 when the queue is full', async () => {
		let release = () => {};
		const gate = new Promise<void>((resolve) => (release = resolve));
		let running = 0;
		let most = 0;
		const view = {
			health: () => ({ status: 'ok' }),
			async resolveMany() {
				running += 1;
				most = Math.max(most, running);
				await gate;
				running -= 1;
				return { results: [] };
			}
		} as unknown as NameView;
		const server = await startApiServer({ view, host: '127.0.0.1', port: 0, heavyConcurrency: 1, heavyQueue: 1, log: () => {} });
		try {
			const port = (server.server.address() as AddressInfo).port;
			const first = rawGet(port, '/v1/resolve/batch?names=a.erg');
			const second = rawGet(port, '/v1/resolve/batch?names=b.erg');
			await new Promise((resolve) => setTimeout(resolve, 50));
			const third = await rawGet(port, '/v1/resolve/batch?names=c.erg');
			expect(third.status).toBe(503);
			expect(third.headers['retry-after']).toBe('1');
			expect(JSON.parse(third.body)).toEqual({ error: 'The server is busy. Try again shortly.' });
			// Light requests are not held up.
			expect((await rawGet(port, '/v1/health')).status).toBe(200);
			release();
			expect((await first).status).toBe(200);
			expect((await second).status).toBe(200);
			expect(most).toBe(1);
		} finally {
			await server.close();
		}
	});

	it('runs 4 batch lookups at once and queues 256 by default, and never holds up reverse lookups', async () => {
		let release = () => {};
		const gate = new Promise<void>((resolve) => (release = resolve));
		let running = 0;
		let most = 0;
		const view = {
			health: () => ({ status: 'ok' }),
			reverse: (address: string) => ({ address, names: [] }),
			async resolveMany() {
				running += 1;
				most = Math.max(most, running);
				await gate;
				running -= 1;
				return { results: [] };
			}
		} as unknown as NameView;
		const server = await startApiServer({ view, host: '127.0.0.1', port: 0, log: () => {} });
		try {
			const port = (server.server.address() as AddressInfo).port;
			const held = Array.from({ length: 4 + 256 }, (_, n) => rawGet(port, `/v1/resolve/batch?names=n${n}.erg`));
			// Wait until every request has reached the server.
			const connections = () => new Promise<number>((resolve) => server.server.getConnections((_error, count) => resolve(count)));
			for (let wait = 0; wait < 100 && (await connections()) < held.length; wait += 1) await new Promise((resolve) => setTimeout(resolve, 20));
			await new Promise((resolve) => setTimeout(resolve, 100));
			expect(running).toBe(4);
			expect((await rawGet(port, '/v1/resolve/batch?names=over.erg')).status).toBe(503);
			const reverse = await rawGet(port, `/v1/reverse?address=${addressOf('alice')}`);
			expect([reverse.status, JSON.parse(reverse.body).names]).toEqual([200, []]);
			release();
			expect((await Promise.all(held)).every(({ status }) => status === 200)).toBe(true);
			expect(most).toBe(4);
		} finally {
			await server.close();
		}
	});

	it('hands a finished task\'s place to the next one in line', async () => {
		const limiter = createLimiter(2, 2);
		const order: string[] = [];
		const releases: (() => void)[] = [];
		const task = (name: string) => () => new Promise<string>((resolve) => { order.push(name); releases.push(() => resolve(name)); });
		const runs = ['a', 'b', 'c', 'd'].map((name) => limiter.run(task(name)));
		expect(await limiter.run(task('e'))).toBeNull();
		await new Promise((resolve) => setImmediate(resolve));
		expect(order).toEqual(['a', 'b']);
		expect([limiter.active, limiter.waiting]).toEqual([2, 2]);
		releases[0]();
		await runs[0];
		await new Promise((resolve) => setImmediate(resolve));
		expect(order).toEqual(['a', 'b', 'c']);
		for (let n = 1; n < 4; n += 1) {
			releases[n]();
			await runs[n];
			await new Promise((resolve) => setImmediate(resolve));
		}
		expect(await Promise.all(runs)).toEqual(['a', 'b', 'c', 'd']);
		expect([limiter.active, limiter.waiting]).toEqual([0, 0]);
	});
});

