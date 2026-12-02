import { verifyAvlLookup } from '@ergots/avltree';
import { describe, expect, it } from 'vitest';
import { handleRequest } from '../src/api/routes';
import { lookupProver, nameKey, replay, type Operation } from '../src/chain/directory';
import { MAX_BATCH } from '../src/chain/nameIndex';
import { MAX_EXPIRY_AHEAD, RELEASE_GRACE_BLOCKS } from '../src/config';
import { encodeWebRecords } from '../src/names/webRecords';
import { addressOf, HEIGHT, id, recordBox, REGISTRY, setup, type Names } from './fixtures';

const toBytes = (hex: string) => Uint8Array.from(Buffer.from(hex, 'hex'));
const CAT = '\u{1F431}';
const NFT = { alice: 'a1'.repeat(32), old: 'a2'.repeat(32), seized: 'a3'.repeat(32), bob: 'a4'.repeat(32), points: 'a5'.repeat(32), shared: 'b1'.repeat(32), only: 'b2'.repeat(32), released: 'b4'.repeat(32), emoji: 'b5'.repeat(32) };

/** Five issued names: active, expired, impossible expiry, active, and one pointing elsewhere; plus a look-alike box. */
function world(extra: Partial<Parameters<typeof setup>[0]> = {}) {
	const boxes = [
		recordBox({ name: 'alice.erg', tokenId: NFT.alice, controller: 'alice' }),
		recordBox({ name: 'old.erg', tokenId: NFT.old, controller: 'alice', expiry: HEIGHT }),
		recordBox({ name: 'seized.erg', tokenId: NFT.seized, controller: 'alice', creationHeight: HEIGHT - 10, expiry: HEIGHT - 10 + MAX_EXPIRY_AHEAD + 1 }),
		recordBox({ name: 'bob.erg', tokenId: NFT.bob, controller: 'bob' }),
		// Controlled by carol but resolving to alice: shows in alice's reverse lookup, never as her primary name.
		recordBox({ name: 'a.erg', tokenId: NFT.points, controller: 'carol', target: 'alice' }),
		// A look-alike box claiming a registered name with an NFT the registrar never issued.
		recordBox({ name: 'bob.erg', tokenId: 'ee'.repeat(32), controller: 'carol' })
	];
	const result = setup({
		names: { 'alice.erg': { tokenId: NFT.alice }, 'old.erg': { tokenId: NFT.old }, 'seized.erg': { tokenId: NFT.seized }, 'bob.erg': { tokenId: NFT.bob }, 'a.erg': { tokenId: NFT.points } },
		boxes,
		...extra
	});
	const get = async (url: string) => (await handleRequest(result.index, 'GET', url))!;
	return { ...result, get };
}
function withGet(result: ReturnType<typeof setup>) {
	return { ...result, get: async (url: string) => (await handleRequest(result.index, 'GET', url))! };
}

describe('name index', () => {
	it('resolves an active name from memory with everything a wallet needs to re-check it', async () => {
		const { index, fake, get } = world();
		await index.refresh();
		const calls = fake.state.calls;
		const { status, body } = (await get('/v1/resolve?name=ALICE.erg'));
		expect(status).toBe(200);
		expect(body).toEqual({
			name: 'alice.erg',
			address: addressOf('alice'),
			controller: addressOf('alice'),
			expiryHeight: HEIGHT + 10_000,
			tokenId: NFT.alice,
			recordBoxId: expect.stringMatching(/^[0-9a-f]{64}$/),
			registry: 'v6',
			registryNftId: REGISTRY,
			height: HEIGHT
		});
		expect(fake.state.calls).toBe(calls);
	});

	it('distinguishes not registered, expired, not valid and malformed names', async () => {
		const { index, get } = world();
		await index.refresh();
		expect((await get('/v1/resolve?name=nobody.erg'))).toMatchObject({ status: 404, body: { status: 'not_registered' } });
		expect((await get('/v1/resolve?name=old.erg'))).toMatchObject({ status: 404, body: { status: 'expired', registry: 'v6', tokenId: NFT.old } });
		expect((await get('/v1/resolve?name=seized.erg'))).toMatchObject({ status: 404, body: { status: 'invalid', registry: 'v6' } });
		expect((await get('/v1/resolve?name=not%20a%20name'))).toMatchObject({ status: 400, body: { status: 'invalid_name' } });
		expect((await get('/v1/resolve?name=bob.erg')).body).toMatchObject({ address: addressOf('bob') });
	});

	it("never resolves a name that is another name's web address (xn--...)", async () => {
		const punycode = 'c1'.repeat(32);
		const { index, get } = world({
			names: { 'alice.erg': { tokenId: NFT.alice }, 'xn--5o8h.erg': { tokenId: punycode } },
			boxes: [recordBox({ name: 'alice.erg', tokenId: NFT.alice, controller: 'alice' }), recordBox({ name: 'xn--5o8h.erg', tokenId: punycode, controller: 'carol' })]
		});
		await index.refresh();
		expect((await get('/v1/resolve?name=xn--5o8h.erg'))).toMatchObject({ status: 400, body: { status: 'invalid_name' } });
		expect(((await get(`/v1/reverse?address=${addressOf('carol')}`)).body as any).names).toEqual([]);
		const match = ((await get('/v1/search?q=xn')).body as any).matches.find((item: { name: string }) => item.name === 'xn--5o8h.erg');
		expect(match).toMatchObject({ status: 'invalid_name' });
		expect(match.address).toBeUndefined();
	});

	it('never lists the record address, however many boxes sit there', async () => {
		const junk = Array.from({ length: 5_000 }, (_, n) => recordBox({ name: `junk${n}.erg`, tokenId: id(50_000 + n), controller: 'carol' }));
		const { index, fake, get } = world();
		fake.state.boxes.push(...junk);
		await index.refresh();
		expect(fake.state.paths.some((path) => path.includes('byAddress'))).toBe(false);
		// One request per issued name, plus /info and the newest blocks.
		expect(fake.state.calls).toBe(5 + 2);
		expect((await get('/v1/resolve?name=alice.erg')).status).toBe(200);
		expect((await get('/v1/resolve?name=junk1.erg')).status).toBe(404);
	});

	it('follows transfers and burns from new blocks without reading every name again', async () => {
		const { index, fake, get } = world();
		await index.poll();
		const reads = () => fake.state.paths.filter((path) => path.includes('byTokenId')).length;
		const before = reads();
		const current = fake.state.boxes.find((box) => box.assets[0].tokenId === NFT.alice)!;
		const moved = recordBox({ name: 'alice.erg', tokenId: NFT.alice, controller: 'bob', creationHeight: HEIGHT + 1 });
		fake.mine([{ inputs: [current.boxId], outputs: [moved] }]);
		await index.poll();
		expect((await get('/v1/resolve?name=alice.erg')).body).toMatchObject({ address: addressOf('bob'), recordBoxId: moved.boxId, height: HEIGHT + 1 });
		const bobs = fake.state.boxes.find((box) => box.assets[0].tokenId === NFT.bob)!;
		fake.mine([{ inputs: [bobs.boxId], outputs: [] }]);
		await index.poll();
		expect((await get('/v1/resolve?name=bob.erg'))).toMatchObject({ status: 404, body: { status: 'invalid' } });
		expect(reads()).toBe(before);
	});

	it('reads a newly issued name once, then follows it from blocks', async () => {
		const names: Names = { 'alice.erg': { tokenId: NFT.alice } };
		const { index, fake, get } = withGet(setup({ names, boxes: [recordBox({ name: 'alice.erg', tokenId: NFT.alice })] }));
		await index.poll();
		const fresh = recordBox({ name: 'fresh.erg', tokenId: 'c1'.repeat(32), controller: 'bob' });
		names['fresh.erg'] = { tokenId: 'c1'.repeat(32) };
		fake.mine([{ inputs: [], outputs: [fresh] }]);
		await index.poll();
		expect((await get('/v1/resolve?name=fresh.erg'))).toMatchObject({ status: 200, body: { recordBoxId: fresh.boxId } });
		expect(fake.state.paths.filter((path) => path.includes(`byTokenId/${'c1'.repeat(32)}`))).toHaveLength(1);
	});

	it('reads every name again after a reorganisation or a long gap', async () => {
		const { index, fake, get } = world();
		await index.poll();
		const reads = () => fake.state.paths.filter((path) => path.includes('byTokenId')).length;
		const before = reads();
		// The full read noted a block two back; replace it.
		fake.mine();
		fake.state.paths.length = 0;
		await index.poll();
		expect(reads()).toBe(0);
		fake.reorg();
		fake.mine();
		await index.poll();
		expect(reads()).toBe(5);
		for (let n = 0; n < 11; n += 1) fake.mine();
		await index.poll();
		expect(reads()).toBe(10);
		expect(((await get('/v1/resolve?name=alice.erg')).body as any).height).toBe(fake.state.height);
		expect(before).toBe(5);
	});

	it('resolves many names at once and bounds the batch', async () => {
		const { index, get } = world();
		await index.refresh();
		const { status, body } = (await get('/v1/resolve/batch?names=alice.erg,nobody.erg,old.erg,alice.erg')) as { status: number; body: any };
		expect(status).toBe(200);
		expect(body.height).toBe(HEIGHT);
		expect(body.results.map((result: any) => [result.name, result.found, result.status])).toEqual([
			['alice.erg', true, undefined],
			['nobody.erg', false, 'not_registered'],
			['old.erg', false, 'expired']
		]);
		const many = Array.from({ length: MAX_BATCH + 1 }, (_, n) => `name${n}.erg`).join(',');
		expect((await get(`/v1/resolve/batch?names=${many}`)).status).toBe(400);
		expect((await get('/v1/resolve/batch')).status).toBe(400);
	});

	it('lists the names of an address and picks a primary name only from names it controls', async () => {
		const { index, get } = world();
		await index.refresh();
		const { status, body } = (await get(`/v1/reverse?address=${addressOf('alice')}`)) as { status: number; body: any };
		expect(status).toBe(200);
		expect(body.names.map((item: any) => [item.name, item.resolvesHere, item.controlledHere])).toEqual([
			['a.erg', true, false],
			['alice.erg', true, true]
		]);
		expect(body.primaryName).toBe('alice.erg');
		expect((await get(`/v1/reverse?address=${addressOf('carol')}`)).body).toMatchObject({ primaryName: null, names: [{ name: 'a.erg', resolvesHere: false, controlledHere: true }] });
		expect((await get('/v1/reverse?address=nope')).status).toBe(400);
	});

	it('searches by prefix and reports availability under the Registrar V6 rules', async () => {
		const web = encodeWebRecords([{ host: '', type: 'A', value: '192.0.2.7' }, { host: 'www', type: 'CNAME', value: 'example.netlify.app' }]);
		const created = HEIGHT - 10;
		const { index, get } = withGet(setup({
			names: { 'alice.erg': { tokenId: NFT.shared }, 'seized.erg': { tokenId: NFT.seized }, 'gone.erg': { tokenId: NFT.released }, 'only.ergo': { tokenId: NFT.only }, [`${CAT}.ergo`]: { tokenId: NFT.emoji } },
			boxes: [
				recordBox({ name: 'alice.erg', tokenId: NFT.shared, controller: 'bob', web, creationHeight: created }),
				recordBox({ name: 'seized.erg', tokenId: NFT.seized, controller: 'bob', creationHeight: created, expiry: created + MAX_EXPIRY_AHEAD + 1 }),
				recordBox({ name: 'gone.erg', tokenId: NFT.released, controller: 'bob', creationHeight: created - 100_000, expiry: HEIGHT + 1 - RELEASE_GRACE_BLOCKS }),
				recordBox({ name: 'only.ergo', tokenId: NFT.only, controller: 'carol', creationHeight: created }),
				recordBox({ name: `${CAT}.ergo`, tokenId: NFT.emoji, controller: 'carol', creationHeight: created })
			]
		}));
		await index.refresh();
		expect((await get(`/v1/resolve?name=${encodeURIComponent(`${CAT}.ergo`)}`)).body).toMatchObject({ name: `${CAT}.ergo`, registry: 'v6', address: addressOf('carol') });
		expect((await get(`/v1/resolve?name=${encodeURIComponent(`${CAT}️.ergo`)}`)).body).toMatchObject({ name: `${CAT}.ergo`, address: addressOf('carol') });
		expect((await get('/v1/web-records?name=alice.erg')).body).toMatchObject({
			registry: 'v6',
			records: [{ host: '', type: 'A', value: '192.0.2.7' }, { host: 'www', type: 'CNAME', value: 'example.netlify.app' }]
		});
		expect((await get('/v1/web-records?name=only.ergo')).body).toMatchObject({ records: [] });
		expect((await get('/v1/web-records?name=nobody.erg')).status).toBe(404);

		// Released names are free again; 1-2 characters and emoji are allowed.
		const search = async (q: string) => ((await get(`/v1/search?q=${q}`)).body as any);
		expect((await search('alice')).registry).toBe('v6');
		expect((await search('alice')).matches).toEqual([{ name: 'alice.erg', registry: 'v6', status: 'active', expiryHeight: HEIGHT + 10_000, address: addressOf('bob') }]);
		expect((await search('gone')).availability[0]).toEqual({ name: 'gone.erg', available: true, released: true });
		expect((await search('seized')).availability[0]).toEqual({ name: 'seized.erg', available: true, released: true });
		expect((await search('alice')).availability[0]).toEqual({ name: 'alice.erg', available: false, reason: 'Registered.', releaseHeight: HEIGHT + 10_000 + RELEASE_GRACE_BLOCKS });
		expect((await search('ab')).availability).toEqual([{ name: 'ab.erg', available: true }, { name: 'ab.ergo', available: true }]);
		expect((await search(encodeURIComponent(CAT))).availability[0]).toEqual({ name: `${CAT}.erg`, available: true });
		expect((await search(encodeURIComponent(`${CAT}️`))).availability[0]).toEqual({ name: `${CAT}.erg`, available: true });
		expect((await search('gone.erg')).matches[0]).toMatchObject({ status: 'expired' });
		expect((await get(`/v1/search?q=${encodeURIComponent('аlice')}`)).status).toBe(400);
		expect((await get('/v1/search?q=')).status).toBe(400);
		expect((await get('/v1/search?q=al&limit=500')).status).toBe(400);
		expect((await get('/v1/search?q=a&limit=1')).body).toMatchObject({ truncated: false });
		expect(((await get('/v1/health')).body as any).registries).toEqual({ v6: { registryNftId: REGISTRY, registrarBoxId: id(6), names: 5 } });

		// The nameserver's view: names that resolve, with their records, cached per snapshot.
		const active = index.activeNames();
		expect([...active.keys()].sort()).toEqual(['alice.erg', 'only.ergo', `${CAT}.ergo`]);
		expect(active.get('alice.erg')).toHaveLength(2);
		expect(index.activeNames()).toBe(active);
	});

	it('gives each answer a lookup proof a wallet can check against the registrar box', async () => {
		const created = HEIGHT - 10;
		const names: Names = { 'alice.erg': { tokenId: NFT.shared }, 'only.ergo': { tokenId: NFT.only }, [`${CAT}.ergo`]: { tokenId: NFT.emoji } };
		const operations: Operation[] = Object.entries(names).map(([name, { tokenId }], n) => ({ op: 'Insert', name, key: nameKey(name), value: tokenId, transactionId: id(900 + n) }));
		// The registrar box's R5 holds this digest; the wallet verifies the proof against it.
		const digest = replay(operations).digest();
		const { index, get } = withGet(setup({
			names,
			lookupProof: lookupProver(operations),
			boxes: Object.entries(names).map(([name, { tokenId }]) => recordBox({ name, tokenId, controller: 'carol', creationHeight: created }))
		}));
		await index.refresh();
		const config = { keyLength: 32, valueLengthOpt: 32 };
		for (const name of Object.keys(names)) {
			const body = (await get(`/v1/resolve?name=${encodeURIComponent(name)}`)).body as any;
			expect(body).toMatchObject({ name, registry: 'v6', registrarBoxId: id(6), tokenId: names[name].tokenId });
			expect(body.proof).toMatch(/^[0-9a-f]+$/);
			const checked = verifyAvlLookup(digest, toBytes(body.proof), config, toBytes(nameKey(name)));
			expect(Buffer.from(checked!.value!).toString('hex')).toBe(body.tokenId);
			// The proof is for this name only.
			expect(verifyAvlLookup(digest, toBytes(body.proof), config, toBytes(nameKey('other.erg')))?.value ?? null).toBeNull();
		}
	});

	it('makes each issued name\'s lookup proof once per snapshot', async () => {
		const operations: Operation[] = [['alice.erg', NFT.alice], ['bob.erg', NFT.bob]].map(([name, tokenId], n) => ({ op: 'Insert', name, key: nameKey(name), value: tokenId, transactionId: id(970 + n) }));
		const prove = lookupProver(operations);
		const proved: string[] = [];
		const { index, fake, get } = world({ lookupProof: (name: string) => (proved.push(name), prove(name)) });
		await index.refresh();
		const first = (await get('/v1/resolve?name=alice.erg')).body as any;
		expect((await get('/v1/resolve?name=alice.erg')).body).toEqual(first);
		await get('/v1/resolve/batch?names=alice.erg,bob.erg,alice.erg');
		expect(proved.sort()).toEqual(['alice.erg', 'bob.erg']);
		// Names the registrar never issued are proved each time, and not kept (no bound on them).
		await get('/v1/resolve?name=nobody.erg');
		await get('/v1/resolve?name=nobody.erg');
		expect(proved.filter((name) => name === 'nobody.erg')).toHaveLength(2);
		// A new snapshot starts with no proofs.
		fake.mine();
		await index.refresh();
		await get('/v1/resolve?name=alice.erg');
		expect(proved.filter((name) => name === 'alice.erg')).toHaveLength(2);
		// Lookups that do not show a proof never make one.
		await get(`/v1/reverse?address=${addressOf('bob')}`);
		await get('/v1/web-records?name=bob.erg');
		expect(proved.filter((name) => name === 'bob.erg')).toHaveLength(1);
	});

	it('lets other work run between the names of a batch', async () => {
		const { index } = world();
		await index.refresh();
		let turns = 0;
		let running = true;
		const other = () => { turns += 1; if (running) setImmediate(other); };
		setImmediate(other);
		await index.resolveMany(Array.from({ length: MAX_BATCH }, (_, n) => `name${n}.erg`));
		running = false;
		expect(turns).toBeGreaterThanOrEqual(MAX_BATCH - 1);
	});

	it('proves answers that do not resolve too, so a wallet can check them', async () => {
		const created = HEIGHT - 10;
		const names: Names = { 'steady.erg': { tokenId: NFT.only }, 'lapsed.erg': { tokenId: NFT.released }, 'seized.erg': { tokenId: NFT.seized }, 'burned.erg': { tokenId: NFT.emoji } };
		const operations: Operation[] = Object.entries(names).map(([name, { tokenId }], n) => ({ op: 'Insert', name, key: nameKey(name), value: tokenId, transactionId: id(950 + n) }));
		const digest = replay(operations).digest();
		const { index, get } = withGet(setup({
			names,
			lookupProof: lookupProver(operations),
			boxes: [
				recordBox({ name: 'steady.erg', tokenId: NFT.only, controller: 'carol', creationHeight: created }),
				recordBox({ name: 'lapsed.erg', tokenId: NFT.released, controller: 'carol', creationHeight: created - 1000, expiry: HEIGHT - 1, boxId: id(701) }),
				recordBox({ name: 'seized.erg', tokenId: NFT.seized, controller: 'bob', creationHeight: created, expiry: created + MAX_EXPIRY_AHEAD + 1, boxId: id(702) })
				// burned.erg: no unspent box holds its NFT.
			]
		}));
		await index.refresh();
		const config = { keyLength: 32, valueLengthOpt: 32 };
		const proven = (body: any, name: string) => {
			const checked = verifyAvlLookup(digest, toBytes(body.proof), config, toBytes(nameKey(name)));
			return checked?.value ? Buffer.from(checked.value).toString('hex') : checked?.value;
		};

		// Never issued: the proof shows the name is absent from the registrar's tree.
		const absent = (await get('/v1/resolve?name=nobody.erg')) as { status: number; body: any };
		expect(absent).toMatchObject({ status: 404, body: { name: 'nobody.erg', status: 'not_registered', registry: 'v6', registrarBoxId: id(6) } });
		expect(proven(absent.body, 'nobody.erg')).toBeNull();
		expect(absent.body).not.toHaveProperty('tokenId');

		// Issued but not resolving: the proof gives the tokenId, and the record box says why.
		const lapsed = (await get('/v1/resolve?name=lapsed.erg')) as { status: number; body: any };
		expect(lapsed).toMatchObject({ status: 404, body: { status: 'expired', registry: 'v6', registrarBoxId: id(6), tokenId: NFT.released, recordBoxId: id(701) } });
		expect(proven(lapsed.body, 'lapsed.erg')).toBe(NFT.released);
		const seized = (await get('/v1/resolve?name=seized.erg')) as { status: number; body: any };
		expect(seized).toMatchObject({ status: 404, body: { status: 'invalid', registry: 'v6', tokenId: NFT.seized, recordBoxId: id(702) } });
		expect(proven(seized.body, 'seized.erg')).toBe(NFT.seized);
		const burned = (await get('/v1/resolve?name=burned.erg')) as { status: number; body: any };
		expect(burned).toMatchObject({ status: 404, body: { status: 'invalid', registry: 'v6', tokenId: NFT.emoji } });
		expect(proven(burned.body, 'burned.erg')).toBe(NFT.emoji);
		expect(burned.body).not.toHaveProperty('recordBoxId');

		// The 200 answer keeps its shape; bad names carry no proof.
		expect((await get('/v1/resolve?name=steady.erg'))).toMatchObject({ status: 200, body: { registry: 'v6', tokenId: NFT.only } });
		expect((await get('/v1/resolve?name=-bad-.erg'))).toMatchObject({ status: 400, body: { status: 'invalid_name' } });
		expect((await get('/v1/resolve?name=-bad-.erg')).body).not.toHaveProperty('proof');
	});

	it('lists every readable record a page at a time, with listings and web records', async () => {
		const web = encodeWebRecords([{ host: '', type: 'A', value: '192.0.2.7' }]);
		const created = HEIGHT - 10;
		const { index, get } = withGet(setup({
			names: { 'alice.erg': { tokenId: NFT.shared }, 'seized.erg': { tokenId: NFT.seized }, 'only.ergo': { tokenId: NFT.only }, 'old.erg': { tokenId: NFT.old }, 'bob.erg': { tokenId: NFT.bob } },
			boxes: [
				recordBox({ name: 'alice.erg', tokenId: NFT.shared, controller: 'bob', web, creationHeight: created, listing: [5_000_000_000n, 3_000n] }),
				recordBox({ name: 'seized.erg', tokenId: NFT.seized, controller: 'bob', creationHeight: created, expiry: created + MAX_EXPIRY_AHEAD + 1 }),
				recordBox({ name: 'only.ergo', tokenId: NFT.only, controller: 'carol', creationHeight: created }),
				recordBox({ name: 'old.erg', tokenId: NFT.old, controller: 'carol', expiry: HEIGHT, listing: [2_000_000_000n, 3_000n] })
				// bob.erg's NFT has no record box: not listed.
			]
		}));
		await index.refresh();
		const all = (await get('/v1/names')).body as any;
		expect(all).toMatchObject({ height: HEIGHT, total: 4, offset: 0 });
		expect(all.names.map((item: any) => [item.name, item.registry, item.status])).toEqual([
			['alice.erg', 'v6', 'active'],
			['old.erg', 'v6', 'expired'],
			['only.ergo', 'v6', 'active'],
			['seized.erg', 'v6', 'invalid']
		]);
		expect(all.names[0]).toMatchObject({ controller: addressOf('bob'), address: addressOf('bob'), tokenId: NFT.shared, creationHeight: created, listingPrice: '5000000000', listingFee: '3000', webRecords: [{ host: '', type: 'A', value: '192.0.2.7' }] });
		expect(all.names[1]).toMatchObject({ listingPrice: '2000000000', listingFee: '3000', webRecords: [] });
		expect(all.names[2]).toMatchObject({ listingPrice: '0', listingFee: '0' });

		const page = (await get('/v1/names?offset=1&limit=2')).body as any;
		expect(page).toMatchObject({ total: 4, offset: 1 });
		expect(page.names.map((item: any) => item.name)).toEqual(['old.erg', 'only.ergo']);
		expect(((await get('/v1/names?offset=9')).body as any).names).toEqual([]);
		const bobs = (await get(`/v1/names?controller=${addressOf('bob')}`)).body as any;
		expect(bobs.total).toBe(2);
		expect(bobs.names.map((item: any) => item.name)).toEqual(['alice.erg', 'seized.erg']);
		for (const bad of ['limit=0', 'limit=501', 'offset=-1', 'offset=x', 'controller=nobody']) expect((await get(`/v1/names?${bad}`)).status).toBe(400);
	});
});

describe('index freshness', () => {
	it('refuses to answer before the first refresh', async () => {
		const { get } = world();
		expect((await get('/v1/resolve?name=alice.erg'))).toMatchObject({ status: 502 });
		expect((await get('/v1/health'))).toMatchObject({ status: 503, body: { status: 'starting' } });
	});

	it('refreshes on a new block and not otherwise', async () => {
		let clock = 1_000_000;
		const { index, fake, get } = world({ now: () => clock });
		await index.poll();
		expect(((await get('/v1/resolve?name=alice.erg')).body as any).height).toBe(HEIGHT);
		const calls = fake.state.calls;
		clock += 10_000;
		await index.poll();
		expect(fake.state.calls).toBe(calls + 1); // only /info
		fake.mine();
		await index.poll();
		expect(((await get('/v1/resolve?name=alice.erg')).body as any).height).toBe(HEIGHT + 1);
	});

	it('keeps the last snapshot through short outages and fails with 502 past the bound', async () => {
		let clock = 1_000_000;
		const { index, fake, get } = world({ now: () => clock });
		await index.poll();
		fake.state.fail = true;
		clock += 120_000;
		await index.poll();
		expect((await get('/v1/resolve?name=alice.erg')).status).toBe(200);
		clock += 200_000;
		await index.poll();
		expect((await get('/v1/resolve?name=alice.erg'))).toMatchObject({ status: 502 });
		expect((await get('/v1/search?q=al'))).toMatchObject({ status: 502 });
		expect((await get('/v1/health'))).toMatchObject({ status: 503, body: { status: 'stale', lastError: expect.stringContaining('503') } });
		fake.state.fail = false;
		await index.poll();
		expect((await get('/v1/resolve?name=alice.erg')).status).toBe(200);
	});

	it('fails when the snapshot trails the chain by more than the allowed blocks', async () => {
		const { index, fake, get } = world();
		await index.poll();
		// The height moves on but the records cannot be read.
		fake.state.failRecords = true;
		fake.mine();
		fake.mine();
		expect(await index.poll()).toBe(false);
		expect((await get('/v1/resolve?name=alice.erg'))).toMatchObject({ status: 200, body: { height: HEIGHT } });
		fake.mine();
		await index.poll();
		expect((await get('/v1/resolve?name=alice.erg'))).toMatchObject({ status: 502, body: { error: expect.stringContaining('behind') } });
		fake.state.failRecords = false;
		await index.poll();
		expect((await get('/v1/resolve?name=alice.erg'))).toMatchObject({ status: 200, body: { height: HEIGHT + 3 } });
	});

	it('dates answers by the index block it read and bounds how far that trails the node', async () => {
		const { index, fake, get } = world({ node: true });
		fake.state.nodeHeight = HEIGHT + 1;
		await index.poll();
		// The records are as of the explorer's newest block, one behind the node: within the bound.
		expect((await get('/v1/resolve?name=alice.erg'))).toMatchObject({ status: 200, body: { height: HEIGHT } });

		// The node moves on and the explorer does not: no extra explorer reads, then 502 past 2 blocks.
		fake.state.nodeHeight = HEIGHT + 3;
		const before = fake.state.paths.length;
		expect(await index.poll()).toBe(true);
		expect(fake.state.paths.slice(before)).toEqual(['/info']);
		expect((await get('/v1/resolve?name=alice.erg'))).toMatchObject({ status: 502, body: { error: expect.stringContaining('behind') } });

		// The explorer indexes a block: the index follows it and answers again.
		fake.mine();
		await index.poll();
		expect((await get('/v1/resolve?name=alice.erg'))).toMatchObject({ status: 200, body: { height: HEIGHT + 1 } });

		// The explorer stops indexing for good: refreshes fail outright.
		fake.state.nodeHeight = HEIGHT + 32;
		expect(await index.poll()).toBe(false);
		expect((await get('/v1/resolve?name=alice.erg'))).toMatchObject({ status: 502 });
		expect(((await get('/v1/health')).body as any).lastError).toContain('blocks behind the node');
	});

	it('notices a block replaced at the same height and reads the names again', async () => {
		for (const node of [false, true]) {
			let clock = 1_000_000;
			const { index, fake, get } = world({ now: () => clock, node });
			await index.poll();
			const original = fake.state.boxes.find((box) => box.assets[0].tokenId === NFT.alice)!;
			const moved = recordBox({ name: 'alice.erg', tokenId: NFT.alice, controller: 'bob', creationHeight: HEIGHT + 1 });
			fake.mine([{ inputs: [original.boxId], outputs: [moved] }]);
			await index.poll();
			expect(((await get('/v1/resolve?name=alice.erg')).body as any).address).toBe(addressOf('bob'));
			// The block with the transfer is replaced by one without it, at the same height.
			fake.reorg(false);
			fake.state.boxes = fake.state.boxes.filter((box) => box.boxId !== moved.boxId).concat(original);
			clock += 60_000;
			await index.poll();
			expect((await get('/v1/resolve?name=alice.erg'))).toMatchObject({ status: 200, body: { address: addressOf('alice'), recordBoxId: original.boxId, height: HEIGHT + 1 } });
		}
	});

	it('takes the holder the node still has when the index lists a spent box', async () => {
		const spent = recordBox({ name: 'alice.erg', tokenId: NFT.alice, controller: 'alice', creationHeight: HEIGHT - 20 });
		const current = recordBox({ name: 'alice.erg', tokenId: NFT.alice, controller: 'bob', creationHeight: HEIGHT - 10 });
		const names = { 'alice.erg': { tokenId: NFT.alice } };
		const { index, fake, get } = withGet(setup({ names, boxes: [spent, current], node: true }));
		fake.state.utxo = [current.boxId];
		await index.poll();
		expect((await get('/v1/resolve?name=alice.erg'))).toMatchObject({ status: 200, body: { address: addressOf('bob'), recordBoxId: current.boxId } });

		// Only the spent box listed (its successor not indexed yet): no answer rather than the old owner.
		const late = withGet(setup({ names, boxes: [spent], node: true }));
		late.fake.state.utxo = [current.boxId];
		expect(await late.index.poll()).toBe(false);
		expect((await late.get('/v1/resolve?name=alice.erg'))).toMatchObject({ status: 502 });
		expect(((await late.get('/v1/health')).body as any).lastError).toContain('successor is not indexed');

		// Without a node to ask, two listed holders are not guessed between.
		const blind = withGet(setup({ names, boxes: [spent, current] }));
		expect(await blind.index.poll()).toBe(false);
		expect((await blind.get('/v1/resolve?name=alice.erg'))).toMatchObject({ status: 502 });
	});

	it('never reads a name as burned while the node still holds the box the index left out', async () => {
		let clock = 1_000_000;
		const web = encodeWebRecords([{ host: '', type: 'A', value: '192.0.2.7' }]);
		const box = recordBox({ name: 'alice.erg', tokenId: NFT.alice, web });
		const { index, fake, get } = withGet(setup({ names: { 'alice.erg': { tokenId: NFT.alice } }, boxes: [box], node: true, now: () => clock }));
		await index.poll();
		expect([...index.activeNames().keys()]).toEqual(['alice.erg']);
		// At the next full read the index lists nothing for the NFT, but the node still holds the box.
		fake.state.utxo = [box.boxId];
		fake.state.boxes = [];
		clock += 31 * 60_000;
		fake.mine();
		// The node's UTXO set still holds the box: it stays the holder, and the read succeeds.
		expect(await index.poll()).toBe(true);
		expect(index.activeNames().has('alice.erg')).toBe(true);
		expect((await get('/v1/resolve?name=alice.erg'))).toMatchObject({ status: 200, body: { name: 'alice.erg' } });
		// Many polls later it still answers: one box the index leaves out never takes the names down.
		for (let n = 0; n < 5; n += 1) {
			clock += 31 * 60_000;
			fake.mine();
			expect(await index.poll()).toBe(true);
		}
		expect((await get('/v1/resolve?name=alice.erg')).status).toBe(200);
		// Once the node has no such box either, the next full read finds the NFT burned.
		fake.state.utxo = [];
		clock += 31 * 60_000;
		fake.mine();
		expect(await index.poll()).toBe(true);
		expect((await get('/v1/resolve?name=alice.erg'))).toMatchObject({ status: 404, body: { status: 'invalid' } });
	});

	it('lets each reader keep its own bounds over one shared refresh', async () => {
		let clock = 1_000_000;
		const { index, fake } = world({ now: () => clock });
		const api = index.view({ maxStaleMs: 300_000 });
		const dns = index.view({ maxStaleMs: 900_000 });
		await index.poll();
		const calls = fake.state.calls;
		expect(api.resolve('alice.erg')).toMatchObject({ found: true });
		expect(dns.activeNames().has('alice.erg')).toBe(true);
		// Reading through two views costs no chain requests.
		expect(fake.state.calls).toBe(calls);
		fake.state.fail = true;
		clock += 400_000;
		await index.poll();
		// The API's bound has passed; the nameserver's has not.
		expect(() => api.resolve('alice.erg')).toThrow('out of date');
		expect(api.health()).toMatchObject({ status: 'stale' });
		expect(dns.activeNames().has('alice.erg')).toBe(true);
		clock += 600_000;
		expect(() => dns.activeNames()).toThrow('out of date');
	});

	it('answers lookups in well under a millisecond each', async () => {
		const { index, get } = world();
		await index.refresh();
		const started = performance.now();
		for (let n = 0; n < 1_000; n += 1) (await get('/v1/resolve?name=alice.erg'));
		expect((performance.now() - started) / 1_000).toBeLessThan(1);
	});
});
