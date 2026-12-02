import { describe, expect, it } from 'vitest';
import { handleRequest } from '../src/api/routes';
import { createChainSource } from '../src/chain/source';
import { createNameSync } from '../src/chain/sync';
import { addressOf, HEIGHT, missing, ok, recordBox, type TestBox } from './fixtures';
import { REGISTRY_NFT, registrarHistory } from './history';

const ALICE = '6f'.repeat(32);
const BOB = '7a'.repeat(32);

/** Registers as a node gives them: plain hex strings, not explorer objects. */
const plain = (box: any) => ({ ...box, additionalRegisters: Object.fromEntries(Object.entries(box.additionalRegisters ?? {}).map(([key, value]: [string, any]) => [key, value.serializedValue ?? value])) });

/**
 * A fake node with extraIndex: /info, /blockchain/indexedHeight, boxes by token,
 * transactions by id, block headers (chainSlice) and full blocks, and /utxo/byId.
 */
function fakeNode() {
	const history = registrarHistory([{ name: 'alice.erg', nft: ALICE }, { name: 'bob.erg', nft: BOB }]);
	const state = {
		boxes: [history.tip, recordBox({ name: 'alice.erg', tokenId: ALICE, controller: 'alice' }), recordBox({ name: 'bob.erg', tokenId: BOB, controller: 'bob' })] as TestBox[],
		height: HEIGHT,
		indexLag: 0,
		extraIndex: true as boolean | 'no route',
		paths: [] as string[]
	};
	const blocks = new Map<number, { id: string; parentId: string; transactions: any[] }>();
	const blockAt = (height: number) => {
		if (!blocks.has(height)) blocks.set(height, { id: `${height.toString(16).padStart(64, '0')}`, parentId: (height - 1).toString(16).padStart(64, '0'), transactions: [] });
		return blocks.get(height)!;
	};
	const fetchImpl = async (url: string) => {
		const path = url.slice('node'.length);
		state.paths.push(path.split('?')[0]);
		const indexed = state.height - state.indexLag;
		if (path === '/info') return ok({ fullHeight: state.height, isExplorer: state.extraIndex === true, network: 'mainnet' });
		if (path.startsWith('/blockchain/') && state.extraIndex !== true) {
			// What a node without extraIndex answers on every /blockchain path; an old node has no such route.
			if (state.extraIndex === 'no route') return missing();
			return { ok: false, status: 500, json: async () => ({ error: 500, reason: 'internal.error', detail: 'Extra indexing is not enabled' }) };
		}
		if (path === '/blockchain/indexedHeight') return ok({ indexedHeight: indexed, fullHeight: state.height });
		const token = path.match(/^\/blockchain\/box\/unspent\/byTokenId\/([0-9a-f]{64})\?offset=0&limit=10$/)?.[1];
		if (token) return ok(state.boxes.filter((box) => box.assets.some((asset) => asset.tokenId === token)).map(plain));
		const tx = path.match(/^\/blockchain\/transaction\/byId\/([0-9a-f]{64})$/)?.[1];
		if (tx && history.transactions[tx]) {
			const { inputs, outputs } = history.transactions[tx];
			// The node names the transaction that created an input box `transactionId`.
			return ok({ id: tx, inputs: inputs.map(({ outputTransactionId, ...input }: any) => plain({ ...input, transactionId: outputTransactionId })), outputs: outputs.map(plain) });
		}
		const slice = path.match(/^\/blocks\/chainSlice\?fromHeight=(\d+)&toHeight=(\d+)$/);
		if (slice) {
			const headers = [];
			// fromHeight is exclusive, as on the node.
			for (let height = Number(slice[1]) + 1; height <= Math.min(Number(slice[2]), state.height); height += 1) headers.push({ ...blockAt(height), height });
			return ok(headers.map(({ id, parentId, height }) => ({ id, parentId, height })));
		}
		const block = [...blocks.entries()].find(([, item]) => path === `/blocks/${item.id}`);
		if (block) return ok({ header: { id: block[1].id, parentId: block[1].parentId, height: block[0] }, blockTransactions: { headerId: block[1].id, transactions: block[1].transactions } });
		const utxo = path.match(/^\/utxo\/byId\/([0-9a-f]{64})$/)?.[1];
		if (utxo) return state.boxes.some((box) => box.boxId === utxo) ? ok({ boxId: utxo }) : missing();
		return missing();
	};
	/** A new block; each transaction spends box ids and creates boxes. */
	const mine = (transactions: { inputs: string[]; outputs: TestBox[] }[] = []) => {
		state.height += 1;
		const block = blockAt(state.height);
		block.transactions = transactions.map((tx) => ({ inputs: tx.inputs.map((boxId) => ({ boxId })), outputs: tx.outputs.map(plain) }));
		for (const tx of transactions) state.boxes = state.boxes.filter((box) => !tx.inputs.includes(box.boxId)).concat(tx.outputs);
	};
	return { state, fetchImpl, mine };
}

function serve(clock?: () => number) {
	const node = fakeNode();
	const sync = createNameSync({ source: createChainSource({ node: 'node', fetchImpl: node.fetchImpl }), registryNftId: REGISTRY_NFT, now: clock });
	const api = sync.index.view({ maxStaleMs: 300_000, maxLagBlocks: 2 });
	const dns = sync.index.view({ maxStaleMs: 900_000, maxLagBlocks: 2 });
	return { node, sync, api, dns, get: async (url: string) => (await handleRequest(api, 'GET', url))! };
}

describe('own-node mode (a node with extraIndex, no explorer)', () => {
	it('syncs the directory and resolves names from the node alone', async () => {
		const { node, sync, get, dns } = serve();
		expect(await sync.index.poll()).toBe(true);
		expect((await get('/v1/resolve?name=alice.erg'))).toMatchObject({ status: 200, body: { address: addressOf('alice'), registry: 'v6', registryNftId: REGISTRY_NFT, height: HEIGHT, proof: expect.any(String) } });
		expect((await get('/v1/names/resolve?name=bob.erg'))).toMatchObject({ status: 200, body: { address: addressOf('bob') } });
		expect((await get('/v1/resolve?name=carol.erg'))).toMatchObject({ status: 404, body: { status: 'not_registered' } });
		expect([...dns.activeNames().keys()].sort()).toEqual(['alice.erg', 'bob.erg']);
		// Only node paths, never an explorer's.
		expect(node.state.paths.every((path) => path.startsWith('/info') || path.startsWith('/blockchain/') || path.startsWith('/blocks/') || path.startsWith('/utxo/'))).toBe(true);
	});

	it('follows transfers from the node’s blocks', async () => {
		const { node, sync, get } = serve();
		await sync.index.poll();
		const current = node.state.boxes.find((box) => box.assets[0].tokenId === ALICE)!;
		const moved = recordBox({ name: 'alice.erg', tokenId: ALICE, controller: 'bob', creationHeight: HEIGHT + 1 });
		node.mine([{ inputs: [current.boxId], outputs: [moved] }]);
		await sync.index.poll();
		expect((await get('/v1/resolve?name=alice.erg'))).toMatchObject({ status: 200, body: { address: addressOf('bob'), recordBoxId: moved.boxId, height: HEIGHT + 1 } });
	});

	it('answers 503 and SERVFAIL, never old answers, while the node’s index lags the chain', async () => {
		let clock = 1_000_000;
		const { node, sync, get, dns } = serve(() => clock);
		await sync.index.poll();
		expect((await get('/v1/resolve?name=alice.erg')).status).toBe(200);
		// The node keeps up with the chain but its box index does not.
		node.state.indexLag = 3;
		for (let n = 0; n < 3; n += 1) node.mine();
		clock += 10_000;
		expect(await sync.index.poll()).toBe(true);
		expect((await get('/v1/resolve?name=alice.erg'))).toMatchObject({ status: 502, body: { error: expect.stringContaining('behind') } });
		expect((await get('/v1/names/resolve?name=alice.erg'))).toMatchObject({ status: 503, body: { error: { code: 'internal_error' } } });
		expect((await get('/v1/health'))).toMatchObject({ status: 503 });
		expect(() => dns.activeNames()).toThrow('behind');
		// Far behind: refreshes fail outright.
		node.state.indexLag = 31;
		expect(await sync.index.poll()).toBe(false);
		expect(sync.index.lastError()).toContain('blocks behind the node');
		// Caught up: answers again.
		node.state.indexLag = 0;
		clock += 61_000;
		expect(await sync.index.poll()).toBe(true);
		expect((await get('/v1/resolve?name=alice.erg'))).toMatchObject({ status: 200, body: { height: node.state.height } });
	});

	it('says when the node has no box index', async () => {
		const { node, sync, get } = serve();
		node.state.extraIndex = false;
		expect(await sync.index.poll()).toBe(false);
		expect(sync.index.lastError()).toContain('extraIndex');
		expect((await get('/v1/resolve?name=alice.erg'))).toMatchObject({ status: 502 });
		node.state.extraIndex = 'no route';
		expect(await sync.index.poll()).toBe(false);
		expect(sync.index.lastError()).toContain('extraIndex');
	});
});
