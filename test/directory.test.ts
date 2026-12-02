import { BatchAVLProver, verifyAvlLookup } from '@ergots/avltree';
import { describe, expect, it, vi } from 'vitest';
import { createV6Directory, emptyState, FULL_READ_RETRY_MS, lookupProver, nameKey, replay, type DirectoryState, type Operation } from '../src/chain/directory';
import { createChainSource } from '../src/chain/source';
import { fileStore } from '../src/chain/sync';
import { RECORD_TREE, REGISTRAR_TREE } from '../src/config';
import { missing, ok } from './fixtures';
import { REGISTRY_NFT, registrarHistory, type Step } from './history';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';

const TAKEN = '6f'.repeat(32);
const ALIVE = '7a'.repeat(32);
const AGAIN = '7b'.repeat(32);

function scenario(steps: Step[], options: { corruptAt?: number; saveFails?: () => boolean; now?: () => number } = {}) {
	let history = registrarHistory(steps, options);
	let registryLookups = 0;
	let transactionReads = 0;
	const fetchImpl = async (url: string) => {
		const path = url.slice('explorer'.length);
		const token = path.match(/^\/boxes\/unspent\/byTokenId\/([0-9a-f]{64})/)?.[1];
		if (token === REGISTRY_NFT) {
			registryLookups += 1;
			return ok({ items: [history.tip] });
		}
		const tx = history.transactions[path.replace('/transactions/', '')];
		if (tx) transactionReads += 1;
		return tx ? ok(tx) : missing();
	};
	// Saved as a file would be: a copy, so changing what was saved changes only the next start.
	let saved: DirectoryState = emptyState();
	const lines: string[] = [];
	const start = () => createV6Directory({
		source: createChainSource({ explorer: 'explorer', fetchImpl }),
		registryNftId: REGISTRY_NFT,
		registrarTree: REGISTRAR_TREE,
		recordTree: RECORD_TREE,
		load: async () => structuredClone(saved),
		save: async (state) => {
			if (options.saveFails?.()) throw new Error('read-only file system');
			saved = structuredClone(state);
		},
		log: (line) => lines.push(line),
		now: options.now
	});
	const result = {
		directory: start(),
		/** Starts the process again: the next sync reads the saved copy. */
		restart: () => { result.directory = start(); return result.directory; },
		lines,
		getSaved: () => saved,
		setSaved: (state: DirectoryState) => { saved = state; },
		registryLookups: () => registryLookups,
		transactionReads: () => transactionReads,
		/** Replaces the chain's history (for example, with one more registration). */
		grow: (next: Step[], change: { corruptAt?: number; forkAt?: number } = {}) => { history = registrarHistory(next, change); }
	};
	return result;
}
const ops = (state: DirectoryState) => state.operations.map((operation) => `${operation.op} ${operation.name}`);

describe('V6 directory', () => {
	it('rebuilds the directory from registrar history', async () => {
		const { directory, getSaved } = scenario([{ name: 'taken.erg', nft: TAKEN }, { name: 'alive.erg', nft: ALIVE }]);
		const { state, tip } = await directory.sync();
		expect(ops(state)).toEqual(['Insert taken.erg', 'Insert alive.erg']);
		expect(state.tipBoxId).toBe(tip.boxId);
		expect(getSaved()).toEqual(state);
	});

	it('skips registrar refreshes in the history', async () => {
		const { directory } = scenario([{ name: 'taken.erg', nft: TAKEN }, { refresh: true }, { name: 'alive.erg', nft: ALIVE }, { refresh: true }]);
		expect(ops((await directory.sync()).state)).toEqual(['Insert taken.erg', 'Insert alive.erg']);
	});

	it('replays a released name registered again as an update, newest NFT first', async () => {
		const { directory } = scenario([{ name: 'taken.erg', nft: TAKEN }, { name: 'alive.erg', nft: ALIVE }, { name: 'taken.erg', nft: AGAIN }]);
		const { state } = await directory.sync();
		expect(ops(state)).toEqual(['Insert taken.erg', 'Insert alive.erg', 'Update taken.erg']);
		expect(state.operations.at(-1)!.value).toBe(AGAIN);
	});

	it('walks back only to the saved tip on the next sync', async () => {
		const first: Step[] = [{ name: 'taken.erg', nft: TAKEN }];
		const { directory, grow, transactionReads } = scenario(first);
		await directory.sync();
		const before = transactionReads();
		grow([...first, { name: 'alive.erg', nft: ALIVE }]);
		const { state } = await directory.sync();
		expect(ops(state)).toEqual(['Insert taken.erg', 'Insert alive.erg']);
		expect(transactionReads() - before).toBe(1);
	});

	it('rebuilds a tampered cache instead of trusting it', async () => {
		const run = scenario([{ name: 'taken.erg', nft: TAKEN }, { name: 'alive.erg', nft: ALIVE }]);
		await run.directory.sync();
		const saved = run.getSaved();
		saved.operations[1] = { ...saved.operations[1], value: TAKEN };
		const { state } = await run.restart().sync();
		expect(state.operations[1].value).toBe(ALIVE);
	});

	it('drops a saved copy it cannot replay and reads the history again, with one log line', async () => {
		const steps: Step[] = [{ name: 'taken.erg', nft: TAKEN }, { name: 'alive.erg', nft: ALIVE }];
		for (const broken of [
			// The same name inserted twice.
			(state: DirectoryState) => ({ ...state, operations: [state.operations[0], state.operations[0]] }),
			// A key of the wrong length.
			(state: DirectoryState) => ({ ...state, operations: [{ ...state.operations[0], key: 'ab' }] }),
			// Not operations at all.
			(state: DirectoryState) => ({ ...state, operations: [null, 7] as unknown as Operation[] })
		]) {
			const { directory, getSaved, setSaved, lines, restart } = scenario(steps);
			const { state: first } = await directory.sync();
			setSaved(broken(getSaved()));
			const { state } = await restart().sync();
			expect(state).toEqual(first);
			expect(getSaved()).toEqual(first);
			expect(lines).toHaveLength(1);
			expect(lines[0]).toMatch(/^V6 directory: the saved copy cannot be used .*; reading the registrar history again\.$/);
		}
	});

	it('drops a saved copy that does not lead to the live registrar, once', async () => {
		const first: Step[] = [{ name: 'taken.erg', nft: TAKEN }];
		const { directory, getSaved, setSaved, grow, lines, restart } = scenario(first);
		await directory.sync();
		// An older tip whose operations were changed: the new registration lands on the wrong tree.
		setSaved({ ...getSaved(), operations: [{ ...getSaved().operations[0], value: AGAIN }] });
		grow([...first, { name: 'alive.erg', nft: ALIVE }]);
		const { state } = await restart().sync();
		expect(ops(state)).toEqual(['Insert taken.erg', 'Insert alive.erg']);
		expect(state.operations[0].value).toBe(TAKEN);
		expect(lines).toHaveLength(1);
	});

	it('reads the whole history again once while the source gives digests that do not match, not at every poll', async () => {
		let clock = 1_000_000;
		const first: Step[] = [{ name: 'taken.erg', nft: TAKEN }];
		const { directory, grow, getSaved, transactionReads, lines } = scenario(first, { now: () => clock });
		await directory.sync();
		const cached = getSaved();
		// The source now reports a registration whose digest does not match.
		grow([...first, { name: 'alive.erg', nft: ALIVE }], { corruptAt: 1 });
		let before = transactionReads();
		await expect(directory.sync()).rejects.toThrow('diverges');
		// The new transaction from the saved copy, then all three from the start.
		expect(transactionReads() - before).toBe(1 + 3);
		expect(lines).toHaveLength(1);
		// Later polls start from the saved copy and read only the new transaction.
		before = transactionReads();
		for (let poll = 0; poll < 5; poll += 1) {
			clock += 10_000;
			await expect(directory.sync()).rejects.toThrow('diverges');
		}
		expect(transactionReads() - before).toBe(5);
		expect(lines).toHaveLength(1);
		expect(getSaved()).toEqual(cached);
		// After FULL_READ_RETRY_MS it reads everything once more.
		clock += FULL_READ_RETRY_MS;
		before = transactionReads();
		await expect(directory.sync()).rejects.toThrow('diverges');
		expect(transactionReads() - before).toBe(1 + 3);
		expect(lines).toHaveLength(2);
		// Once the source agrees with the registrar again, the saved copy carries on.
		grow([...first, { name: 'alive.erg', nft: ALIVE }]);
		before = transactionReads();
		expect(ops((await directory.sync()).state)).toEqual(['Insert taken.erg', 'Insert alive.erg']);
		expect(transactionReads() - before).toBe(1);
		expect(lines).toHaveLength(2);
	});

	it('reads the whole history again only for a new registrar box, or after the wait, when the saved tip is not on the chain', async () => {
		let clock = 1_000_000;
		const steps: Step[] = [{ name: 'taken.erg', nft: TAKEN }, { name: 'alive.erg', nft: ALIVE }];
		const { directory, grow, setSaved, transactionReads, lines } = scenario(steps, { now: () => clock, corruptAt: 1 });
		// A saved copy whose tip is not in this history, and a source whose digests do not match.
		setSaved({ ...emptyState(), tipBoxId: 'ee'.repeat(32) });
		let before = transactionReads();
		await expect(directory.sync()).rejects.toThrow('diverges');
		// Back to genesis: both registrations and the genesis transaction, once.
		expect(transactionReads() - before).toBe(3);
		expect(lines).toHaveLength(1);
		// The same registrar box at the next polls: nothing is read.
		before = transactionReads();
		for (let poll = 0; poll < 5; poll += 1) {
			clock += 10_000;
			await expect(directory.sync()).rejects.toThrow('diverges');
		}
		expect(transactionReads() - before).toBe(0);
		// A new registrar box: one more read of everything, then quiet again.
		grow([...steps, { name: 'again.erg', nft: AGAIN }], { corruptAt: 1 });
		before = transactionReads();
		await expect(directory.sync()).rejects.toThrow('diverges');
		await expect(directory.sync()).rejects.toThrow('diverges');
		expect(transactionReads() - before).toBe(4);
		// The source is right again, at the same box: it waits out the 10 minutes, then syncs.
		grow([...steps, { name: 'again.erg', nft: AGAIN }]);
		await expect(directory.sync()).rejects.toThrow('diverges');
		clock += FULL_READ_RETRY_MS;
		before = transactionReads();
		expect(ops((await directory.sync()).state)).toEqual(['Insert taken.erg', 'Insert alive.erg', 'Insert again.erg']);
		expect(transactionReads() - before).toBe(4);
		expect(lines).toHaveLength(1);
	});

	it('does not read the whole history at every poll on a first start against such a source', async () => {
		let clock = 1_000_000;
		const { directory, transactionReads } = scenario([{ name: 'taken.erg', nft: TAKEN }, { name: 'alive.erg', nft: ALIVE }], { now: () => clock, corruptAt: 0 });
		await expect(directory.sync()).rejects.toThrow('diverges');
		const before = transactionReads();
		clock += 10_000;
		await expect(directory.sync()).rejects.toThrow('diverges');
		expect(transactionReads() - before).toBe(0);
		clock += FULL_READ_RETRY_MS;
		await expect(directory.sync()).rejects.toThrow('diverges');
		expect(transactionReads() - before).toBe(3);
	});

	it('reads the whole history again at once after a sync that worked', async () => {
		let clock = 1_000_000;
		const first: Step[] = [{ name: 'taken.erg', nft: TAKEN }];
		const steps: Step[] = [...first, { name: 'alive.erg', nft: ALIVE }];
		const { directory, grow, transactionReads, lines } = scenario(first, { now: () => clock });
		await directory.sync();
		grow(steps, { corruptAt: 1 });
		await expect(directory.sync()).rejects.toThrow('diverges');
		grow(steps);
		await directory.sync();
		// A new registration that does not match, soon after: the whole history is read again at once, without waiting.
		clock += 10_000;
		grow([...steps, { name: 'again.erg', nft: AGAIN }], { corruptAt: 2 });
		const before = transactionReads();
		await expect(directory.sync()).rejects.toThrow('diverges');
		expect(transactionReads() - before).toBe(1 + 4);
		expect(lines).toHaveLength(2);
	});

	it('keeps serving from memory when the cache cannot be saved, and logs it once', async () => {
		let failing = true;
		const first: Step[] = [{ name: 'taken.erg', nft: TAKEN }];
		const { directory, grow, transactionReads, getSaved, lines } = scenario(first, { saveFails: () => failing });
		const { state } = await directory.sync();
		expect(ops(state)).toEqual(['Insert taken.erg']);
		expect(getSaved()).toEqual(emptyState());
		await directory.sync();
		const before = transactionReads();
		grow([...first, { name: 'alive.erg', nft: ALIVE }]);
		expect(ops((await directory.sync()).state)).toEqual(['Insert taken.erg', 'Insert alive.erg']);
		// It went on from the state in memory, not from the start.
		expect(transactionReads() - before).toBe(1);
		expect(lines).toEqual(['V6 directory: cannot save the cache (read-only file system); keeping it in memory.']);
		failing = false;
		await directory.sync();
		expect(ops(getSaved())).toEqual(['Insert taken.erg', 'Insert alive.erg']);
		expect(lines.at(-1)).toBe('V6 directory: saved again.');
	});

	it('makes the same lookup proofs as a proof over a copy of the tree, without copying it', () => {
		const operations: Operation[] = Array.from({ length: 300 }, (_, n) => ({ op: 'Insert', name: `n${n}.erg`, key: nameKey(`n${n}.erg`), value: (n + 1).toString(16).padStart(64, '0'), transactionId: '00'.repeat(32) }));
		const reference = replay(operations);
		const prove = lookupProver(operations);
		const names = [...Array.from({ length: 60 }, (_, n) => `n${n * 5}.erg`), ...Array.from({ length: 60 }, (_, n) => `absent${n}.erg`)];
		for (const name of [...names, ...names]) {
			const expected = reference.generateProofForOperations([{ tag: 'Lookup', key: Uint8Array.from(Buffer.from(nameKey(name), 'hex')) }]);
			if (!expected.success) throw new Error(`no reference proof for ${name}`);
			expect(prove(name)).toBe(Buffer.from(expected.proof).toString('hex'));
		}
		// The tree is left as it was.
		expect(Buffer.from(reference.digest()).toString('hex')).toBe(Buffer.from(replay(operations).digest()).toString('hex'));
		// Proofs cost about the same for a large tree as for a small one.
		const large = lookupProver(Array.from({ length: 5000 }, (_, n) => ({ op: 'Insert', name: `m${n}.erg`, key: nameKey(`m${n}.erg`), value: (n + 1).toString(16).padStart(64, '0'), transactionId: '00'.repeat(32) })));
		large('warm.erg');
		const started = performance.now();
		for (let n = 0; n < 500; n += 1) large(`q${n}.erg`);
		expect((performance.now() - started) / 500).toBeLessThan(1);
	}, 30_000);

	it('refuses a history whose digest does not match the chain', async () => {
		const { directory } = scenario([{ name: 'taken.erg', nft: TAKEN }, { name: 'alive.erg', nft: ALIVE }], { corruptAt: 0 });
		await expect(directory.sync()).rejects.toThrow('diverges');
	});

	it('gives up on a source that never answers, and the next sync tries again', async () => {
		const signals: AbortSignal[] = [];
		const fetchImpl = (_url: string, init?: { signal?: AbortSignal }) => new Promise<never>((_resolve, reject) => {
			if (!init?.signal) return;
			signals.push(init.signal);
			init.signal.addEventListener('abort', () => reject(init.signal!.reason));
		});
		const directory = createV6Directory({
			source: createChainSource({ explorer: 'explorer', fetchImpl, timeoutMs: 20 }),
			registryNftId: REGISTRY_NFT, registrarTree: REGISTRAR_TREE, recordTree: RECORD_TREE,
			load: async () => emptyState(), save: async () => {}
		});
		await expect(directory.sync()).rejects.toMatchObject({ name: 'TimeoutError' });
		await expect(directory.sync()).rejects.toMatchObject({ name: 'TimeoutError' });
		expect(signals).toHaveLength(2);
	});

	it('shares one waiting sync among callers that arrive together', async () => {
		const { directory, registryLookups } = scenario([{ name: 'taken.erg', nft: TAKEN }]);
		const burst = await Promise.all(Array.from({ length: 20 }, () => directory.sync()));
		expect(burst.every(({ state }) => state.operations.length === 1)).toBe(true);
		expect(registryLookups()).toBe(1);
		// A call after the burst still syncs again, so it sees anything newer.
		await directory.sync();
		expect(registryLookups()).toBe(2);
	});
});

describe('V6 directory tree in memory', () => {
	const many = (count: number, from = 0): Step[] => Array.from({ length: count }, (_, n) => ({ name: `m${from + n}.erg`, nft: (10_000 + from + n).toString(16).padStart(64, '0') }));
	const digestOf = (tip: { additionalRegisters: Record<string, { serializedValue: string }> }) => Uint8Array.from(Buffer.from(tip.additionalRegisters.R5.serializedValue.slice(2, 68), 'hex'));

	it('keeps the tree at the same registrar box, and applies only new registrations to it', async () => {
		const steps = many(300);
		const run = scenario(steps);
		const first = await run.directory.sync();
		expect(first.tree).toBeDefined();
		// The same box: the same state and tree, nothing replayed.
		const same = await run.directory.sync();
		expect([same.state, same.tree]).toEqual([first.state, first.tree]);
		expect(same.tree).toBe(first.tree);
		// One more registration, against a cold start over the same history, in the same run.
		run.grow([...steps, { name: 'alive.erg', nft: ALIVE }]);
		// Counted, not timed: one transaction read and one tree operation for the new registration.
		const applied = vi.spyOn(BatchAVLProver.prototype, 'performOneOperation');
		try {
			const reads = run.transactionReads();
			const next = await run.directory.sync();
			expect(ops(next.state).at(-1)).toBe('Insert alive.erg');
			expect(run.transactionReads() - reads).toBe(1);
			expect(applied).toHaveBeenCalledTimes(1);
			// A cold start over the same history replays all of it.
			applied.mockClear();
			const cold = await run.restart().sync();
			expect(cold.state).toEqual(next.state);
			expect(applied.mock.calls.length).toBeGreaterThan(steps.length);
		} finally {
			applied.mockRestore();
		}
	}, 30_000);

	it('proves lookups from the synced tree, against the registrar box it was checked with', async () => {
		const steps: Step[] = [{ name: 'taken.erg', nft: TAKEN }, { name: 'alive.erg', nft: ALIVE }, { name: 'taken.erg', nft: AGAIN }];
		const { directory } = scenario(steps);
		const { state, tip, tree } = await directory.sync();
		const prove = lookupProver(tree);
		const reference = lookupProver(state.operations);
		for (const [name, value] of [['taken.erg', AGAIN], ['alive.erg', ALIVE], ['nobody.erg', undefined]] as const) {
			const proof = prove(name)!;
			expect(proof).toBe(reference(name));
			const answer = verifyAvlLookup(digestOf(tip as never), Uint8Array.from(Buffer.from(proof, 'hex')), { keyLength: 32, valueLengthOpt: 32 }, Uint8Array.from(Buffer.from(nameKey(name), 'hex')));
			expect(answer?.value ? Buffer.from(answer.value).toString('hex') : answer?.value).toBe(value ?? null);
		}
	});

	it('builds the tree again from the last shared registration after a reorganisation, then goes on from it', async () => {
		const shared: Step[] = [{ name: 'taken.erg', nft: TAKEN }];
		const run = scenario([...shared, { name: 'alive.erg', nft: ALIVE }]);
		const before = await run.directory.sync();
		// The block with alive.erg's registration is replaced by one with another registration.
		run.grow([...shared, { name: 'again.erg', nft: AGAIN }], { forkAt: 1 });
		const forked = run.transactionReads();
		const after = await run.directory.sync();
		// Back to taken.erg's registration, which the synced history holds: not to genesis.
		expect(run.transactionReads() - forked).toBe(1);
		expect(after.tip.boxId).not.toBe(before.tip.boxId);
		expect(ops(after.state)).toEqual(['Insert taken.erg', 'Insert again.erg']);
		expect(lookupProver(after.tree)('alive.erg')).toBe(lookupProver(after.state.operations)('alive.erg'));
		run.grow([...shared, { name: 'again.erg', nft: AGAIN }, { name: 'alive.erg', nft: ALIVE }], { forkAt: 1 });
		const reads = run.transactionReads();
		expect(ops((await run.directory.sync()).state)).toEqual(['Insert taken.erg', 'Insert again.erg', 'Insert alive.erg']);
		expect(run.transactionReads() - reads).toBe(1);
	});
});

describe('V6 directory against a stale box index', () => {
	/** A node + explorer, or an explorer alone, whose index lists `listed` registrar boxes; the node's UTXO set holds only the newest. */
	function stale(options: { node: boolean }) {
		const older = registrarHistory([{ name: 'taken.erg', nft: TAKEN }, { refresh: true }]);
		const newer = registrarHistory([{ name: 'taken.erg', nft: TAKEN }, { refresh: true }, { name: 'alive.erg', nft: ALIVE }]);
		const before = registrarHistory([{ name: 'taken.erg', nft: TAKEN }]);
		let history = newer;
		let listed = [newer.tip];
		let reads = 0;
		const fetchImpl = async (url: string) => {
			const utxo = url.match(/^node\/utxo\/byId\/([0-9a-f]{64})$/)?.[1];
			if (utxo) return utxo === history.tip.boxId ? ok({ boxId: utxo }) : missing();
			const path = url.slice('explorer'.length);
			if (path.startsWith(`/boxes/unspent/byTokenId/${REGISTRY_NFT}`)) return ok({ items: listed });
			reads += 1;
			const tx = history.transactions[path.replace('/transactions/', '')];
			return tx ? ok(tx) : missing();
		};
		let saved: DirectoryState = emptyState();
		const saves: DirectoryState[] = [];
		// A new process each call, with the same saved copy.
		const open = () => createV6Directory({
			source: createChainSource({ explorer: 'explorer', ...(options.node ? { node: 'node' } : {}), fetchImpl }),
			registryNftId: REGISTRY_NFT, registrarTree: REGISTRAR_TREE, recordTree: RECORD_TREE,
			load: async () => saved,
			save: async (state) => { saved = state; saves.push(state); },
			log: () => {}
		});
		return { directory: open(), restart: open, older, newer, before, saves, reads: () => reads, getSaved: () => saved, list: (...boxes: { boxId: string }[]) => { listed = boxes as typeof listed; }, chain: (next: typeof history) => { history = next; } };
	}

	it('with a node, takes only the listed registrar box the node holds unspent', async () => {
		const { directory, older, newer, list, getSaved } = stale({ node: true });
		expect(ops((await directory.sync()).state)).toEqual(['Insert taken.erg', 'Insert alive.erg']);
		const synced = getSaved();
		// The index lists the spent box before its successor, then the spent box alone.
		list(older.tip, newer.tip);
		expect((await directory.sync()).tip.boxId).toBe(newer.tip.boxId);
		list(older.tip);
		await expect(directory.sync()).rejects.toThrow('spent V6 registrar box');
		expect(getSaved()).toBe(synced);
	});

	it('with a node, follows a reorganisation back to an older registrar box, and forward again', async () => {
		const { directory, older, newer, list, chain, getSaved, reads } = stale({ node: true });
		expect(ops((await directory.sync()).state)).toEqual(['Insert taken.erg', 'Insert alive.erg']);
		// A reorganisation drops alive.erg's registration: the node holds the box before it.
		chain(older);
		list(older.tip);
		for (let poll = 0; poll < 3; poll += 1) {
			const start = reads();
			const back = await directory.sync();
			expect(back.tip.boxId).toBe(older.tip.boxId);
			expect(ops(back.state)).toEqual(['Insert taken.erg']);
			expect(lookupProver(back.tree)('alive.erg')).toBe(lookupProver(back.state.operations)('alive.erg'));
			expect(reads() - start).toBeLessThanOrEqual(2);
		}
		expect(getSaved().tipBoxId).toBe(older.tip.boxId);
		// The registration is mined again.
		chain(newer);
		list(newer.tip);
		const start = reads();
		expect(ops((await directory.sync()).state)).toEqual(['Insert taken.erg', 'Insert alive.erg']);
		expect(reads() - start).toBe(1);
	});

	it('without a node, refuses two listed registrar boxes, and a box older than the one synced', async () => {
		const { directory, older, newer, before, list, chain, getSaved, saves, reads } = stale({ node: false });
		await directory.sync();
		const synced = getSaved();
		list(older.tip, newer.tip);
		await expect(directory.sync()).rejects.toThrow('lists 2 V6 registrar boxes');
		// The box after taken.erg's refresh, and the one before it: neither moves the directory back,
		// and neither costs a read of the whole history.
		for (const box of [older.tip, before.tip]) {
			list(box);
			const start = reads();
			await expect(directory.sync()).rejects.toThrow('older than the one already synced');
			expect(reads() - start).toBeLessThanOrEqual(1);
		}
		expect(saves).toEqual([synced]);
		// The chain moves on past the synced box: syncs work again.
		const next = registrarHistory([{ name: 'taken.erg', nft: TAKEN }, { refresh: true }, { name: 'alive.erg', nft: ALIVE }, { name: 'again.erg', nft: AGAIN }]);
		chain(next);
		list(next.tip);
		expect(ops((await directory.sync()).state)).toEqual(['Insert taken.erg', 'Insert alive.erg', 'Insert again.erg']);
	});

	it('without a node, follows a reorganisation that replaced a refresh, and refuses the boxes of its own history', async () => {
		const { directory, list, chain, getSaved, reads } = stale({ node: false });
		const steps: Step[] = [{ name: 'taken.erg', nft: TAKEN }, { refresh: true }, { refresh: true }];
		const first = registrarHistory(steps);
		chain(first);
		list(first.tip);
		await directory.sync();
		// The box after the first refresh: the synced box's own history, still listed after it was spent.
		const behind = registrarHistory(steps.slice(0, 2)).tip;
		list(behind);
		await expect(directory.sync()).rejects.toThrow('older than the one already synced');
		// A reorganisation replaces the second refresh: the same registrations, another box.
		const forked = registrarHistory(steps, { forkAt: 2 });
		chain(forked);
		list(forked.tip);
		const start = reads();
		const after = await directory.sync();
		expect(after.tip.boxId).toBe(forked.tip.boxId);
		expect(ops(after.state)).toEqual(['Insert taken.erg']);
		expect(getSaved().tipBoxId).toBe(forked.tip.boxId);
		expect(reads() - start).toBe(2);
		// The box after the first refresh is in the new box's history too: still refused.
		list(behind);
		await expect(directory.sync()).rejects.toThrow('older than the one already synced');
		// A registration on the new branch goes on from it.
		const next = registrarHistory([...steps, { name: 'alive.erg', nft: ALIVE }], { forkAt: 2 });
		chain(next);
		list(next.tip);
		const again = reads();
		expect(ops((await directory.sync()).state)).toEqual(['Insert taken.erg', 'Insert alive.erg']);
		expect(reads() - again).toBe(1);
	});

	it('without a node, reads the synced box\'s history again after a restart', async () => {
		const { directory, restart, list, chain, getSaved, reads } = stale({ node: false });
		const steps: Step[] = [{ name: 'taken.erg', nft: TAKEN }, { refresh: true }, { refresh: true }];
		const history = registrarHistory(steps);
		const behind = registrarHistory(steps.slice(0, 2)).tip;
		chain(history);
		list(history.tip);
		await directory.sync();
		// A new process starts from the saved copy at the same box: the two refreshes are read back.
		const reopened = restart();
		const start = reads();
		expect((await reopened.sync()).tip.boxId).toBe(history.tip.boxId);
		expect(reads() - start).toBe(2);
		// The box after the first refresh, still listed after it was spent: refused.
		list(behind);
		await expect(reopened.sync()).rejects.toThrow('older than the one already synced');
		expect(getSaved().tipBoxId).toBe(history.tip.boxId);
		// A reorganisation that replaced the second refresh is still followed.
		const forked = registrarHistory(steps, { forkAt: 2 });
		chain(forked);
		list(forked.tip);
		expect((await reopened.sync()).tip.boxId).toBe(forked.tip.boxId);
	});

	it('without a node, after a restart and a refresh, refuses the boxes before the saved one', async () => {
		const { directory, restart, list, chain, getSaved } = stale({ node: false });
		const steps: Step[] = [{ name: 'taken.erg', nft: TAKEN }, { refresh: true }, { refresh: true }];
		const saved = registrarHistory(steps.slice(0, 2));
		chain(saved);
		list(saved.tip);
		await directory.sync();
		// The next process finds one more refresh: it goes on from the saved box, and reads back from it.
		const reopened = restart();
		const history = registrarHistory(steps);
		chain(history);
		list(history.tip);
		expect((await reopened.sync()).tip.boxId).toBe(history.tip.boxId);
		// taken.erg's own registrar box, before the saved one: refused.
		list(registrarHistory(steps.slice(0, 1)).tip);
		await expect(reopened.sync()).rejects.toThrow('older than the one already synced');
		expect(getSaved().tipBoxId).toBe(history.tip.boxId);
	});

	it('without a node, refuses an older box while the synced box\'s history cannot be read', async () => {
		const { directory, restart, list, chain, getSaved } = stale({ node: false });
		const steps: Step[] = [{ name: 'taken.erg', nft: TAKEN }, { refresh: true }, { refresh: true }];
		const history = registrarHistory(steps);
		chain(history);
		list(history.tip);
		await directory.sync();
		// The next process cannot read the refreshes (the explorer has dropped them), so it cannot tell
		// a reorganisation from a stale listing.
		const reopened = restart();
		const { [history.tip.transactionId]: _dropped, ...rest } = history.transactions;
		chain({ ...history, transactions: rest });
		expect((await reopened.sync()).tip.boxId).toBe(history.tip.boxId);
		const forked = registrarHistory(steps, { forkAt: 2 });
		chain(forked);
		list(forked.tip);
		await expect(reopened.sync()).rejects.toThrow('older than the one already synced');
		expect(getSaved().tipBoxId).toBe(history.tip.boxId);
	});
});

describe('directory cache file', () => {
	it('round-trips state, and a missing or unreadable file starts empty', async () => {
		const dir = await mkdtemp(path.join(tmpdir(), 'mew-names-test-'));
		try {
			const file = path.join(dir, 'nested', 'v6-directory.json');
			const store = fileStore(file);
			expect(await store.load()).toEqual(emptyState());
			const state = { version: 1, tipBoxId: 'ab'.repeat(32), operations: [] };
			await store.save(state);
			expect(JSON.parse(await readFile(file, 'utf8'))).toEqual(state);
			expect(await store.load()).toEqual(state);
			await writeFile(file, '{ not json');
			expect(await store.load()).toEqual(emptyState());
		} finally {
			await rm(dir, { recursive: true, force: true });
		}
	});
});
