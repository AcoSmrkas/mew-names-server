/**
 * The V6 directory: every issued name and the NFT id of its record, rebuilt
 * from the registrar's own transaction history, never from what anyone
 * reports. Each registration is replayed in chain order (Insert for a new
 * name, Update for a released one), and the resulting AVL digest is checked
 * against the registrar box that transaction created. Holds no keys.
 *
 * The tree is built once (from the saved copy at start, or from the chain)
 * and kept in memory; each later sync applies only the new registrations.
 */
import { BatchAVLProver, type AvlNode } from '@ergots/avltree';
import { blake2b } from '@noble/hashes/blake2b';
import { SConstant } from '@fleet-sdk/serializer';
import type { Box, ChainSource, Register } from './source';

export const STATE_VERSION = 1;

export type Operation = { op: 'Insert' | 'Update'; name: string; key: string; value: string; transactionId: string };
export type DirectoryState = { version: number; tipBoxId: string; operations: Operation[] };

const encoder = new TextEncoder();
const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString('hex');
const bytes = (value: string) => Uint8Array.from(Buffer.from(value, 'hex'));
/** V6 registry tree constant: insert and update allowed (flags 0x03), 32-byte keys and values. */
export const treeConstant = (digest: Uint8Array) => `64${hex(digest)}03200120`;
/** The registry key of a name: blake2b256 of its UTF-8 bytes. */
export const nameKey = (name: string) => hex(blake2b(encoder.encode(name), { dkLen: 32 }));

export const register = (box: Partial<Box> | undefined, index: number): string | undefined => {
	const value: Register | undefined = box?.additionalRegisters?.[`R${index}`];
	return typeof value === 'string' ? value : value?.serializedValue;
};
const decodeString = (serialized: string | undefined) => new TextDecoder().decode(SConstant.from<Uint8Array>(bytes(String(serialized))).data);

export const emptyState = (): DirectoryState => ({ version: STATE_VERSION, tipBoxId: '', operations: [] });

/** The current directory: the newest operation per name wins. */
export function directoryOf(state: DirectoryState) {
	const directory = new Map<string, Operation>();
	for (const operation of state.operations) directory.set(operation.name, operation);
	return directory;
}

/**
 * The registry tree after some operations: its root node and height. Tree
 * nodes never change once built (an operation builds new ones along its
 * path), so a tree is shared, never copied, and stays as it is while newer
 * trees grow from it.
 */
export type RegistryTree = { root: AvlNode; height: number };

/** A prover over `tree`, at the start of a proof cycle. Costs nothing: the tree is shared. */
function proverAt(tree: RegistryTree) {
	const prover = new BatchAVLProver(32, 32);
	prover.restoreRoot(tree.root, tree.height);
	return prover;
}
const treeOf = (prover: BatchAVLProver): RegistryTree => ({ root: prover.root, height: prover.height });
/** Starts a new proof cycle without making a proof, so the prover's record of visited nodes does not grow. */
const restart = (prover: BatchAVLProver) => prover.restoreRoot(prover.root, prover.height);

/**
 * A prover holding the directory after these operations, as the registrar's
 * tree. No proof is made per operation (that would be most of the cost); the
 * proof cycle is restarted every 1024 operations and at the end instead.
 */
export function replay(operations: Operation[]) {
	const prover = new BatchAVLProver(32, 32);
	operations.forEach((operation, n) => {
		const result = prover.performOneOperation({ tag: operation.op, key: bytes(operation.key), value: bytes(operation.value) });
		if (!result.success) throw new Error(`V6 operation cannot be replayed: ${operation.op} ${operation.name}`);
		if (n % 1024 === 1023) restart(prover);
	});
	restart(prover);
	return prover;
}

/**
 * Lookup proofs against a registry tree: the R5 digest of the registrar box
 * it was checked against. Takes the tree itself (from a directory sync, at no
 * cost) or the operations that build it (replayed on the first call). Returns
 * (name) => proof hex, also for a name not in the tree (the proof then shows
 * it is absent), or null if the prover fails. A wallet checks a resolver
 * answer with it instead of trusting the server.
 */
export function lookupProver(from: Operation[] | RegistryTree) {
	const build = () => (Array.isArray(from) ? replay(from) : proverAt(from));
	let prover: BatchAVLProver | null = null;
	return (name: string): string | null => {
		prover ??= build();
		// A lookup leaves the tree as it is, so it runs on the tree itself: the
		// prover starts a proof cycle and each proof ends one, so this proof covers
		// the lookup alone. (generateProofForOperations copies the whole tree on every call.)
		try {
			const result = prover.performOneOperation({ tag: 'Lookup', key: bytes(nameKey(name)) });
			const proof = prover.generateProof();
			return result.success ? hex(proof) : null;
		} catch {
			prover = null;
			return null;
		}
	};
}

export type DirectoryConfig = {
	/** With `hasNode`, each registrar box the index lists is checked against the node's UTXO set (`isUnspent`). */
	source: Pick<ChainSource, 'unspentByTokenId' | 'transaction'> & Partial<Pick<ChainSource, 'hasNode' | 'isUnspent'>>;
	/** V6 registry NFT id. */
	registryNftId: string;
	/** Registrar V6 ErgoTree. */
	registrarTree: string;
	/** Name Record V3 ErgoTree. */
	recordTree: string;
	/** Loads saved state (or emptyState()). */
	load: () => Promise<DirectoryState | null | undefined>;
	save: (state: DirectoryState) => Promise<void>;
	log?: (line: string) => void;
	/** Clock, for tests. */
	now?: () => number;
};

/**
 * After a read of the whole history fails on a digest, the whole history is
 * read again no sooner than this, unless the registrar box changes first.
 * Syncs from a saved copy that reads only the newest transactions go on at
 * every poll meanwhile.
 */
export const FULL_READ_RETRY_MS = 600_000;

/** `tree`: the registry tree of `state`, checked against `tip`'s R5. */
export type DirectorySync = { state: DirectoryState; tip: Box; tree: RegistryTree };
/**
 * `trail`: the registrar boxes of the synced box's own history after its newest
 * registration (that registration's box included). Null when they could not be
 * read (a start from the saved copy, which holds no boxes): read again at the
 * next sync.
 */
type Synced = { state: DirectoryState; tree: RegistryTree; trail: Set<string> | null };

/** The saved directory cannot be replayed or does not rebuild the live tree. */
class CacheMismatch extends Error {}
/** Registrations from the chain do not rebuild the digests the registrar boxes hold. */
class DigestMismatch extends Error {
	/** The read went back to genesis: the whole history. */
	whole = false;
}

export function createV6Directory(config: DirectoryConfig) {
	const { source } = config;
	const log = config.log ?? console.log;
	const now = config.now ?? Date.now;
	const holdsRegistry = (box: Partial<Box> | undefined) => Boolean(box?.assets?.some((asset) => asset.tokenId === config.registryNftId));

	/**
	 * The registrar box. A box index can still list a registrar box after it was
	 * spent (alone, or next to its successor), so with a node only the boxes its
	 * UTXO set holds count, and exactly one must be left. Without a node, more
	 * than one listed box fails.
	 */
	async function liveRegistry() {
		const listed = await source.unspentByTokenId(config.registryNftId);
		const candidates = listed.filter((box) => box?.boxId && box.ergoTree === config.registrarTree && register(box, 5) && holdsRegistry(box));
		let live = candidates;
		if (source.hasNode && source.isUnspent) {
			live = [];
			for (const box of candidates) if (await source.isUnspent(box.boxId)) live.push(box);
			if (!live.length && candidates.length) throw new Error('The index lists a spent V6 registrar box; its successor is not indexed yet.');
		}
		if (live.length > 1) throw new Error(`${source.hasNode ? 'The node holds' : 'The index lists'} ${live.length} V6 registrar boxes.`);
		if (!live.length) throw new Error('The pinned V6 registrar singleton is not currently unspent.');
		return live[0];
	}

	// Syncs run one at a time so they never interleave state writes.
	let queue: Promise<unknown> = Promise.resolve();
	const exclusive = <T>(task: () => Promise<T>) => {
		const run = queue.then(task, task);
		queue = run.catch(() => {});
		return run;
	};

	// The last sync that worked in this process, with its tree. Each sync goes on
	// from it, and the directory never goes back from it. The saved copy is read
	// only while there is none (at start).
	let synced: Synced | null = null;
	// The last save failed: save again at the next sync.
	let savePending = false;
	// When reading the whole history again last failed on a digest.
	let fullReadFailedAt = -Infinity;
	// A sync that had to read the whole history and failed on a digest: the box it read up to.
	let wholeReadFailed: { tipBoxId: string; at: number; error: Error } | null = null;

	/** Where a sync starts: the synced state in memory, else the saved copy, whose tree is built when it is used. */
	async function startingPoint(): Promise<{ state: DirectoryState; tree: RegistryTree | null; trail?: Set<string> | null }> {
		if (synced) return synced;
		const loaded = await config.load();
		const state = loaded?.version === STATE_VERSION && Array.isArray(loaded.operations) && typeof loaded.tipBoxId === 'string' ? loaded : emptyState();
		return { state, tree: null };
	}

	/**
	 * The operations up to `tip`, continuing from `base` where it is an ancestor:
	 * only the new registrations are applied to its tree, each checked against
	 * the digest of the registrar box it created. A walk back that meets a
	 * registration `base` already holds (the live box is older than `base`'s, or
	 * on another branch after a reorganisation) goes on from there, without
	 * reading back to genesis. `continued`: the walk reached `base`'s own box,
	 * so the live box is not older than it.
	 */
	/**
	 * The registrar boxes from `boxId` back to the box of the newest registration
	 * in `known` (or to genesis), read from the chain: the trail of a box synced
	 * from the saved copy, which is the live box or one of its history, so its
	 * transactions can be read. Null when they cannot be read now.
	 */
	async function trailBack(boxId: string, transactionId: string | undefined, known: Map<string, number>): Promise<Set<string> | null> {
		const trail = new Set<string>();
		try {
			for (;;) {
				if (trail.has(boxId)) return null;
				trail.add(boxId);
				if (!transactionId) return null;
				if (known.has(transactionId)) return trail;
				const transaction = await source.transaction(transactionId);
				const created = transaction.outputs?.[0];
				if (created?.boxId !== boxId || !holdsRegistry(created)) return null;
				const previous = transaction.inputs?.find(holdsRegistry);
				if (!previous) return trail;
				boxId = previous.boxId;
				transactionId = previous.outputTransactionId;
			}
		} catch {
			return null;
		}
	}

	async function rebuild(base: { state: DirectoryState; tree: RegistryTree | null; trail?: Set<string> | null }, tip: Box): Promise<Synced & { continued: boolean }> {
		const live = String(register(tip, 5)).toLowerCase();
		const saved = base.state;
		let tree = base.tree;
		if (!tree) {
			try {
				tree = treeOf(replay(saved.operations));
			} catch (error) {
				throw new CacheMismatch((error as Error).message);
			}
		}
		// base's registrations by transaction, and how many of them the live box's history keeps.
		const knownAt = new Map(saved.operations.map((operation, n) => [operation.transactionId, n]));
		if (tip.boxId === saved.tipBoxId) {
			// Never trust a saved copy alone: its tree must be the live one. (For the
			// tree in memory this is one comparison: nothing is replayed.)
			if (treeConstant(proverAt(tree).digest()) !== live) throw new CacheMismatch('it does not rebuild the live registrar');
			return { state: saved, tree, trail: base.trail ?? (await trailBack(tip.boxId, tip.transactionId, knownAt)), continued: true };
		}

		const found: { name: string; key: string; value: string; transactionId: string; digest: string | undefined }[] = [];
		let boxId = tip.boxId;
		let transactionId = tip.transactionId;
		let reachedGenesis = false;
		let continued = false;
		let kept = saved.operations.length;
		// The boxes walked, up to the box of the newest registration.
		const trail: string[] = [];
		let trailDone = false;
		for (;;) {
			if (!trailDone) trail.push(boxId);
			if (boxId === saved.tipBoxId) {
				continued = true;
				break;
			}
			if (!transactionId) throw new Error(`No creating transaction for V6 registrar box ${boxId}.`);
			const at = knownAt.get(transactionId);
			if (at !== undefined) {
				kept = at + 1;
				break;
			}
			const transaction = await source.transaction(transactionId);
			const created = transaction.outputs?.[0];
			if (created?.boxId !== boxId || !holdsRegistry(created)) throw new Error(`Unexpected V6 registrar transaction ${transactionId}.`);
			const previous = transaction.inputs?.find(holdsRegistry);
			if (!previous) {
				reachedGenesis = true;
				break;
			}
			const record = transaction.outputs?.[1];
			const mintInput = transaction.inputs?.[0];
			// Registrations change the tree and create the record at output 1. A
			// refresh (mode 2) keeps the tree and registers nothing; the digest
			// checks below still cover it.
			const treeChanged = !register(previous, 5) || String(register(previous, 5)).toLowerCase() !== String(register(created, 5)).toLowerCase();
			if (treeChanged && record?.ergoTree === config.recordTree && record.assets?.[0]?.tokenId === mintInput?.boxId) {
				const name = decodeString(register(record, 7));
				found.push({ name, key: nameKey(name), value: mintInput.boxId, transactionId, digest: register(created, 5) });
				trailDone = true;
			}
			boxId = previous.boxId;
			transactionId = previous.outputTransactionId;
		}

		// A saved tip that shares no registration with the live box's history (a
		// deep reorg, or a different registry): rebuild from genesis.
		const mismatch = (message: string) => Object.assign(new DigestMismatch(message), { whole: reachedGenesis });
		const operations: Operation[] = reachedGenesis ? [] : saved.operations.slice(0, kept);
		// A new prover over the base tree (or the part of it the live box keeps): the base stays as it was if this fails.
		let prover: BatchAVLProver;
		try {
			prover = reachedGenesis ? new BatchAVLProver(32, 32) : kept === saved.operations.length ? proverAt(tree) : replay(operations);
		} catch (error) {
			throw new CacheMismatch((error as Error).message);
		}
		const known = new Set(operations.map((operation) => operation.name));
		found.reverse();
		for (let n = 0; n < found.length; n += 1) {
			const entry = found[n];
			const op = known.has(entry.name) ? 'Update' : 'Insert';
			const result = prover.performOneOperation({ tag: op, key: bytes(entry.key), value: bytes(entry.value) });
			if (!result.success) throw mismatch(`V6 registration of ${entry.name} cannot be replayed.`);
			if (treeConstant(prover.digest()) !== entry.digest?.toLowerCase()) throw mismatch(`V6 directory digest diverges at ${entry.transactionId}.`);
			known.add(entry.name);
			operations.push({ op, name: entry.name, key: entry.key, value: entry.value, transactionId: entry.transactionId });
			// A long history (a first sync, or one again from genesis): let DNS and API
			// requests in between, answered from the last snapshot. The prover is this
			// sync's own, so nothing else sees it half done.
			if (n % 256 === 255) {
				restart(prover);
				await new Promise<void>((resume) => setImmediate(resume));
			}
		}
		if (treeConstant(prover.digest()) !== live) throw mismatch('Rebuilt V6 directory does not match the live registrar.');
		// No registration since base's box: its trail goes on this one (read from the chain for a saved copy).
		let after: Set<string> | null = new Set(trail);
		if (continued && !trailDone) {
			const before = base.trail ?? (await trailBack(saved.tipBoxId, transactionId, knownAt));
			after = before && new Set([...trail, ...before]);
		}
		return { state: { version: STATE_VERSION, tipBoxId: tip.boxId, operations }, tree: treeOf(prover), trail: after, continued };
	}

	/**
	 * A live box whose history is the start of the synced one (or all of it)
	 * is not newer than the synced box: one the index still lists after it was
	 * spent, or one that a reorganisation left in place of the synced box. With
	 * a node it is taken: the node's UTXO set holds it. Without a node it is
	 * taken only when it holds the same registrations and is not in the synced
	 * box's own history (`trail`, read back from the chain after a start from the
	 * saved copy): a reorganisation replaced a refresh, and the directory stays
	 * the same. Otherwise (also while that history cannot be read) it is refused
	 * until the chain moves past it.
	 */
	function olderThanSynced(next: { state: DirectoryState; continued: boolean }) {
		if (!synced || next.continued || next.state.tipBoxId === synced.state.tipBoxId) return false;
		const done = synced.state.operations;
		return next.state.operations.length <= done.length && next.state.operations.every((operation, n) => operation.name === done[n].name && operation.value === done[n].value && operation.transactionId === done[n].transactionId);
	}

	async function syncUnlocked(): Promise<DirectorySync> {
		const base = await startingPoint();
		const saved = base.state;
		const tip = await liveRegistry();
		// The last sync at this same registrar box read the whole history and failed
		// on a digest: wait for a new box, or for FULL_READ_RETRY_MS, before reading
		// it all again.
		if (wholeReadFailed?.tipBoxId === tip.boxId && now() - wholeReadFailed.at < FULL_READ_RETRY_MS) throw wholeReadFailed.error;
		let next: Synced & { continued: boolean };
		try {
			next = await rebuild(base, tip);
		} catch (error) {
			if (error instanceof DigestMismatch && error.whole) {
				// That read went back to genesis, as a read from the start would (no saved
				// copy, or one whose tip is not on this chain): nothing cheaper to try.
				if (!wholeReadFailed) log(`V6 directory: the registrar history does not match its digests (${error.message}); reading it again when the registrar changes, or in 10 minutes.`);
				wholeReadFailed = { tipBoxId: tip.boxId, at: now(), error };
				fullReadFailedAt = now();
				throw error;
			}
			// A saved copy (or synced state) that cannot be replayed, or does not lead
			// to the live tree, is dropped once and the history read again from the
			// start. If that fails on a digest too, the source does not agree with
			// itself: the next syncs start from the same copy again, and the whole
			// history is read again only after FULL_READ_RETRY_MS, not at every poll.
			const fromCache = saved.tipBoxId !== '' || saved.operations.length > 0;
			if (!fromCache || !(error instanceof CacheMismatch || error instanceof DigestMismatch)) throw error;
			if (now() - fullReadFailedAt < FULL_READ_RETRY_MS) throw error;
			log(`V6 directory: the saved copy cannot be used (${error.message}); reading the registrar history again.`);
			try {
				next = await rebuild({ state: emptyState(), tree: null }, tip);
			} catch (fullError) {
				if (fullError instanceof DigestMismatch) fullReadFailedAt = now();
				throw fullError;
			}
		}
		fullReadFailedAt = -Infinity;
		wholeReadFailed = null;
		if (olderThanSynced(next)) {
			const was = synced!;
			if (source.hasNode) log(`V6 directory: the node holds registrar box ${tip.boxId}, with no registrations after those of ${was.state.tipBoxId}; following the chain after a reorganisation.`);
			else if (next.state.operations.length === was.state.operations.length && was.trail && !was.trail.has(tip.boxId)) log(`V6 directory: the index lists registrar box ${tip.boxId}, with the same registrations as ${was.state.tipBoxId} on another branch; following the chain after a reorganisation.`);
			else throw new Error(`The V6 registrar box ${tip.boxId} is older than the one already synced (${was.state.tipBoxId}).`);
		}
		const { state, tree, trail } = next;
		synced = { state, tree, trail };
		if (state === saved && !savePending) return { state, tip, tree };
		try {
			await config.save(state);
			if (savePending) log('V6 directory: saved again.');
			savePending = false;
		} catch (error) {
			// The cache only saves time at the next start: keep serving from memory.
			if (!savePending) log(`V6 directory: cannot save the cache (${(error as Error).message}); keeping it in memory.`);
			savePending = true;
		}
		return { state, tip, tree };
	}

	// Callers that arrive while a sync waits in the queue share it: at most one sync runs and one
	// waits, however many callers come in. The waiting one starts after every caller asked, so
	// each still gets a view at least as new as its request.
	let waiting: Promise<DirectorySync> | null = null;
	const sync = () =>
		(waiting ??= exclusive(() => {
			waiting = null;
			return syncUnlocked();
		}));

	return { sync };
}

export type V6Directory = ReturnType<typeof createV6Directory>;
