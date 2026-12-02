/**
 * The V6 directory: every issued name and the NFT id of its record, rebuilt
 * from the registrar's own transaction history, never from what anyone
 * reports. Each registration is replayed in chain order (Insert for a new
 * name, Update for a released one), and the resulting AVL digest is checked
 * against the registrar box that transaction created. Holds no keys.
 */
import { BatchAVLProver } from '@ergots/avltree';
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

/** A prover holding the directory after these operations, as the registrar's tree. */
export function replay(operations: Operation[]) {
	const prover = new BatchAVLProver(32, 32);
	for (const operation of operations) {
		const result = prover.performOneOperation({ tag: operation.op, key: bytes(operation.key), value: bytes(operation.value) });
		if (!result.success) throw new Error(`V6 operation cannot be replayed: ${operation.op} ${operation.name}`);
		prover.generateProof();
	}
	return prover;
}

/**
 * Lookup proofs against the tree these operations build: the R5 digest of the
 * registrar box they were checked against. Returns (name) => proof hex, also
 * for a name not in the tree (the proof then shows it is absent), or null if
 * the prover fails. The tree is built on the first call. A wallet checks a
 * resolver answer with it instead of trusting the server.
 */
export function lookupProver(operations: Operation[]) {
	let prover: BatchAVLProver | null = null;
	return (name: string): string | null => {
		prover ??= replay(operations);
		// A lookup leaves the tree as it is, so it runs on the tree itself: replay
		// ends every operation with a proof, so this proof covers the lookup alone.
		// (generateProofForOperations copies the whole tree on every call.)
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

export type DirectorySync = { state: DirectoryState; tip: Box };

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

	// While saving fails, the state lives here; otherwise every sync would walk the whole history again.
	let unsaved: DirectoryState | null = null;
	// When reading the whole history again last failed on a digest.
	let fullReadFailedAt = -Infinity;
	// A sync that had to read the whole history and failed on a digest: the box it read up to.
	let wholeReadFailed: { tipBoxId: string; at: number; error: Error } | null = null;
	// The state of the last sync that worked in this process: the directory never goes back from it.
	let synced: DirectoryState | null = null;

	/**
	 * The operations up to `tip`, continuing from `saved` where it is an ancestor.
	 * `fromGenesis`: `saved` was not an ancestor, so the history was read from the start.
	 */
	async function rebuild(saved: DirectoryState, tip: Box): Promise<{ state: DirectoryState; fromGenesis: boolean }> {
		const live = String(register(tip, 5)).toLowerCase();
		let prover: BatchAVLProver;
		try {
			prover = replay(saved.operations);
		} catch (error) {
			throw new CacheMismatch((error as Error).message);
		}
		if (tip.boxId === saved.tipBoxId) {
			// Never trust the cache alone: it must still rebuild the live tree.
			if (treeConstant(prover.digest()) === live) return { state: saved, fromGenesis: false };
			throw new CacheMismatch('it does not rebuild the live registrar');
		}

		const found: { name: string; key: string; value: string; transactionId: string; digest: string | undefined }[] = [];
		let boxId = tip.boxId;
		let transactionId = tip.transactionId;
		let reachedGenesis = false;
		while (boxId !== saved.tipBoxId) {
			if (!transactionId) throw new Error(`No creating transaction for V6 registrar box ${boxId}.`);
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
			}
			boxId = previous.boxId;
			transactionId = previous.outputTransactionId;
		}

		// A saved tip that is not an ancestor of the live box (a reorg, or a
		// different registry) means the cache is stale: rebuild from genesis.
		const mismatch = (message: string) => Object.assign(new DigestMismatch(message), { whole: reachedGenesis });
		const operations: Operation[] = reachedGenesis ? [] : [...saved.operations];
		if (reachedGenesis) prover = replay([]);
		const known = new Set(operations.map((operation) => operation.name));
		for (const entry of found.reverse()) {
			const op = known.has(entry.name) ? 'Update' : 'Insert';
			const result = prover.performOneOperation({ tag: op, key: bytes(entry.key), value: bytes(entry.value) });
			if (!result.success) throw mismatch(`V6 registration of ${entry.name} cannot be replayed.`);
			prover.generateProof();
			if (treeConstant(prover.digest()) !== entry.digest?.toLowerCase()) throw mismatch(`V6 directory digest diverges at ${entry.transactionId}.`);
			known.add(entry.name);
			operations.push({ op, name: entry.name, key: entry.key, value: entry.value, transactionId: entry.transactionId });
		}
		if (treeConstant(prover.digest()) !== live) throw mismatch('Rebuilt V6 directory does not match the live registrar.');
		return { state: { version: STATE_VERSION, tipBoxId: tip.boxId, operations }, fromGenesis: reachedGenesis };
	}

	/**
	 * A history read from the start that is the start of the synced one (or all
	 * of it) belongs to a registrar box that is not newer than the synced box:
	 * one the index still lists after it was spent, or the box before a block
	 * that was replaced. Such a box is refused until the chain moves past it.
	 */
	function olderThanSynced(next: { state: DirectoryState; fromGenesis: boolean }) {
		if (!synced || !next.fromGenesis || next.state.tipBoxId === synced.tipBoxId) return false;
		const done = synced.operations;
		return next.state.operations.length <= done.length && next.state.operations.every((operation, n) => operation.name === done[n].name && operation.value === done[n].value && operation.transactionId === done[n].transactionId);
	}

	async function syncUnlocked(): Promise<DirectorySync> {
		const loaded = unsaved ?? (await config.load());
		const saved = loaded?.version === STATE_VERSION && Array.isArray(loaded.operations) && typeof loaded.tipBoxId === 'string' ? loaded : emptyState();
		const tip = await liveRegistry();
		// The last sync at this same registrar box read the whole history and failed
		// on a digest: wait for a new box, or for FULL_READ_RETRY_MS, before reading
		// it all again.
		if (wholeReadFailed?.tipBoxId === tip.boxId && now() - wholeReadFailed.at < FULL_READ_RETRY_MS) throw wholeReadFailed.error;
		let next: { state: DirectoryState; fromGenesis: boolean };
		try {
			next = await rebuild(saved, tip);
		} catch (error) {
			if (error instanceof DigestMismatch && error.whole) {
				// That read went back to genesis, as a read from the start would (no saved
				// copy, or one whose tip is not on this chain): nothing cheaper to try.
				if (!wholeReadFailed) log(`V6 directory: the registrar history does not match its digests (${error.message}); reading it again when the registrar changes, or in 10 minutes.`);
				wholeReadFailed = { tipBoxId: tip.boxId, at: now(), error };
				fullReadFailedAt = now();
				throw error;
			}
			// A saved copy that cannot be replayed, or does not lead to the live
			// tree, is dropped once and the history read again from the start. If
			// that fails on a digest too, the source does not agree with itself:
			// the next syncs start from the saved copy again, and the whole history
			// is read again only after FULL_READ_RETRY_MS, not at every poll.
			const fromCache = saved.tipBoxId !== '' || saved.operations.length > 0;
			if (!fromCache || !(error instanceof CacheMismatch || error instanceof DigestMismatch)) throw error;
			if (now() - fullReadFailedAt < FULL_READ_RETRY_MS) throw error;
			log(`V6 directory: the saved copy cannot be used (${error.message}); reading the registrar history again.`);
			try {
				next = await rebuild(emptyState(), tip);
			} catch (fullError) {
				if (fullError instanceof DigestMismatch) fullReadFailedAt = now();
				throw fullError;
			}
		}
		fullReadFailedAt = -Infinity;
		wholeReadFailed = null;
		if (olderThanSynced(next)) throw new Error(`The V6 registrar box ${tip.boxId} is older than the one already synced (${synced!.tipBoxId}).`);
		const state = next.state;
		synced = state;
		if (state === saved && !unsaved) return { state, tip };
		try {
			await config.save(state);
			if (unsaved) log('V6 directory: saved again.');
			unsaved = null;
		} catch (error) {
			// The cache only saves time at the next start: keep serving from memory.
			if (!unsaved) log(`V6 directory: cannot save the cache (${(error as Error).message}); keeping it in memory.`);
			unsaved = state;
		}
		return { state, tip };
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
