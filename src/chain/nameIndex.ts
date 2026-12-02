/*
 * The name index: every V6 name held in memory and refreshed once per block,
 * so lookups never touch the chain. Both the resolver API and the nameserver
 * answer from it.
 *
 * A name resolves only from the record box holding the NFT the registrar
 * issued for it, while it has not expired and while its expiry is one a valid
 * Name Record V3 can have. The index answers from a snapshot no older than
 * `maxStaleMs` and no more than `maxLagBlocks` behind the newest height it has
 * seen; past that every lookup fails instead of guessing. Each reader can set
 * its own bounds (see `view`), while all of them share one refresh.
 */
import { ErgoAddress, Network } from '@fleet-sdk/core';
import { SConstant } from '@fleet-sdk/serializer';
import { decodeWebRecords, type WebRecord } from '../names/webRecords';
import { canonicalName, validV6Name, webName } from '../names/name';
import { register } from './directory';
import type { Box, ChainBlock, ChainSource } from './source';

export const MAX_BATCH = 50;
export const MAX_SEARCH_LIMIT = 100;
export const DEFAULT_SEARCH_LIMIT = 20;
export const MAX_REVERSE_NAMES = 500;
export const MAX_LIST_LIMIT = 500;
export const DEFAULT_LIST_LIMIT = 100;

/** The registry every answer comes from. */
const REGISTRY = 'v6';

/** Lookup failure that must not be read as "not registered". */
export class IndexUnavailable extends Error {}
const badRequest = (message: string) => Object.assign(new Error(message), { badRequest: true });

const bytes = (value: string) => Uint8Array.from(Buffer.from(value, 'hex'));
const decode = (box: Box, index: number) => SConstant.from<any>(bytes(String(register(box, index)))).data;
const decodeP2pk = (box: Box, index: number) => {
	const serialized = String(register(box, index) ?? '').toLowerCase();
	if (!/^08cd(02|03)[0-9a-f]{64}$/.test(serialized)) throw new Error('not a P2PK');
	return ErgoAddress.fromPublicKey(bytes(serialized.substring(4)), Network.Mainnet).toString();
};

const normalize = (value: unknown) => canonicalName(String(value ?? ''));

/** A count from a query string: decimal digits only (no "0x10", "1e2" or "+5"); NaN otherwise. */
const count = (value: unknown, fallback: number) => {
	if (value === undefined || value === null || value === '') return fallback;
	const text = String(value);
	return /^\d{1,9}$/.test(text) ? Number(text) : Number.NaN;
};

const NO_WEB_FORM = 'This name has no web address of its own, so it does not resolve.';

/**
 * Base58 characters only, and no longer than any Ergo address a name can point
 * to (P2PK addresses are 51 characters). Checked before decoding: decoding a
 * long string costs time that grows with the square of its length.
 */
const ADDRESS_SHAPE = /^[1-9A-HJ-NP-Za-km-z]{1,120}$/;

export function validMainnetAddress(address: string) {
	if (!ADDRESS_SHAPE.test(address)) return false;
	try {
		return ErgoAddress.validate(address) && ErgoAddress.fromBase58(address).network === Network.Mainnet;
	} catch {
		return false;
	}
}

async function mapLimit<T, R>(items: T[], limit: number, task: (item: T) => Promise<R>) {
	const results = new Array<R>(items.length);
	let next = 0;
	const worker = async () => {
		while (next < items.length) {
			const index = next++;
			results[index] = await task(items[index]);
		}
	};
	await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
	return results;
}

export type Entry = {
	name: string;
	registry: typeof REGISTRY;
	registryNftId: string;
	tokenId: string;
	/** `record`: a well-formed record of this name holds the NFT; `other`: some other box; `none`: burned. */
	holder: 'record' | 'other' | 'none';
	recordBoxId: string | null;
	creationHeight: number | null;
	expiryHeight?: number;
	damaged?: boolean;
	unreadable?: boolean;
	controller?: string;
	address?: string;
	webRecords?: WebRecord[];
	listingPrice?: string;
	listingFee?: string;
};

export type Directory = {
	registrarBoxId: string;
	names: Map<string, { tokenId: string }>;
	/** With it, answers carry `registrarBoxId` and a lookup proof of the name against that box's tree. */
	lookupProof?: (name: string) => string | null;
};

export type IndexConfig = {
	source: ChainSource;
	registryNftId: string;
	recordTree: string;
	releaseGrace: number;
	maxExpiryAhead: number;
	/** The issued names, synced from the registrar (see directory.ts). */
	directory: () => Promise<Directory>;
	/** Oldest snapshot still served by the default view (default 300 s). */
	maxStaleMs?: number;
	/** Most blocks the default view's snapshot may trail the newest seen height (default 2). */
	maxLagBlocks?: number;
	/** Refresh even without a new block after this long (default 60 s). */
	refreshMs?: number;
	/** Read every name NFT again by token id after this long (default 30 min). */
	fullRefreshMs?: number;
	/** Most new blocks followed one by one; more means a full read (default 10). */
	maxScanBlocks?: number;
	/** With a node: most blocks the box index may trail the node (default 30, about an hour). */
	maxIndexLagBlocks?: number;
	now?: () => number;
};

/** Bounds on how old an answer may be. */
export type Freshness = { maxStaleMs: number; maxLagBlocks: number };

type Snapshot = {
	height: number;
	refreshedAt: number;
	names: Map<string, Entry>;
	sorted: string[];
	listed: Entry[];
	byAddress: Map<string, Set<string>>;
	registries: Record<string, { registryNftId: string; registrarBoxId: string; names: number }>;
	proof: { registrarBoxId: string; lookupProof: (name: string) => string | null } | null;
	/** Lookup proofs of issued names, built once per snapshot. Bounded by the number of issued names. */
	proofs: Map<string, string | null>;
	active?: { height: number; names: Map<string, WebRecord[]> };
};

/**
 * Reads one record box into an index entry, or marks why it cannot resolve.
 * `holder` is the unspent box holding the name NFT, or null when it was burned.
 */
function readRecord(config: IndexConfig, name: string, tokenId: string, holder: Box | null): Entry {
	const entry: Entry = { name, registry: REGISTRY, registryNftId: config.registryNftId, tokenId, holder: holder ? 'other' : 'none', recordBoxId: holder?.boxId ?? null, creationHeight: holder ? Number(holder.creationHeight) : null };
	const wellFormed = holder?.ergoTree === config.recordTree && holder.assets?.[0]?.tokenId === tokenId && holder.assets.length === 1;
	if (!wellFormed) return entry;
	entry.holder = 'record';
	try {
		if (new TextDecoder().decode(decode(holder, 7)) !== name) return { ...entry, holder: 'other' };
		entry.expiryHeight = Number(decode(holder, 6));
		if (!Number.isSafeInteger(entry.expiryHeight)) throw new Error('bad expiry');
	} catch {
		// The registrar could not read this record either, so it cannot release the name.
		return { ...entry, damaged: true };
	}
	try {
		entry.controller = decodeP2pk(holder, 4);
		entry.address = decodeP2pk(holder, 5);
	} catch {
		entry.unreadable = true;
	}
	try {
		entry.webRecords = decodeWebRecords(Uint8Array.from(decode(holder, 9)));
	} catch {
		entry.webRecords = [];
	}
	// Sale listing: R8 = (price, fee). Zero when not listed or unreadable.
	try {
		const [price, fee] = decode(holder, 8);
		entry.listingPrice = BigInt(price) > 0n ? String(BigInt(price)) : '0';
		entry.listingFee = BigInt(price) > 0n ? String(BigInt(fee)) : '0';
	} catch {
		entry.listingPrice = '0';
		entry.listingFee = '0';
	}
	return entry;
}

/** Why a name does not resolve at `height`, or null when it does. */
function problemOf(entry: Entry, height: number, maxExpiryAhead: number) {
	if (entry.holder !== 'record' || entry.damaged || entry.unreadable) return { status: 'invalid', error: 'The canonical name record is not available.' };
	if (entry.expiryHeight! <= height) return { status: 'expired', error: 'This name has expired.' };
	if (entry.expiryHeight! > entry.creationHeight! + maxExpiryAhead) return { status: 'invalid', error: 'This name record is not valid.' };
	return null;
}

export function createNameIndex(config: IndexConfig) {
	const { source } = config;
	const now = config.now ?? Date.now;
	const defaults: Freshness = { maxStaleMs: config.maxStaleMs ?? 300_000, maxLagBlocks: config.maxLagBlocks ?? 2 };
	const refreshMs = config.refreshMs ?? 60_000;
	const fullRefreshMs = config.fullRefreshMs ?? 1_800_000;
	const maxScanBlocks = config.maxScanBlocks ?? 10;
	const maxIndexLag = config.maxIndexLagBlocks ?? 30;
	const hasNode = source.hasNode;
	const maxExpiryAhead = config.maxExpiryAhead;

	/** The chain height: the node's when there is one, since a box index can stall. */
	const chainHeight = () => (hasNode ? source.nodeHeight() : source.indexedHeight());

	/**
	 * The unspent box holding a name NFT, or null once it was burned. A box
	 * index can still list a box after it was spent (alone, or next to its
	 * successor), so with a node each candidate is checked against the node's
	 * UTXO set, and the read fails when none of them is unspent there: the
	 * successor is not indexed yet. An index can also leave a box out, so with
	 * a node `known`, the box last seen with the NFT, stays the holder while the
	 * node still holds it (a box never changes), and an empty list means burned
	 * only once it does not. Without a node, more than one candidate fails.
	 */
	async function holderOf(tokenId: string, known?: Box | null): Promise<Box | null> {
		const items = await source.unspentByTokenId(tokenId);
		const candidates = items.filter((box) => box?.boxId && box.assets?.some((asset) => asset.tokenId === tokenId));
		if (!hasNode) {
			if (candidates.length > 1) throw new Error(`The index lists ${candidates.length} unspent boxes for one name NFT.`);
			return candidates[0] ?? null;
		}
		const live: Box[] = [];
		for (const box of candidates) if (await source.isUnspent(box.boxId)) live.push(box);
		if (live.length === 1) return live[0];
		if (live.length > 1) throw new Error(`The node holds ${live.length} boxes with one name NFT.`);
		// One name the index leaves out must not fail the read for every name.
		if (known?.boxId && (await source.isUnspent(known.boxId))) return known;
		if (candidates.length) throw new Error('The index lists a spent box for a name NFT; its successor is not indexed yet.');
		return null;
	}

	/*
	 * Holders of the issued name NFTs, by token id: the unspent box holding each
	 * one, or null once it was burned. The index never lists the record contract
	 * address: anyone can fill it with junk boxes for a few nanoERG each. It reads
	 * each issued NFT by token id (a full read: at start, after a gap or reorg,
	 * and every fullRefreshMs), and in between follows the transactions of each
	 * new block. The work grows with the number of registered names and blocks,
	 * not with what others put on chain.
	 */
	let holders = new Map<string, Box | null>();
	let scanned: { height: number; id: string } | null = null; // last block applied
	let lastFullAt = 0;

	const asBox = (output: Record<string, any>): Box => ({ boxId: output.id ?? output.boxId, transactionId: output.txId ?? output.transactionId, ergoTree: output.ergoTree, creationHeight: output.creationHeight, assets: output.assets ?? [], additionalRegisters: output.additionalRegisters ?? {} });

	function applyBlock(block: ChainBlock) {
		const tokenByBox = new Map<string, string>();
		for (const [tokenId, box] of holders) if (box) tokenByBox.set(box.boxId, tokenId);
		for (const transaction of block.blockTransactions ?? []) {
			for (const input of transaction.inputs ?? []) {
				const tokenId = tokenByBox.get(String(input.id ?? input.boxId));
				// Spent: burned unless an output below holds it again.
				if (tokenId) holders.set(tokenId, null);
			}
			for (const output of transaction.outputs ?? []) {
				for (const asset of (output.assets as { tokenId: string }[] | undefined) ?? []) {
					if (!holders.has(asset.tokenId)) continue;
					const box = asBox(output);
					holders.set(asset.tokenId, box);
					tokenByBox.set(box.boxId, asset.tokenId);
				}
			}
		}
	}

	/** Applies the blocks after `scanned`. Returns false when it cannot (gap, reorg): then a full read is due. */
	async function followBlocks(height: number) {
		if (!scanned) return false;
		// An index behind the block already applied has nothing new to give.
		if (height < scanned.height) return true;
		if (height - scanned.height > maxScanBlocks) return false;
		const recent = await source.recentBlocks(height - scanned.height + 1, hasNode ? height : undefined);
		const byHeight = new Map(recent.map((item) => [item.height, item]));
		// Also at an unchanged height: a block replaced at the same height is a reorganisation.
		if (byHeight.get(scanned.height)?.id !== scanned.id) return false;
		const top = Math.max(...byHeight.keys());
		for (let next = scanned.height + 1; next <= top; next += 1) {
			const item = byHeight.get(next);
			if (!item) return false;
			const block = await source.block(item.id);
			if (block?.header?.id !== item.id || block.header.parentId !== scanned.id) return false;
			applyBlock(block);
			scanned = { height: next, id: item.id };
		}
		return true;
	}

	async function fullRead(tokenIds: Set<string>, height: number) {
		// Note a block first: changes after it are replayed from the following
		// blocks. Two blocks back, so a source that has not indexed the newest
		// blocks yet cannot leave a stale holder; replaying a block is harmless.
		const recent = await source.recentBlocks(3, hasNode ? height : undefined);
		const tip = recent.reduce<{ id: string; height: number } | null>((oldest, item) => (!oldest || item.height < oldest.height ? item : oldest), null);
		if (!tip?.id) throw new Error('Could not read the newest blocks.');
		const next = new Map<string, Box | null>();
		await mapLimit([...tokenIds], 8, async (tokenId) => next.set(tokenId, await holderOf(tokenId, holders.get(tokenId))));
		holders = next;
		scanned = { height: tip.height, id: tip.id };
		lastFullAt = now();
	}

	let snapshot: Snapshot | null = null;
	let tipHeight = 0;
	let lastError = '';
	let refreshing: Promise<Snapshot> | null = null;

	/**
	 * `height` is the chain tip (the node's when there is one). The records come
	 * from the box index, so with a node the snapshot is dated by the last block
	 * read from the index, and maxLagBlocks bounds how far that trails the tip.
	 */
	async function refreshAt(height: number): Promise<Snapshot> {
		let indexed: number | null = null;
		if (hasNode) {
			indexed = await source.indexedHeight();
			if (indexed < height - maxIndexLag) throw new Error(`The box index is ${height - indexed} blocks behind the node.`);
			tipHeight = Math.max(tipHeight, height);
			// Nothing new indexed yet: keep the snapshot and its height.
			if (snapshot && scanned && indexed <= scanned.height && now() - snapshot.refreshedAt < refreshMs) return snapshot;
		}
		const target = indexed ?? height;
		const directory = await config.directory();
		const tokenIds = new Set([...directory.names.values()].map((entry) => entry.tokenId));
		const followed = now() - lastFullAt < fullRefreshMs && (await followBlocks(target));
		if (!followed) {
			await fullRead(tokenIds, target);
			// A full read notes a block two back; with a node, catch up to the index's newest.
			if (hasNode) await followBlocks(target);
		} else {
			// Newly issued names: read their NFT once; from then on blocks keep it current.
			const fresh = [...tokenIds].filter((tokenId) => !holders.has(tokenId));
			await mapLimit(fresh, 8, async (tokenId) => holders.set(tokenId, await holderOf(tokenId)));
			for (const tokenId of [...holders.keys()]) if (!tokenIds.has(tokenId)) holders.delete(tokenId);
		}

		const names = new Map<string, Entry>();
		const listed: Entry[] = [];
		for (const [name, { tokenId }] of directory.names) {
			const entry = readRecord(config, name, tokenId, holders.get(tokenId) ?? null);
			if (entry.holder === 'record' && !entry.damaged && !entry.unreadable) listed.push(entry);
			names.set(name, entry);
		}
		listed.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
		const byAddress = new Map<string, Set<string>>();
		const index = (address: string | undefined, name: string) => {
			if (!address) return;
			const list = byAddress.get(address) ?? new Set<string>();
			list.add(name);
			byAddress.set(address, list);
		};
		for (const [name, entry] of names) {
			index(entry.address, name);
			index(entry.controller, name);
		}
		snapshot = {
			height: hasNode ? scanned!.height : Math.max(height, scanned!.height),
			refreshedAt: now(),
			names,
			sorted: [...names.keys()].sort(),
			listed,
			byAddress,
			registries: { [REGISTRY]: { registryNftId: config.registryNftId, registrarBoxId: directory.registrarBoxId, names: directory.names.size } },
			proof: directory.lookupProof ? { registrarBoxId: directory.registrarBoxId, lookupProof: directory.lookupProof } : null,
			proofs: new Map()
		};
		tipHeight = Math.max(tipHeight, height, snapshot.height);
		lastError = '';
		return snapshot;
	}

	/** Re-reads the registry at the current chain height. Concurrent calls share one refresh. */
	function refresh(height?: number) {
		refreshing ??= (async () => {
			try {
				return await refreshAt(height ?? (await chainHeight()));
			} catch (error) {
				lastError = String((error as Error)?.message ?? error);
				throw error;
			} finally {
				refreshing = null;
			}
		})();
		return refreshing;
	}

	/** Checks the chain height and refreshes on a new block (or after refreshMs). Never throws. */
	async function poll() {
		try {
			const height = await chainHeight();
			// Heights only move forward; a source that answers lower is behind.
			tipHeight = Math.max(tipHeight, height);
			if (!snapshot || tipHeight > snapshot.height || now() - snapshot.refreshedAt >= refreshMs) await refresh(tipHeight);
			return true;
		} catch (error) {
			lastError = String((error as Error)?.message ?? error);
			return false;
		}
	}

	/** The snapshot to answer from; throws IndexUnavailable when it is missing or too old for these bounds. */
	function current(bounds: Freshness) {
		if (!snapshot) throw new IndexUnavailable('The name index is not ready yet.');
		if (now() - snapshot.refreshedAt > bounds.maxStaleMs) throw new IndexUnavailable('The name index is out of date: the chain could not be read.');
		if (tipHeight - snapshot.height > bounds.maxLagBlocks) throw new IndexUnavailable('The name index is behind the chain.');
		return snapshot;
	}
	// Expiry is checked at the newest height seen, never below the snapshot's.
	const heightOf = (view: Snapshot) => Math.max(view.height, tipHeight);

	/**
	 * The registrar's lookup proof for a name (present or absent), when proofs are
	 * on. Proofs of issued names are kept for the snapshot; others are built each time.
	 */
	function lookupProofOf(view: Snapshot, name: string) {
		if (!view.proof) return null;
		if (!view.names.has(name)) return view.proof.lookupProof(name);
		if (!view.proofs.has(name)) view.proofs.set(name, view.proof.lookupProof(name));
		return view.proofs.get(name) ?? null;
	}

	function proofOf(view: Snapshot, name: string, withProof: boolean) {
		const proof = withProof ? lookupProofOf(view, name) : null;
		return proof ? { registry: REGISTRY, registrarBoxId: view.proof!.registrarBoxId, proof } : {};
	}

	/** `withProof: false` for answers that drop the proof anyway (reverse, web records, ENRS). */
	function resolveIn(view: Snapshot, name: string, withProof = true) {
		if (!validV6Name(name)) return { name, found: false as const, status: 'invalid_name', error: 'Use a name such as alice.erg: lowercase letters, digits, emoji and inner hyphens, ending in .erg or .ergo.' };
		// Every name answers to one web address. A name that is another name's
		// address form (xn--...) or has none is never resolved, even if it is on chain.
		if (!webName(name)) return { name, found: false as const, status: 'invalid_name', error: NO_WEB_FORM };
		const entry = view.names.get(name);
		// A wallet can check every answer against the registrar itself: the proof's value
		// is the name's tokenId, or none when the registrar never issued the name.
		if (!entry) return { name, found: false as const, status: 'not_registered', error: 'This name is not registered.', ...proofOf(view, name, withProof) };
		const problem = problemOf(entry, heightOf(view), maxExpiryAhead);
		if (problem) {
			// The wallet reads the record box (when one holds the NFT) to see why for itself.
			return { name, found: false as const, ...problem, registry: REGISTRY, ...proofOf(view, name, withProof), tokenId: entry.tokenId, ...(entry.recordBoxId ? { recordBoxId: entry.recordBoxId } : {}) };
		}
		const proof = withProof ? lookupProofOf(view, name) : null;
		return {
			name,
			found: true as const,
			address: entry.address,
			controller: entry.controller,
			expiryHeight: entry.expiryHeight,
			tokenId: entry.tokenId,
			recordBoxId: entry.recordBoxId,
			registry: entry.registry,
			registryNftId: entry.registryNftId,
			...(proof ? { registrarBoxId: view.proof!.registrarBoxId, proof } : {}),
			height: view.height
		};
	}

	/** Mirrors Registrar V6's release rule. */
	function availability(view: Snapshot, name: string) {
		if (!validV6Name(name)) return { name, available: false, reason: 'Labels are 1 to 63 characters: lowercase letters, digits, emoji and inner hyphens.' };
		const problem = webName(name) ? null : NO_WEB_FORM;
		const entry = view.names.get(name);
		if (!entry) return problem ? { name, available: false, reason: problem } : { name, available: true };
		if (entry.holder === 'none' || entry.damaged) return { name, available: false, reason: 'Registered; its record cannot be released.' };
		const height = heightOf(view);
		const releaseHeight = entry.holder !== 'record' || entry.expiryHeight! > entry.creationHeight! + maxExpiryAhead ? 0 : entry.expiryHeight! + config.releaseGrace;
		// The registrar checks HEIGHT >= releaseHeight in the block that includes the registration.
		if (height + 1 >= releaseHeight) return problem ? { name, available: false, reason: problem } : { name, available: true, released: true };
		return { name, available: false, reason: 'Registered.', releaseHeight };
	}

	/** Lookups that fail (IndexUnavailable) once the snapshot is older than these bounds. */
	function view(bounds: Partial<Freshness> = {}) {
		const limits: Freshness = { ...defaults, ...bounds };
		const fresh = () => current(limits);
		return {
			health() {
				const base = { tipHeight, lastError: lastError || undefined };
				try {
					const snapshot = fresh();
					return { status: 'ok', height: snapshot.height, ...base, ageSeconds: Math.round((now() - snapshot.refreshedAt) / 1000), names: snapshot.names.size, registries: snapshot.registries };
				} catch (error) {
					return { status: snapshot ? 'stale' : 'starting', error: (error as Error).message, height: snapshot?.height, ...base };
				}
			},

			/** `proof: false` leaves out the lookup proof (cheaper when the caller drops it). */
			resolve(name: unknown, options: { proof?: boolean } = {}) {
				return resolveIn(fresh(), normalize(name), options.proof ?? true);
			},

			/**
			 * Resolves up to MAX_BATCH names from one snapshot. Each lookup proof costs
			 * CPU, so it yields to the event loop between names: DNS queries and other
			 * requests are answered in between.
			 */
			async resolveMany(names: unknown[]) {
				const snapshot = fresh();
				const unique = [...new Set(names.map(normalize).filter(Boolean))];
				if (!unique.length) throw badRequest('Pass one or more names, separated by commas.');
				if (unique.length > MAX_BATCH) throw badRequest(`At most ${MAX_BATCH} names per request.`);
				const results = [];
				for (const name of unique) {
					if (results.length) await new Promise<void>((resume) => setImmediate(resume));
					results.push(resolveIn(snapshot, name));
				}
				return { height: snapshot.height, results };
			},

			reverse(address: unknown) {
				const value = String(address ?? '').trim();
				if (!validMainnetAddress(value)) throw badRequest('Pass a mainnet Ergo address.');
				const snapshot = fresh();
				const names = [];
				for (const name of [...(snapshot.byAddress.get(value) ?? [])].sort()) {
					const resolved = resolveIn(snapshot, name, false);
					if (!resolved.found) continue;
					names.push({ name, resolvesHere: resolved.address === value, controlledHere: resolved.controller === value, expiryHeight: resolved.expiryHeight, tokenId: resolved.tokenId, recordBoxId: resolved.recordBoxId, registry: resolved.registry });
				}
				// The contracts have no primary-name record. The API's rule: a name the
				// address both controls and resolves to (so nobody can attach a name to
				// someone else's address), shortest first, then alphabetical.
				const primary = names.filter((item) => item.resolvesHere && item.controlledHere).sort((a, b) => a.name.length - b.name.length || (a.name < b.name ? -1 : 1))[0];
				return { address: value, height: snapshot.height, primaryName: primary?.name ?? null, names: names.slice(0, MAX_REVERSE_NAMES), truncated: names.length > MAX_REVERSE_NAMES };
			},

			search(query: unknown, limit: unknown) {
				const q = normalize(query);
				if (!/^(?:[a-z0-9]|[\u{1F000}-\u{1FFFF}])(?:[a-z0-9.-]|[\u{1F000}-\u{1FFFF}]){0,69}$/u.test(q)) throw badRequest('Search with the start of a name: lowercase letters, digits, emoji, hyphens and dots.');
				const size = count(limit, DEFAULT_SEARCH_LIMIT);
				if (!Number.isInteger(size) || size < 1 || size > MAX_SEARCH_LIMIT) throw badRequest(`limit must be 1 to ${MAX_SEARCH_LIMIT}.`);
				const snapshot = fresh();
				const height = heightOf(snapshot);
				// Binary search for the first name >= q in the sorted list.
				let low = 0;
				let high = snapshot.sorted.length;
				while (low < high) {
					const middle = (low + high) >> 1;
					if (snapshot.sorted[middle] < q) low = middle + 1;
					else high = middle;
				}
				const matches = [];
				let truncated = false;
				for (let index = low; index < snapshot.sorted.length && snapshot.sorted[index].startsWith(q); index += 1) {
					if (matches.length === size) {
						truncated = true;
						break;
					}
					const entry = snapshot.names.get(snapshot.sorted[index])!;
					const problem = webName(entry.name) ? problemOf(entry, height, maxExpiryAhead) : { status: 'invalid_name' };
					matches.push({ name: entry.name, registry: entry.registry, status: problem?.status ?? 'active', expiryHeight: entry.expiryHeight ?? null, ...(problem ? {} : { address: entry.address }) });
				}
				const candidates = q.includes('.') ? (validV6Name(q) ? [q] : []) : [`${q}.erg`, `${q}.ergo`];
				return { query: q, height: snapshot.height, registry: REGISTRY, availability: candidates.map((name) => availability(snapshot, name)), matches, truncated };
			},

			/**
			 * Every active name with its web records: the nameserver's view.
			 * Cached per snapshot and height, since a nameserver asks on every query.
			 */
			activeNames(): Map<string, WebRecord[]> {
				const snapshot = fresh();
				const height = heightOf(snapshot);
				if (snapshot.active?.height === height) return snapshot.active.names;
				const active = new Map<string, WebRecord[]>();
				for (const [name, entry] of snapshot.names) {
					if (!problemOf(entry, height, maxExpiryAhead)) active.set(name, entry.webRecords ?? []);
				}
				snapshot.active = { height, names: active };
				return active;
			},

			/**
			 * Every readable name record (active, expired or not valid), sorted by
			 * name, a page at a time. `controller` keeps the names one address
			 * controls. Pages are cut from one snapshot: when `height` changes
			 * between pages, start again from offset 0.
			 */
			list(offset: unknown, limit: unknown, controller: unknown) {
				const start = count(offset, 0);
				if (!Number.isSafeInteger(start) || start < 0) throw badRequest('offset must be 0 or more.');
				const size = count(limit, DEFAULT_LIST_LIMIT);
				if (!Number.isInteger(size) || size < 1 || size > MAX_LIST_LIMIT) throw badRequest(`limit must be 1 to ${MAX_LIST_LIMIT}.`);
				const owner = controller === undefined || controller === null || controller === '' ? null : String(controller).trim();
				if (owner !== null && !validMainnetAddress(owner)) throw badRequest('Pass a mainnet Ergo address as controller.');
				const snapshot = fresh();
				const height = heightOf(snapshot);
				const all = owner === null ? snapshot.listed : snapshot.listed.filter((entry) => entry.controller === owner);
				const names = all.slice(start, start + size).map((entry) => {
					const problem = problemOf(entry, height, maxExpiryAhead);
					return {
						name: entry.name,
						registry: entry.registry,
						status: problem?.status ?? 'active',
						address: entry.address,
						controller: entry.controller,
						expiryHeight: entry.expiryHeight,
						creationHeight: entry.creationHeight,
						tokenId: entry.tokenId,
						recordBoxId: entry.recordBoxId,
						listingPrice: entry.listingPrice,
						listingFee: entry.listingFee,
						webRecords: entry.webRecords ?? []
					};
				});
				return { height: snapshot.height, total: all.length, offset: start, names };
			},

			webRecords(name: unknown) {
				const snapshot = fresh();
				const resolved = resolveIn(snapshot, normalize(name), false);
				if (!resolved.found) return resolved;
				return { name: resolved.name, found: true as const, registry: resolved.registry, recordBoxId: resolved.recordBoxId, height: snapshot.height, records: snapshot.names.get(resolved.name)!.webRecords ?? [] };
			}
		};
	}

	return {
		refresh,
		poll,

		/** Starts polling every `pollMs`; returns a stop function. */
		start(pollMs = 10_000) {
			void poll();
			const timer = setInterval(poll, pollMs);
			timer.unref?.();
			return () => clearInterval(timer);
		},

		/** The last refresh error, or '' after a refresh that worked. */
		lastError: () => lastError,

		view,
		...view()
	};
}

export type NameIndex = ReturnType<typeof createNameIndex>;
export type NameView = ReturnType<NameIndex['view']>;
