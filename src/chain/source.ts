/**
 * Where the server reads the chain. Two kinds of source give the same data:
 *
 * - **Own node** (`node` only): an Ergo node run with `extraIndex = true`.
 *   Boxes by token, transactions and blocks come from its index, the chain
 *   height and spent checks from the node itself.
 * - **Node + explorer** (`node` and `explorer`): an explorer-v1-compatible API
 *   for boxes by token, transactions and blocks; the node for the chain height
 *   and spent checks.
 *
 * In both, a box counts as unspent only while the node's UTXO set holds it:
 * an index can list a box for a while after it was spent.
 *
 * Without a node (`explorer` only) the height comes from the explorer and
 * nothing is checked against a UTXO set. The server never runs that way; it
 * is kept for tests and for callers that have no node.
 */

export type Register = string | { serializedValue?: string };
export type Asset = { tokenId: string; amount?: number | string };
export type Box = {
	boxId: string;
	transactionId?: string;
	ergoTree: string;
	creationHeight: number | string;
	assets?: Asset[];
	additionalRegisters?: Record<string, Register>;
};
/** An input with the box it spends; `outputTransactionId` is the transaction that created that box. */
export type ChainInput = Partial<Box> & { boxId: string; outputTransactionId?: string };
export type ChainTransaction = { id?: string; inputs: ChainInput[]; outputs: Box[] };
/** A block as the index reads it: inputs carry at least `boxId` (or `id`), outputs their box (`boxId` or `id`). */
export type ChainBlock = { header: { id: string; parentId: string }; blockTransactions: { inputs?: { boxId?: string; id?: string }[]; outputs?: Record<string, unknown>[] }[] };
export type BlockRef = { id: string; height: number };

export interface ChainSource {
	/** `node`: one node with extraIndex. `explorer`: an explorer API, with or without a node. */
	readonly mode: 'node' | 'explorer';
	/** True when a node gives the chain height and checks spent boxes. */
	readonly hasNode: boolean;
	/** The newest block the box index has read: the explorer's height, or the node's indexed height. */
	indexedHeight(): Promise<number>;
	/** The node's full height (only with a node). */
	nodeHeight(): Promise<number>;
	/** Whether the node's UTXO set (confirmed blocks) holds the box (only with a node). */
	isUnspent(boxId: string): Promise<boolean>;
	/** Up to 10 boxes the index lists as unspent holders of a token. */
	unspentByTokenId(tokenId: string): Promise<Box[]>;
	/** The newest `count` blocks the index has, newest first. `top` caps the height (node sources). */
	recentBlocks(count: number, top?: number): Promise<BlockRef[]>;
	/** A block with its transactions, or null when the source cannot give it. */
	block(id: string): Promise<ChainBlock | null>;
	/** A transaction with full input boxes. */
	transaction(id: string): Promise<ChainTransaction>;
}

type FetchLike = (url: string, init?: { signal?: AbortSignal }) => Promise<{ ok: boolean; status: number; json(): Promise<any> }>;

export type ChainSourceOptions = {
	/** Node REST API base URL, e.g. http://127.0.0.1:9053. */
	node?: string;
	/** Explorer-v1-compatible API base URL, e.g. https://api.ergoplatform.com/api/v1. Unset: the node's own index. */
	explorer?: string;
	/** Per request, body included (default 20 s). Without it a connection that never answers stalls the sync for good. */
	timeoutMs?: number;
	fetchImpl?: FetchLike;
};

const base = (url: string) => url.replace(/\/+$/, '');
const shortPath = (path: string) => path.split('?')[0].slice(0, 60);

/** A node without extraIndex answers every /blockchain path with HTTP 500 and this text. */
const NO_EXTRA_INDEX = /extra indexing is not enabled/i;
const NO_INDEX_HINT = 'This node has no box index: run it with extraIndex = true, or also set an explorer API.';
const errorText = async (response: { json(): Promise<any> }) => {
	try {
		return JSON.stringify(await response.json());
	} catch {
		return '';
	}
};

function heightFrom(value: unknown) {
	const height = Number(value);
	if (!Number.isSafeInteger(height) || height <= 0) throw new Error('Could not read the current network height.');
	return height;
}

export function createChainSource(options: ChainSourceOptions): ChainSource {
	const fetchImpl: FetchLike = options.fetchImpl ?? (fetch as unknown as FetchLike);
	const timeoutMs = options.timeoutMs ?? 20_000;
	const node = options.node ? base(options.node) : null;
	const explorer = options.explorer ? base(options.explorer) : null;
	if (!node && !explorer) throw new Error('Set a node URL, an explorer URL, or both.');

	async function request(kind: 'Explorer' | 'Node', root: string, path: string, allow404 = false) {
		const response = await fetchImpl(`${root}${path}`, { signal: AbortSignal.timeout(timeoutMs) });
		if (allow404 && response.status === 404) return null;
		if (!response.ok) {
			if (kind === 'Node' && path.startsWith('/blockchain/') && response.status === 500 && NO_EXTRA_INDEX.test(await errorText(response))) throw new Error(NO_INDEX_HINT);
			throw new Error(`${kind} request failed (${response.status}) for ${shortPath(path)}.`);
		}
		return response.json();
	}
	const fromNode = (path: string, allow404 = false) => request('Node', node!, path, allow404);
	const fromExplorer = (path: string) => request('Explorer', explorer!, path);

	const nodeParts = {
		async nodeHeight() {
			return heightFrom((await fromNode('/info')).fullHeight);
		},
		async isUnspent(boxId: string) {
			const box = await fromNode(`/utxo/byId/${boxId}`, true);
			return box?.boxId === boxId;
		}
	};
	const noNode = {
		async nodeHeight(): Promise<number> {
			throw new Error('No node is configured.');
		},
		async isUnspent(): Promise<boolean> {
			throw new Error('No node is configured.');
		}
	};

	if (explorer) {
		return {
			mode: 'explorer',
			hasNode: Boolean(node),
			...(node ? nodeParts : noNode),
			async indexedHeight() {
				const info = await fromExplorer('/info');
				return heightFrom(info.height ?? info.fullHeight);
			},
			async unspentByTokenId(tokenId) {
				return (await fromExplorer(`/boxes/unspent/byTokenId/${tokenId}?offset=0&limit=10`)).items ?? [];
			},
			async recentBlocks(count) {
				const items = (await fromExplorer(`/blocks?offset=0&limit=${count}`)).items ?? [];
				return items.map((item: { id: string; height: number | string }) => ({ id: item.id, height: Number(item.height) }));
			},
			async block(id) {
				const block = (await fromExplorer(`/blocks/${id}`)).block;
				return block ?? null;
			},
			async transaction(id) {
				return fromExplorer(`/transactions/${id}`);
			}
		};
	}

	// One node with extraIndex: the same data from its /blockchain index.
	const indexedHeight = async () => {
		// Older nodes have no such path at all.
		const answer = await fromNode('/blockchain/indexedHeight', true);
		if (answer === null) throw new Error(NO_INDEX_HINT);
		return heightFrom(answer.indexedHeight);
	};
	return {
		mode: 'node',
		hasNode: true,
		...nodeParts,
		indexedHeight,
		async unspentByTokenId(tokenId) {
			const boxes = await fromNode(`/blockchain/box/unspent/byTokenId/${tokenId}?offset=0&limit=10`);
			return Array.isArray(boxes) ? boxes : [];
		},
		async recentBlocks(count, top) {
			// Blocks past the indexed height are not in the box index yet: never read beyond it.
			const upTo = top ?? (await indexedHeight());
			const from = Math.max(0, upTo - count);
			const headers = await fromNode(`/blocks/chainSlice?fromHeight=${from}&toHeight=${upTo}`);
			return (Array.isArray(headers) ? headers : [])
				.map((header: { id: string; height: number | string }) => ({ id: header.id, height: Number(header.height) }))
				.filter((item: BlockRef) => item.height > upTo - count && item.height <= upTo)
				.sort((a: BlockRef, b: BlockRef) => b.height - a.height);
		},
		async block(id) {
			const block = await fromNode(`/blocks/${id}`, true);
			if (!block?.header) return null;
			return { header: block.header, blockTransactions: block.blockTransactions?.transactions ?? [] };
		},
		async transaction(id) {
			const transaction = await fromNode(`/blockchain/transaction/byId/${id}`);
			// The node names the transaction that created an input box `transactionId`; explorers say `outputTransactionId`.
			return { ...transaction, inputs: (transaction.inputs ?? []).map((input: ChainInput & { transactionId?: string }) => ({ ...input, outputTransactionId: input.outputTransactionId ?? input.transactionId })) };
		}
	};
}
