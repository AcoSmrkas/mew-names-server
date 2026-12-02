/** Shared test fixtures: example keys, record boxes and a fake explorer + node. */
import { ErgoAddress, Network } from '@fleet-sdk/core';
import { SByte, SColl, SLong, SPair } from '@fleet-sdk/serializer';
import { MAX_EXPIRY_AHEAD, RECORD_TREE, RELEASE_GRACE_BLOCKS } from '../src/config';
import { createChainSource } from '../src/chain/source';
import { createNameIndex, type Directory } from '../src/chain/nameIndex';

export const HEIGHT = 1_650_000;
export const REGISTRY = '5e'.repeat(32);
export const id = (n: number) => n.toString(16).padStart(64, '0');
export const text = (value: string) => SColl(SByte, Array.from(new TextEncoder().encode(value))).toHex();
export const ok = (body: unknown) => ({ ok: true, status: 200, json: async () => body });
export const missing = (status = 404) => ({ ok: false, status, json: async () => ({}) });

/** Example parties: the secp256k1 keys for secrets 1, 2 and 3 (public test values). */
const KEYS = {
	alice: '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798',
	bob: '02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5',
	carol: '02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9'
};
export type Party = keyof typeof KEYS;
export const keyOf = (party: Party) => `08cd${KEYS[party]}`;
export const addressOf = (party: Party) => ErgoAddress.fromPublicKey(Buffer.from(KEYS[party], 'hex'), Network.Mainnet).toString();

export type RecordSpec = { name: string; tokenId: string; controller?: Party; target?: Party; expiry?: number; creationHeight?: number; tree?: string; web?: Uint8Array; boxId?: string; listing?: [bigint, bigint] };
let boxCounter = 1_000;
/** A Name Record V3 box (or a box at another tree with the same registers). */
export function recordBox(spec: RecordSpec) {
	const registers: Record<string, { serializedValue: string }> = {
		R4: { serializedValue: keyOf(spec.controller ?? 'alice') },
		R5: { serializedValue: keyOf(spec.target ?? spec.controller ?? 'alice') },
		R6: { serializedValue: SLong(BigInt(spec.expiry ?? HEIGHT + 10_000)).toHex() },
		R7: { serializedValue: text(spec.name) },
		R8: { serializedValue: SPair(SLong(spec.listing?.[0] ?? 0n), SLong(spec.listing?.[1] ?? 0n)).toHex() },
		R9: { serializedValue: SColl(SByte, Array.from(spec.web ?? new Uint8Array())).toHex() }
	};
	return { boxId: spec.boxId ?? id(boxCounter++), transactionId: id(boxCounter++), ergoTree: spec.tree ?? RECORD_TREE, creationHeight: spec.creationHeight ?? HEIGHT - 100, assets: [{ tokenId: spec.tokenId, amount: 1 }], additionalRegisters: registers };
}
export type TestBox = ReturnType<typeof recordBox>;

/** A fake explorer and node: unspent boxes by token, recent blocks with their transactions, /info and /utxo/byId. */
export function fakeChain(options: { boxes: TestBox[] }) {
	const blocks: { id: string; height: number; parentId: string; transactions: any[] }[] = [];
	for (let height = HEIGHT - 5; height <= HEIGHT; height += 1) blocks.push({ id: `block-${height}`, height, parentId: `block-${height - 1}`, transactions: [] });
	const state = { boxes: options.boxes, fail: false, failRecords: false, calls: 0, paths: [] as string[], nodeHeight: null as number | null, utxo: null as string[] | null, get height() { return blocks.at(-1)!.height; } };
	/** Adds a block; each transaction spends `inputs` (box ids) and creates `outputs` (boxes). */
	const mine = (transactions: { inputs: string[]; outputs: TestBox[] }[] = []) => {
		const parent = blocks.at(-1)!;
		const height = parent.height + 1;
		blocks.push({
			id: `block-${height}`, height, parentId: parent.id,
			transactions: transactions.map((tx, n) => ({
				id: id(9_000 + height * 10 + n),
				inputs: tx.inputs.map((boxId) => ({ id: boxId })),
				outputs: tx.outputs.map(({ boxId, transactionId, ...box }) => ({ ...box, id: boxId, txId: transactionId }))
			}))
		});
		for (const tx of transactions) state.boxes = state.boxes.filter((box) => !tx.inputs.includes(box.boxId)).concat(tx.outputs);
	};
	/** Replaces the newest block with another one at the same height (a reorganisation), optionally without its transactions. */
	const reorg = (keepTransactions = true) => {
		const top = blocks.pop()!;
		blocks.push({ ...top, id: `${top.id}-fork`, transactions: keepTransactions ? top.transactions : [] });
	};
	const fetchImpl = async (url: string) => {
		state.calls += 1;
		// The node (when configured) gives the chain height.
		if (url === 'node/info') return state.fail ? missing(503) : ok({ fullHeight: state.nodeHeight ?? state.height });
		// The node's UTXO set: the boxes the explorer lists unless a test sets it apart.
		const utxo = url.match(/^node\/utxo\/byId\/([0-9a-f]{64})$/)?.[1];
		if (utxo) {
			const live = state.utxo ? state.utxo.includes(utxo) : state.boxes.some((box) => box.boxId === utxo);
			return live ? ok({ boxId: utxo }) : missing();
		}
		const path = url.slice('explorer'.length);
		state.paths.push(path);
		if (state.fail) return missing(503);
		if (path === '/info') return ok({ height: state.height });
		if (state.failRecords) return missing(500);
		const list = path.match(/^\/blocks\?offset=0&limit=(\d+)$/);
		if (list) return ok({ items: blocks.slice(-Number(list[1])).reverse().map(({ id: blockId, height }) => ({ id: blockId, height })) });
		const block = blocks.find((item) => path === `/blocks/${item.id}`);
		if (block) return ok({ block: { header: { id: block.id, height: block.height, parentId: block.parentId }, blockTransactions: block.transactions } });
		const token = path.match(/^\/boxes\/unspent\/byTokenId\/([0-9a-f]{64})/)?.[1];
		if (token) return ok({ items: state.boxes.filter((box) => box.assets?.some((asset) => asset.tokenId === token)) });
		return missing();
	};
	return { state, fetchImpl, mine, reorg, blocks };
}

export type Names = Record<string, { tokenId: string }>;
/** A name index over a fake explorer (and node), with a fixed directory. */
export function setup(options: { names: Names; boxes: TestBox[]; now?: () => number; node?: boolean; lookupProof?: (name: string) => string | null }) {
	const fake = fakeChain({ boxes: options.boxes });
	const source = createChainSource({ explorer: 'explorer', ...(options.node ? { node: 'node' } : {}), fetchImpl: fake.fetchImpl });
	const index = createNameIndex({
		source,
		registryNftId: REGISTRY,
		recordTree: RECORD_TREE,
		releaseGrace: RELEASE_GRACE_BLOCKS,
		maxExpiryAhead: MAX_EXPIRY_AHEAD,
		now: options.now,
		directory: async (): Promise<Directory> => ({
			registrarBoxId: id(6),
			names: new Map(Object.entries(options.names)),
			...(options.lookupProof ? { lookupProof: options.lookupProof } : {})
		})
	});
	return { index, fake, source };
}
