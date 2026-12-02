/** A Registrar V6 history with real AVL digests, for directory tests. */
import { BatchAVLProver } from '@ergots/avltree';
import { nameKey, treeConstant } from '../src/chain/directory';
import { RECORD_TREE, REGISTRAR_TREE } from '../src/config';
import { id, text } from './fixtures';

export const REGISTRY_NFT = '74'.repeat(32);
const toBytes = (hex: string) => Uint8Array.from(Buffer.from(hex, 'hex'));

export type Step = { name: string; nft: string } | { refresh: true };

/**
 * Explorer-shaped transactions: genesis, then each step (a registration, or a
 * refresh that recreates the registrar with the same tree). A name registered
 * twice is an Update (a released name registered again). Ids follow the step
 * number, so two histories share the boxes of the steps they share; from step
 * `forkAt` on, ids are new (a chain that forked there).
 */
export function registrarHistory(steps: Step[], options: { corruptAt?: number; forkAt?: number } = {}) {
	const prover = new BatchAVLProver(32, 32);
	const registry = [{ tokenId: REGISTRY_NFT, amount: 1 }];
	const registrar = (boxId: string, transactionId: string, digest: string) => ({ boxId, transactionId, ergoTree: REGISTRAR_TREE, creationHeight: 1_900_000, assets: registry, additionalRegisters: { R5: { serializedValue: digest } } });
	const genesis = registrar(id(1), id(100), treeConstant(prover.digest()));
	const transactions: Record<string, any> = { [id(100)]: { id: id(100), inputs: [{ boxId: id(99) }], outputs: [genesis] } };
	let previous = genesis;
	const known = new Set<string>();
	steps.forEach((step, n) => {
		const fork = options.forkAt !== undefined && n >= options.forkAt ? 1_000_000 : 0;
		const transactionId = id(fork + 101 + n);
		const boxId = id(fork + 2 + n);
		const input = { boxId: previous.boxId, outputTransactionId: previous.transactionId, assets: registry, additionalRegisters: previous.additionalRegisters };
		if ('refresh' in step) {
			const created = registrar(boxId, transactionId, previous.additionalRegisters.R5.serializedValue);
			transactions[transactionId] = { id: transactionId, inputs: [input, { boxId: id(98) }], outputs: [created] };
			previous = created;
			return;
		}
		prover.performOneOperation({ tag: known.has(step.name) ? 'Update' : 'Insert', key: toBytes(nameKey(step.name)), value: toBytes(step.nft) });
		known.add(step.name);
		const digest = options.corruptAt === n ? treeConstant(new Uint8Array(33)) : treeConstant(prover.digest());
		const created = registrar(boxId, transactionId, digest);
		transactions[transactionId] = {
			id: transactionId,
			inputs: [{ boxId: step.nft }, input],
			outputs: [created, { boxId: id(fork + 500_000 + n), ergoTree: RECORD_TREE, assets: [{ tokenId: step.nft, amount: 1 }], additionalRegisters: { R7: { serializedValue: text(step.name) } } }]
		};
		previous = created;
	});
	return { transactions, tip: previous, digest: () => prover.digest() };
}
