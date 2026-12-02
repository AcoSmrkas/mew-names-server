/**
 * One chain sync for every service in a process: the V6 directory (with its
 * cache file) and the name index built on it. The nameserver, the resolver
 * API, or another program's own routes read from the same sync through
 * `index.view(...)`, each with its own staleness bounds.
 *
 * No side effects on import: nothing runs until `start()`.
 */
import { mkdir, readFile, rename, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { MAINNET_REGISTRY_NFT_ID, MAX_EXPIRY_AHEAD, RECORD_TREE, REGISTRAR_TREE, RELEASE_GRACE_BLOCKS } from '../config';
import { createV6Directory, directoryOf, emptyState, lookupProver, type DirectoryState, type RegistryTree } from './directory';
import { createNameIndex, type IndexConfig } from './nameIndex';
import type { ChainSource } from './source';

export type NameSyncOptions = {
	source: ChainSource;
	/** Directory cache file; safe to delete, it is rebuilt from chain. Unset: kept in memory only. */
	stateFile?: string;
	/** Defaults to the mainnet V6 registry. Must be the NFT that `registrarTree` names. */
	registryNftId?: string;
	registrarTree?: string;
	recordTree?: string;
	/** Answers carry a lookup proof against the registrar box (default true). */
	lookupProofs?: boolean;
	/** For the few lines worth logging (a cache that cannot be read or saved). Default console.log. */
	log?: (line: string) => void;
} & Partial<Pick<IndexConfig, 'maxStaleMs' | 'maxLagBlocks' | 'refreshMs' | 'fullRefreshMs' | 'maxScanBlocks' | 'maxIndexLagBlocks' | 'now'>>;

/** Loads and saves directory state as JSON, written atomically (temp file, then rename). */
export function fileStore(file: string) {
	return {
		async load(): Promise<DirectoryState> {
			try {
				return JSON.parse(await readFile(file, 'utf8'));
			} catch (error) {
				// A missing or unreadable cache is rebuilt from chain.
				if ((error as NodeJS.ErrnoException).code === 'ENOENT' || error instanceof SyntaxError) return emptyState();
				throw error;
			}
		},
		async save(state: DirectoryState) {
			await mkdir(path.dirname(file), { recursive: true });
			const next = `${file}.next`;
			await writeFile(next, `${JSON.stringify(state)}\n`);
			await rename(next, file);
		}
	};
}

function memoryStore() {
	let saved = emptyState();
	return { load: async () => saved, save: async (state: DirectoryState) => void (saved = state) };
}

export function createNameSync(options: NameSyncOptions) {
	const registryNftId = (options.registryNftId ?? MAINNET_REGISTRY_NFT_ID).toLowerCase();
	if (!/^[0-9a-f]{64}$/.test(registryNftId)) throw new Error('The registry NFT id must be 64 hex characters.');
	const recordTree = options.recordTree ?? RECORD_TREE;
	const directory = createV6Directory({
		source: options.source,
		registryNftId,
		registrarTree: options.registrarTree ?? REGISTRAR_TREE,
		recordTree,
		...(options.stateFile ? fileStore(options.stateFile) : memoryStore()),
		log: options.log
	});
	const proofs = options.lookupProofs ?? true;
	let last: { state: DirectoryState; names: Map<string, { tokenId: string }> } | null = null;
	let prover: { tree: RegistryTree; lookupProof: (name: string) => string | null } | null = null;

	const index = createNameIndex({
		source: options.source,
		registryNftId,
		recordTree,
		releaseGrace: RELEASE_GRACE_BLOCKS,
		maxExpiryAhead: MAX_EXPIRY_AHEAD,
		maxStaleMs: options.maxStaleMs,
		maxLagBlocks: options.maxLagBlocks,
		refreshMs: options.refreshMs,
		fullRefreshMs: options.fullRefreshMs,
		maxScanBlocks: options.maxScanBlocks,
		maxIndexLagBlocks: options.maxIndexLagBlocks,
		now: options.now,
		async directory() {
			const { state, tip, tree } = await directory.sync();
			// Built again only when the directory changed.
			if (last?.state !== state) last = { state, names: new Map([...directoryOf(state)].map(([name, operation]) => [name, { tokenId: operation.value }])) };
			if (proofs && prover?.tree !== tree) prover = { tree, lookupProof: lookupProver(tree) };
			// sync() checked this tree against the tip box's R5, so proofs are against that box.
			return { registrarBoxId: tip.boxId, names: last.names, ...(proofs ? { lookupProof: prover!.lookupProof } : {}) };
		}
	});

	let stop: (() => void) | null = null;
	return {
		registryNftId,
		directory,
		index,
		/** Starts polling the chain every `pollMs` (default 10 s). Calling it again does nothing. */
		start(pollMs = 10_000) {
			stop ??= index.start(pollMs);
		},
		stop() {
			stop?.();
			stop = null;
		}
	};
}

export type NameSync = ReturnType<typeof createNameSync>;
