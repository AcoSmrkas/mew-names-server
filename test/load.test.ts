import dgram from 'node:dgram';
import type { AddressInfo } from 'node:net';
import { describe, expect, it } from 'vitest';
import { startApiServer } from '../src/api/server';
import { MAX_BATCH, type NameIndex } from '../src/chain/nameIndex';
import { createChainSource } from '../src/chain/source';
import { createNameSync } from '../src/chain/sync';
import { startDnsServer } from '../src/dns/server';
import { RCODE, TYPE } from '../src/dns/zone';
import { encodeWebRecords } from '../src/names/webRecords';
import { fakeChain, id, ok, recordBox, setup } from './fixtures';
import { REGISTRY_NFT, registrarHistory, type Step } from './history';

const ALICE = 'a1'.repeat(32);
const web = encodeWebRecords([{ host: '', type: 'A', value: '192.0.2.7' }]);

function query(name: string, type: number, id: number) {
	const qname = name.split('.').flatMap((label) => [label.length, ...Array.from(label, (c) => c.charCodeAt(0))]);
	return Buffer.from([id >> 8, id & 0xff, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, ...qname, 0, 0, type, 0, 1]);
}

/**
 * 20 clients send `rounds` 50-name batches each while one DNS query follows
 * another, and `meanwhile` runs (it may refresh the index); returns the DNS
 * p99 (ms). It is a few ms on a laptop; the limits in the tests leave room
 * for busy CI runners.
 */
async function dnsUnderLoad(index: NameIndex, rounds: number, meanwhile: () => Promise<void> = async () => {}) {
	const api = await startApiServer({ view: index, host: '127.0.0.1', port: 0, log: () => {} });
	let dns: Awaited<ReturnType<typeof startDnsServer>> | undefined;
	let port = 0;
	for (let attempt = 0; attempt < 5 && !dns; attempt += 1) {
		port = 20_000 + Math.floor(Math.random() * 30_000);
		dns = await startDnsServer({ view: index.view({ maxStaleMs: 900_000 }), listen: ['127.0.0.1'], port, zones: ['erg'], nameservers: ['ns1.example.com'], hostmaster: 'hostmaster.example.com', rate: 100_000, signRate: 500, log: () => {} }).catch(() => undefined);
	}
	const base = `http://127.0.0.1:${(api.server.address() as AddressInfo).port}`;
	const socket = dgram.createSocket('udp4');
	try {
		// Names never issued: their proofs are made on every request, so each batch costs the most it can.
		let load = true;
		const statuses: number[] = [];
		const clients = Array.from({ length: 20 }, async (_, client) => {
			for (let round = 0; round < rounds; round += 1) {
				const names = Array.from({ length: MAX_BATCH }, (_, n) => `x${client}-${round}-${n}.erg`).join(',');
				const response = await fetch(`${base}/v1/resolve/batch?names=${names}`);
				statuses.push(response.status);
				await response.arrayBuffer();
			}
		});
		const done = Promise.all([...clients, meanwhile()]).finally(() => (load = false));

		// Meanwhile, one DNS query after another.
		const times: number[] = [];
		let next = 1;
		const replies = new Map<number, (reply: Buffer) => void>();
		socket.on('message', (reply) => replies.get(reply.readUInt16BE(0))?.(reply));
		while (load || times.length < 50) {
			const queryId = next++ & 0xffff;
			const started = performance.now();
			const reply = await new Promise<Buffer>((resolve, reject) => {
				const timer = setTimeout(() => reject(new Error('no answer')), 2000);
				replies.set(queryId, (answer) => { clearTimeout(timer); resolve(answer); });
				socket.send(query('alice.erg', TYPE.A, queryId), port, '127.0.0.1');
			});
			times.push(performance.now() - started);
			expect(reply.readUInt16BE(2) & 0xf).toBe(RCODE.NOERROR);
		}
		await done;
		times.sort((a, b) => a - b);
		expect(statuses.every((status) => status === 200 || status === 503)).toBe(true);
		expect(statuses.filter((status) => status === 200).length).toBeGreaterThan(0);
		return times[Math.floor(times.length * 0.99)];
	} finally {
		socket.close();
		dns?.close();
		await api.close();
	}
}

/**
 * A name sync over a fake explorer: the registrar history of alice.erg and
 * `count` more names, and alice's record box (the others have none).
 */
function chainOf(count: number) {
	const steps: Step[] = [{ name: 'alice.erg', nft: ALICE }, ...Array.from({ length: count }, (_, n) => ({ name: `n${n}.erg`, nft: id(10_000 + n) }))];
	let history = registrarHistory(steps);
	const fake = fakeChain({ boxes: [recordBox({ name: 'alice.erg', tokenId: ALICE, web })] });
	const fetchImpl = async (url: string) => {
		const path = url.slice('explorer'.length);
		if (path.startsWith(`/boxes/unspent/byTokenId/${REGISTRY_NFT}`)) return ok({ items: [history.tip] });
		const tx = path.startsWith('/transactions/') ? history.transactions[path.slice('/transactions/'.length)] : undefined;
		return tx ? ok(tx) : fake.fetchImpl(url);
	};
	const sync = createNameSync({ source: createChainSource({ explorer: 'explorer', fetchImpl }), registryNftId: REGISTRY_NFT });
	return { sync, fake, steps, setHistory: (next: ReturnType<typeof registrarHistory>) => { history = next; } };
}
const pause = (ms: number) => new Promise((resume) => setTimeout(resume, ms));

describe('one process serving DNS and the API', () => {
	it('keeps DNS answers fast while 20 clients send 50-name batches and the registry tree is built and updated', async () => {
		// Many times the names on chain today, with no warm-up: the first refresh builds the tree.
		const { sync, fake, steps, setHistory } = chainOf(4000);
		await sync.index.refresh();
		// Made before the load starts: a new registration, then a reorganisation that replaces it.
		const grown = registrarHistory([...steps, { name: 'new.erg', nft: id(20_000) }]);
		const forked = registrarHistory([...steps, { name: 'fork.erg', nft: id(20_001) }], { forkAt: steps.length });
		const p99 = await dnsUnderLoad(sync.index, 3, async () => {
			// New blocks at the same registrar box, a new registration, then a tree built again from genesis.
			for (const next of [null, null, null, grown, forked]) {
				await pause(40);
				if (next) setHistory(next);
				fake.mine();
				expect(await sync.index.poll()).toBe(true);
			}
		});
		expect(sync.index.health()).toMatchObject({ status: 'ok', names: steps.length + 1 });
		expect(sync.index.resolve('fork.erg')).toMatchObject({ found: false, status: 'invalid' });
		expect(sync.index.resolve('new.erg')).toMatchObject({ found: false, status: 'not_registered' });
		expect(p99).toBeLessThan(250);
	}, 60_000);

	it('keeps DNS answers fast even when every lookup proof takes 2 ms', async () => {
		const slow = (name: string) => {
			const until = performance.now() + 2;
			while (performance.now() < until);
			return name;
		};
		const { index } = setup({ names: { 'alice.erg': { tokenId: ALICE } }, boxes: [recordBox({ name: 'alice.erg', tokenId: ALICE, web })], lookupProof: slow });
		await index.refresh();
		expect(await dnsUnderLoad(index, 1)).toBeLessThan(250);
	}, 60_000);
});
