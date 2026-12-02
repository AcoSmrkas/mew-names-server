import dgram from 'node:dgram';
import type { AddressInfo } from 'node:net';
import { describe, expect, it } from 'vitest';
import { startApiServer } from '../src/api/server';
import { lookupProver, nameKey, type Operation } from '../src/chain/directory';
import { MAX_BATCH } from '../src/chain/nameIndex';
import { startDnsServer } from '../src/dns/server';
import { RCODE, TYPE } from '../src/dns/zone';
import { encodeWebRecords } from '../src/names/webRecords';
import { id, recordBox, setup } from './fixtures';

function query(name: string, type: number, id: number) {
	const qname = name.split('.').flatMap((label) => [label.length, ...Array.from(label, (c) => c.charCodeAt(0))]);
	return Buffer.from([id >> 8, id & 0xff, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, ...qname, 0, 0, type, 0, 1]);
}

/**
 * 20 clients send `rounds` 50-name batches each while one DNS query follows
 * another; returns the DNS p99 (ms). It is a few ms on a laptop; the limits in
 * the tests leave room for busy CI runners.
 */
async function dnsUnderLoad(prove: (name: string) => string | null, rounds: number) {
	const tokenId = 'a1'.repeat(32);
	const web = encodeWebRecords([{ host: '', type: 'A', value: '192.0.2.7' }]);
	const { index } = setup({ names: { 'alice.erg': { tokenId } }, boxes: [recordBox({ name: 'alice.erg', tokenId, web })], lookupProof: prove });
	await index.refresh();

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
		const done = Promise.all(clients).finally(() => (load = false));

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

describe('one process serving DNS and the API', () => {
	it('keeps DNS answers fast while 20 clients send 50-name batches', async () => {
		// Several times the names on chain today.
		const operations: Operation[] = Array.from({ length: 500 }, (_, n) => ({ op: 'Insert', name: `n${n}.erg`, key: nameKey(`n${n}.erg`), value: id(10_000 + n), transactionId: id(20_000 + n) }));
		const prove = lookupProver(operations);
		prove('warm.erg');
		expect(await dnsUnderLoad(prove, 3)).toBeLessThan(250);
	}, 60_000);

	it('keeps DNS answers fast even when every lookup proof takes 2 ms', async () => {
		const slow = (name: string) => {
			const until = performance.now() + 2;
			while (performance.now() < until);
			return name;
		};
		expect(await dnsUnderLoad(slow, 1)).toBeLessThan(250);
	}, 60_000);
});
