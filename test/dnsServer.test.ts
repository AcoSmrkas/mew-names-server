import dgram from 'node:dgram';
import net from 'node:net';
import { mkdtemp, rm, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createBuckets, MAX_BUCKETS, networkOf, startDnsServer, take } from '../src/dns/server';
import { createSigner, generateKeyPem } from '../src/dns/dnssec';
import { RCODE, TYPE } from '../src/dns/zone';
import { runDnsKey } from '../src/dnsKey';
import { encodeWebRecords } from '../src/names/webRecords';
import { recordBox, setup } from './fixtures';

/** A wire-format query; `dnssec` adds an OPT record with the DO bit. */
function query(name: string, type: number, id = 0x4242, dnssec = false) {
	const qname = name.split('.').flatMap((label) => [label.length, ...Array.from(label, (c) => c.charCodeAt(0))]);
	const opt = dnssec ? [0, 0, 41, 0x04, 0xd0, 0, 0, 0x80, 0, 0, 0] : [];
	return Buffer.from([id >> 8, id & 0xff, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, dnssec ? 1 : 0, ...qname, 0, 0, type, 0, 1, ...opt]);
}
const rcode = (reply: Buffer) => reply.readUInt16BE(2) & 0xf;
const answers = (reply: Buffer) => reply.readUInt16BE(6);
const truncated = (reply: Buffer) => Boolean(reply.readUInt16BE(2) & 0x0200);

/** Starts a nameserver on a free port. */
async function serve(options: Omit<Parameters<typeof startDnsServer>[0], 'listen' | 'port' | 'zones' | 'nameservers' | 'hostmaster'>) {
	for (let attempt = 0; attempt < 5; attempt += 1) {
		const port = 20_000 + Math.floor(Math.random() * 30_000);
		try {
			const server = await startDnsServer({ listen: ['127.0.0.1'], port, zones: ['erg', 'ergo'], nameservers: ['ns1.example.com'], hostmaster: 'hostmaster.example.com', ...options });
			return { server, port };
		} catch {
			// Port taken: try another.
		}
	}
	throw new Error('no free port');
}
const askUdp = (port: number, message: Buffer) => new Promise<Buffer>((resolve, reject) => {
	const socket = dgram.createSocket('udp4');
	const timer = setTimeout(() => { socket.close(); reject(new Error('no answer')); }, 2000);
	socket.once('message', (reply) => { clearTimeout(timer); socket.close(); resolve(reply); });
	socket.send(message, port, '127.0.0.1');
});
/** One TCP connection; `ask` sends a query on it and waits for the answer, null if the server closes it. */
function tcpClient(port: number, localAddress?: string) {
	const socket = net.connect({ port, host: '127.0.0.1', localAddress });
	let buffer = Buffer.alloc(0);
	let waiting: ((reply: Buffer | null) => void) | null = null;
	socket.on('data', (chunk) => {
		buffer = Buffer.concat([buffer, chunk]);
		if (buffer.length >= 2 && buffer.length >= 2 + buffer.readUInt16BE(0)) {
			const reply = buffer.subarray(2, 2 + buffer.readUInt16BE(0));
			buffer = buffer.subarray(2 + reply.length);
			waiting?.(reply);
		}
	});
	socket.on('error', () => {});
	socket.on('close', () => waiting?.(null));
	return {
		socket,
		ask(message: Buffer) {
			return new Promise<Buffer | null>((resolve) => {
				waiting = resolve;
				const framed = Buffer.alloc(2 + message.length);
				framed.writeUInt16BE(message.length, 0);
				message.copy(framed, 2);
				socket.write(framed);
			});
		}
	};
}

describe('nameserver over UDP and TCP', () => {
	const web = encodeWebRecords([{ host: '', type: 'A', value: '192.0.2.7' }]);
	const { index, fake } = setup({ names: { 'alice.erg': { tokenId: 'a1'.repeat(32) } }, boxes: [recordBox({ name: 'alice.erg', tokenId: 'a1'.repeat(32), web })] });
	let server: Awaited<ReturnType<typeof startDnsServer>>;
	let port = 0;

	beforeAll(async () => {
		for (let attempt = 0; attempt < 5 && !server; attempt += 1) {
			port = 20_000 + Math.floor(Math.random() * 30_000);
			try {
				server = await startDnsServer({ view: index.view({ maxStaleMs: 900_000 }), listen: ['127.0.0.1'], port, zones: ['erg', 'ergo'], nameservers: ['ns1.example.com'], hostmaster: 'hostmaster.example.com', rate: 1000, signRate: 500, log: () => {} });
			} catch {
				// Port taken: try another.
			}
		}
	});
	afterAll(() => server?.close());

	const ask = (message: Buffer) => new Promise<Buffer>((resolve, reject) => {
		const socket = dgram.createSocket('udp4');
		const timer = setTimeout(() => { socket.close(); reject(new Error('no answer')); }, 2000);
		socket.once('message', (reply) => { clearTimeout(timer); socket.close(); resolve(reply); });
		socket.send(message, port, '127.0.0.1');
	});
	const askTcp = (message: Buffer) => new Promise<Buffer>((resolve, reject) => {
		const socket = net.connect(port, '127.0.0.1');
		let buffer = Buffer.alloc(0);
		socket.on('data', (chunk) => {
			buffer = Buffer.concat([buffer, chunk]);
			if (buffer.length >= 2 && buffer.length >= 2 + buffer.readUInt16BE(0)) { socket.end(); resolve(buffer.subarray(2, 2 + buffer.readUInt16BE(0))); }
		});
		socket.on('error', reject);
		const framed = Buffer.alloc(2 + message.length);
		framed.writeUInt16BE(message.length, 0);
		message.copy(framed, 2);
		socket.write(framed);
	});

	it('answers SERVFAIL until the chain has been read, then from the index', async () => {
		expect(rcode(await ask(query('alice.erg', TYPE.A)))).toBe(RCODE.SERVFAIL);
		// Other zones are refused from the start.
		expect(rcode(await ask(query('example.com', TYPE.A)))).toBe(RCODE.REFUSED);
		expect(rcode(await askTcp(query('example.com', TYPE.A)))).toBe(RCODE.REFUSED);
		await index.refresh();
		const reply = await ask(query('alice.erg', TYPE.A));
		expect(rcode(reply)).toBe(RCODE.NOERROR);
		expect(answers(reply)).toBe(1);
		expect([...reply.subarray(-4)]).toEqual([192, 0, 2, 7]);
		expect(rcode(await ask(query('nobody.erg', TYPE.A)))).toBe(RCODE.NXDOMAIN);
		expect(rcode(await askTcp(query('alice.erg', TYPE.A)))).toBe(RCODE.NOERROR);
		expect(server.current()?.serial).toBe(fake.state.height);
	});

	it('keeps client networks apart for rate limits', () => {
		expect(networkOf('192.0.2.77')).toBe('192.0.2');
		expect(networkOf('::ffff:192.0.2.77')).toBe('192.0.2');
		expect(networkOf('2001:db8:1:23ff::1')).toBe('2001:0db8:0001:23');
	});
});

describe('nameserver limits', () => {
	const web = encodeWebRecords([{ host: '', type: 'A', value: '192.0.2.7' }]);
	const world = () => setup({ names: { 'alice.erg': { tokenId: 'a1'.repeat(32) } }, boxes: [recordBox({ name: 'alice.erg', tokenId: 'a1'.repeat(32), web })] });

	it('sends new networks to one shared bucket once the table is full, and keeps the networks it has', () => {
		const buckets = createBuckets();
		for (let n = 0; n < MAX_BUCKETS; n += 1) expect(take(buckets, `k${n}`, 10)).toBe(true);
		expect(buckets.table.size).toBe(MAX_BUCKETS);
		// New networks share a small overflow bucket: some get through, then none.
		let through = 0;
		for (let n = 0; n < 1000; n += 1) if (take(buckets, `new${n}`, 10)) through += 1;
		expect(through).toBeGreaterThan(0);
		expect(through).toBeLessThan(100);
		expect(buckets.table.size).toBe(MAX_BUCKETS);
		// A network already in the table keeps its own bucket.
		expect(take(buckets, 'k1', 10)).toBe(true);
	});

	it('counts TCP connections per client network', async () => {
		const { index } = world();
		await index.refresh();
		const { server, port } = await serve({ view: index.view({ maxStaleMs: 900_000 }), rate: 1000, signRate: 500, log: () => {} });
		// Linux routes all of 127/8 to loopback, so the ninth connection can come from another address in the /24.
		const other = process.platform === 'linux' ? (n: number) => `127.0.0.${n + 2}` : () => undefined;
		const clients = Array.from({ length: 8 }, (_, n) => tcpClient(port, other(n)));
		try {
			for (const client of clients) expect(rcode((await client.ask(query('alice.erg', TYPE.A)))!)).toBe(RCODE.NOERROR);
			const ninth = tcpClient(port, other(8));
			expect(await ninth.ask(query('alice.erg', TYPE.A))).toBeNull();
			// Closing one frees a place.
			await new Promise<void>((resolve) => { clients[0].socket.once('close', () => resolve()); clients[0].socket.destroy(); });
			await new Promise((resolve) => setTimeout(resolve, 50));
			const next = tcpClient(port, other(9));
			expect(rcode((await next.ask(query('alice.erg', TYPE.A)))!)).toBe(RCODE.NOERROR);
			next.socket.destroy();
		} finally {
			for (const client of clients) client.socket.destroy();
			server.close();
		}
	});

	it('counts signed TCP answers against the one signing budget and truncates past it, as over UDP', async () => {
		const { index } = world();
		await index.refresh();
		const signer = createSigner(generateKeyPem());
		// One signature a second, burst 2.
		const { server, port } = await serve({ view: index.view({ maxStaleMs: 900_000 }), rate: 1000, signRate: 1, signer, log: () => {} });
		try {
			const client = tcpClient(port);
			const first = (await client.ask(query('alice.erg', TYPE.A, 1, true)))!;
			expect([truncated(first), answers(first)]).toEqual([false, 2]);
			// The second signature comes out of the same budget over UDP.
			const second = await askUdp(port, query('alice.erg', TYPE.A, 2, true));
			expect(truncated(second)).toBe(false);
			const third = (await client.ask(query('alice.erg', TYPE.A, 3, true)))!;
			expect([truncated(third), answers(third)]).toEqual([true, 0]);
			expect(truncated(await askUdp(port, query('alice.erg', TYPE.A, 4, true)))).toBe(true);
			// Unsigned answers are not limited by it.
			expect(answers((await client.ask(query('alice.erg', TYPE.A, 5)))!)).toBe(1);
			client.socket.destroy();
		} finally {
			server.close();
		}
	});

	it('writes at most one log line a minute for errors clients can cause', async () => {
		const { index } = world();
		const lines: string[] = [];
		const { server, port } = await serve({ view: index.view({ maxStaleMs: 900_000 }), rate: 1000, signRate: 500, log: (line) => lines.push(line) });
		try {
			// A datagram that makes the server answer with an error: no log line at all.
			for (let n = 0; n < 20; n += 1) await askUdp(port, Buffer.from([0, n, 0x01, 0x00, 0, 2, 0, 0, 0, 0, 0, 0]));
			expect(lines.filter((line) => line.includes('DNS UDP'))).toEqual([]);
		} finally {
			server.close();
		}
	});
});

describe('DNSSEC key tool', () => {
	it('makes a private key file, prints the DS, and only reads it the next time', async () => {
		const dir = await mkdtemp(path.join(tmpdir(), 'mew-names-key-'));
		try {
			const file = path.join(dir, 'key.pem');
			const lines: string[] = [];
			await runDnsKey([file, 'erg'], (line) => lines.push(line));
			expect(lines[0]).toContain('Made a new key');
			expect((await stat(file)).mode & 0o777).toBe(0o600);
			const ds = lines.find((line) => line.includes(' DS '))!;
			expect(ds).toMatch(/^\nerg\. {2}DS {2}\d+ 13 2 [0-9a-f]{64}$/);
			const again: string[] = [];
			await runDnsKey([file, 'erg'], (line) => again.push(line));
			expect(again.some((line) => line.includes('Made a new key'))).toBe(false);
			expect(again.find((line) => line.includes(' DS '))).toBe(ds);
		} finally {
			await rm(dir, { recursive: true, force: true });
		}
	});
});
