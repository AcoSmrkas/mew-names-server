import dgram from 'node:dgram';
import net from 'node:net';
import { mkdtemp, rm, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { BUCKETS, bucketOf, createBuckets, networkOf, startDnsServer, take } from '../src/dns/server';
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

	it('keeps answering new real networks through a flood from 320,000 random networks', () => {
		const buckets = createBuckets();
		const byte = () => Math.floor(Math.random() * 256);
		const group = () => Math.floor(Math.random() * 0x10000).toString(16);
		const spoofed = () => (Math.random() < 0.5 ? `${byte()}.${byte()}.${byte()}.${byte()}` : `2a0${byte() % 10}:${group()}:${group()}:${group()}::1`);
		const real = ['192.0.2.1', '198.51.100.1', '203.0.113.1', ...Array.from({ length: 10 }, (_, n) => `2001:db8:${n + 1}::1`)].map(networkOf);
		expect(new Set(real).size).toBe(13);
		const start = Date.now();
		let answered = 0;
		// 16 seconds of 20,000 queries a second from new random networks. After the
		// first 120,000, the real networks start: 5 queries a second each for 10
		// seconds (the default rate is 20).
		for (let ms = 0; ms < 16_000; ms += 1) {
			for (let n = 0; n < 20; n += 1) take(buckets, networkOf(spoofed()), 20, start + ms);
			if (ms >= 6000 && ms % 200 === 0) for (const network of real) if (take(buckets, network, 20, start + ms)) answered += 1;
		}
		expect(answered).toBe(50 * 13);
		// The same fixed array as at the start.
		expect([buckets.tokens.length, buckets.at.length]).toEqual([BUCKETS, BUCKETS]);
		// A network that sends too much is still limited: burst 40, then 20 a second.
		let through = 0;
		for (let n = 0; n < 100; n += 1) if (take(buckets, networkOf('2001:db8:ff::1'), 20, start + 16_000)) through += 1;
		expect(through).toBe(40);
	});

	it('picks buckets with a random key, so they differ from one process to the next', () => {
		const one = createBuckets();
		const other = createBuckets();
		const networks = Array.from({ length: 200 }, (_, n) => networkOf(`10.${n}.0.1`));
		expect(networks.filter((network) => bucketOf(one, network) === bucketOf(other, network)).length).toBeLessThan(5);
		expect(new Set(networks.map((network) => bucketOf(one, network))).size).toBeGreaterThan(190);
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

	it('keeps one signing budget for UDP and one for TCP, and truncates past each', async () => {
		const { index } = world();
		await index.refresh();
		const signer = createSigner(generateKeyPem());
		// One signature a second over each, burst 2.
		const { server, port } = await serve({ view: index.view({ maxStaleMs: 900_000 }), rate: 1000, signRate: 1, signer, log: () => {} });
		try {
			for (const id of [1, 2]) expect(truncated(await askUdp(port, query('alice.erg', TYPE.A, id, true)))).toBe(false);
			expect(truncated(await askUdp(port, query('alice.erg', TYPE.A, 3, true)))).toBe(true);
			// UDP used up its budget; TCP has its own.
			const client = tcpClient(port);
			for (const id of [4, 5]) {
				const reply = (await client.ask(query('alice.erg', TYPE.A, id, true)))!;
				expect([truncated(reply), answers(reply)]).toEqual([false, 2]);
			}
			const past = (await client.ask(query('alice.erg', TYPE.A, 6, true)))!;
			expect([truncated(past), answers(past)]).toEqual([true, 0]);
			// Unsigned answers are not limited by either.
			expect(answers((await client.ask(query('alice.erg', TYPE.A, 7)))!)).toBe(1);
			expect(answers(await askUdp(port, query('alice.erg', TYPE.A, 8)))).toBe(1);
			client.socket.destroy();
		} finally {
			server.close();
		}
	});

	it('still signs over TCP while a UDP flood asks for signed answers', async () => {
		const { index } = world();
		await index.refresh();
		const signer = createSigner(generateKeyPem());
		const { server, port } = await serve({ view: index.view({ maxStaleMs: 900_000 }), rate: 100_000, signRate: 10, signer, log: () => {} });
		const socket = dgram.createSocket('udp4');
		try {
			// 200 signed UDP queries at once: past the burst of 20, the answers are truncated.
			const replies: Buffer[] = [];
			socket.on('message', (reply) => replies.push(reply));
			for (let id = 0; id < 200; id += 1) socket.send(query('alice.erg', TYPE.A, id, true), port, '127.0.0.1');
			for (let wait = 0; wait < 40 && replies.length < 200; wait += 1) await new Promise((resolve) => setTimeout(resolve, 50));
			expect(replies.filter(truncated).length).toBeGreaterThan(150);
			// A validating resolver that retries over TCP gets a signed answer.
			const client = tcpClient(port);
			const reply = (await client.ask(query('alice.erg', TYPE.A, 500, true)))!;
			expect([rcode(reply), truncated(reply), answers(reply)]).toEqual([RCODE.NOERROR, false, 2]);
			client.socket.destroy();
		} finally {
			socket.close();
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
