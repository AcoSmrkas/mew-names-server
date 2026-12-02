import dgram from 'node:dgram';
import net from 'node:net';
import { mkdtemp, rm, stat } from 'node:fs/promises';
import { networkInterfaces, tmpdir } from 'node:os';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { networkOf, startDnsServer } from '../src/dns/server';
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
async function serve(options: Omit<Parameters<typeof startDnsServer>[0], 'listen' | 'port' | 'zones' | 'nameservers' | 'hostmaster'> & { listen?: string[] }) {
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

	const ipv6Loopback = Object.values(networkInterfaces()).flat().some((entry) => entry?.address === '::1');
	it.skipIf(!ipv6Loopback)('listens on IPv6 addresses for IPv6 only, so `::` and `0.0.0.0` can be listed together', async () => {
		const udp = vi.spyOn(dgram, 'createSocket');
		const tcp = vi.spyOn(net.Server.prototype, 'listen');
		try {
			const { server } = await serve({ listen: ['::1'], view: index.view({ maxStaleMs: 900_000 }), rate: 1000, signRate: 500, log: () => {} });
			server.close();
			expect(udp.mock.calls.at(-1)?.[0]).toEqual({ type: 'udp6', ipv6Only: true });
			expect(tcp.mock.calls.at(-1)?.[0]).toMatchObject({ host: '::1', ipv6Only: true });
		} finally {
			udp.mockRestore();
			tcp.mockRestore();
		}
	});
});

describe('nameserver limits', () => {
	const web = encodeWebRecords([{ host: '', type: 'A', value: '192.0.2.7' }]);
	const world = () => setup({ names: { 'alice.erg': { tokenId: 'a1'.repeat(32) } }, boxes: [recordBox({ name: 'alice.erg', tokenId: 'a1'.repeat(32), web })] });

	const closed = (socket: net.Socket) => new Promise<void>((resolve) => (socket.destroyed ? resolve() : socket.once('close', () => resolve())));
	const settle = () => new Promise((resolve) => setTimeout(resolve, 50));

	it('counts TCP connections per client network, and makes room by closing the least recently active idle one', async () => {
		const { index } = world();
		await index.refresh();
		const { server, port } = await serve({ view: index.view({ maxStaleMs: 900_000 }), rate: 1000, signRate: 500, log: () => {} });
		// Linux routes all of 127/8 to loopback, so the connections can come from other addresses in the /24.
		const other = process.platform === 'linux' ? (n: number) => `127.0.0.${n + 2}` : () => undefined;
		const clients = Array.from({ length: 8 }, (_, n) => tcpClient(port, other(n)));
		try {
			for (const client of clients) expect(rcode((await client.ask(query('alice.erg', TYPE.A)))!)).toBe(RCODE.NOERROR);
			// The first asks again, so the second is now the least recently active.
			expect(rcode((await clients[0].ask(query('alice.erg', TYPE.A)))!)).toBe(RCODE.NOERROR);
			const ninth = tcpClient(port, other(8));
			clients.push(ninth);
			expect(rcode((await ninth.ask(query('alice.erg', TYPE.A)))!)).toBe(RCODE.NOERROR);
			await closed(clients[1].socket);
			expect(clients[0].socket.destroyed).toBe(false);
			// Connections in the middle of a query are not closed: with all of them busy, a new one is refused.
			const open = clients.filter((client) => !client.socket.destroyed);
			expect(open).toHaveLength(8);
			for (const client of open) client.socket.write(Buffer.from([0, 30, 1, 2, 3]));
			await settle();
			expect(await tcpClient(port, other(9)).ask(query('alice.erg', TYPE.A))).toBeNull();
			expect(open.every((client) => !client.socket.destroyed)).toBe(true);
		} finally {
			for (const client of clients) client.socket.destroy();
			server.close();
		}
	});

	it('caps TCP connections in all, and makes room the same way', async () => {
		const { index } = world();
		await index.refresh();
		const { server, port } = await serve({ view: index.view({ maxStaleMs: 900_000 }), rate: 1000, signRate: 500, log: () => {}, tcp: { maxConnections: 3 } });
		const clients = [tcpClient(port)];
		try {
			// One at a time: each new one is the most recently active.
			for (let n = 0; n < 4; n += 1) {
				if (n > 0) clients.push(tcpClient(port));
				expect(rcode((await clients[n].ask(query('alice.erg', TYPE.A)))!)).toBe(RCODE.NOERROR);
			}
			await closed(clients[0].socket);
			expect(clients.slice(1).every((client) => !client.socket.destroyed)).toBe(true);
		} finally {
			for (const client of clients) client.socket.destroy();
			server.close();
		}
	});

	it('closes a TCP connection that sends no whole query in time', async () => {
		const { index } = world();
		await index.refresh();
		const { server, port } = await serve({ view: index.view({ maxStaleMs: 900_000 }), rate: 1000, signRate: 500, log: () => {}, tcp: { firstQueryMs: 300 } });
		const silent = tcpClient(port);
		const partial = tcpClient(port);
		const asking = tcpClient(port);
		try {
			const start = Date.now();
			partial.socket.write(Buffer.from([0, 30, 1, 2, 3]));
			expect(rcode((await asking.ask(query('alice.erg', TYPE.A)))!)).toBe(RCODE.NOERROR);
			await Promise.all([closed(silent.socket), closed(partial.socket)]);
			expect(Date.now() - start).toBeLessThan(2000);
			// One that asked in time stays open.
			expect(rcode((await asking.ask(query('alice.erg', TYPE.A)))!)).toBe(RCODE.NOERROR);
		} finally {
			for (const client of [silent, partial, asking]) client.socket.destroy();
			server.close();
		}
	});

	it('closes a TCP connection whose next query does not arrive in full in time', async () => {
		const { index } = world();
		await index.refresh();
		const { server, port } = await serve({ view: index.view({ maxStaleMs: 900_000 }), rate: 1000, signRate: 500, log: () => {}, tcp: { firstQueryMs: 300 } });
		const trickling = tcpClient(port);
		const idle = tcpClient(port);
		try {
			expect(rcode((await trickling.ask(query('alice.erg', TYPE.A)))!)).toBe(RCODE.NOERROR);
			expect(rcode((await idle.ask(query('alice.erg', TYPE.A)))!)).toBe(RCODE.NOERROR);
			// The next query's length (64 bytes), then one byte every 100 ms: never whole in time.
			const start = Date.now();
			trickling.socket.write(Buffer.from([0x00, 0x40]));
			const drip = setInterval(() => { if (!trickling.socket.destroyed) trickling.socket.write(Buffer.from([0x41])); }, 100);
			try {
				await closed(trickling.socket);
			} finally {
				clearInterval(drip);
			}
			expect(Date.now() - start).toBeLessThan(1500);
			// A connection that is merely idle between queries stays open.
			expect(idle.socket.destroyed).toBe(false);
			expect(rcode((await idle.ask(query('alice.erg', TYPE.A)))!)).toBe(RCODE.NOERROR);
		} finally {
			for (const client of [trickling, idle]) client.socket.destroy();
			server.close();
		}
	});

	it('closes a TCP connection whose client does not take its answers in time', async () => {
		const { index } = world();
		await index.refresh();
		// Server sockets report a full buffer on every answer. Each client's 'drain' comes
		// after the delay set for its port, or never (null): a client that does not read.
		const drainAfter = new Map<number, number | null>();
		const create = net.createServer;
		const spy = vi.spyOn(net, 'createServer').mockImplementation(((options: net.ServerOpts, listener: (socket: net.Socket) => void) =>
			create(options, (socket) => {
				const write = socket.write.bind(socket) as (chunk: Buffer) => boolean;
				socket.write = ((chunk: Buffer) => {
					write(chunk);
					const delay = drainAfter.get(socket.remotePort ?? 0);
					if (typeof delay === 'number') setTimeout(() => socket.emit('drain'), delay);
					return false;
				}) as typeof socket.write;
				listener(socket);
			})) as typeof net.createServer);
		let served: Awaited<ReturnType<typeof serve>>;
		try {
			served = await serve({ view: index.view({ maxStaleMs: 900_000 }), rate: 1000, signRate: 500, log: () => {}, tcp: { drainMs: 300 } });
		} finally {
			spy.mockRestore();
		}
		const { server, port } = served;
		const stuck = tcpClient(port);
		const slow = tcpClient(port);
		try {
			await Promise.all([stuck, slow].map((client) => new Promise((resolve) => client.socket.once('connect', resolve))));
			drainAfter.set(stuck.socket.localPort!, null);
			drainAfter.set(slow.socket.localPort!, 100);
			const start = Date.now();
			expect(rcode((await stuck.ask(query('alice.erg', TYPE.A)))!)).toBe(RCODE.NOERROR);
			expect(rcode((await slow.ask(query('alice.erg', TYPE.A)))!)).toBe(RCODE.NOERROR);
			// Within the deadline, not after the 10 s idle timeout.
			await closed(stuck.socket);
			expect(Date.now() - start).toBeLessThan(1500);
			// A client that takes its answers in time stays open, past the deadline.
			await new Promise((resolve) => setTimeout(resolve, 400));
			expect(slow.socket.destroyed).toBe(false);
			expect(rcode((await slow.ask(query('alice.erg', TYPE.A)))!)).toBe(RCODE.NOERROR);
		} finally {
			for (const client of [stuck, slow]) client.socket.destroy();
			server.close();
		}
	});

	it('refuses a TCP message longer than any query', async () => {
		const { index } = world();
		await index.refresh();
		const { server, port } = await serve({ view: index.view({ maxStaleMs: 900_000 }), rate: 1000, signRate: 500, log: () => {} });
		const client = tcpClient(port);
		try {
			client.socket.write(Buffer.from([0x20, 0x00]));
			await closed(client.socket);
		} finally {
			client.socket.destroy();
			server.close();
		}
	});

	it('keeps one signing budget for UDP and one for TCP, charges only new signatures, and truncates past each', async () => {
		const { index } = world();
		await index.refresh();
		const signer = createSigner(generateKeyPem());
		// A network's share is one new signature a second, burst 2, over each transport.
		const { server, port } = await serve({ view: index.view({ maxStaleMs: 900_000 }), rate: 1000, signRate: 1, signer, log: () => {} });
		try {
			// One new signature; asking again is served from the cache and costs nothing.
			for (let id = 1; id <= 5; id += 1) expect(truncated(await askUdp(port, query('alice.erg', TYPE.A, id, true)))).toBe(false);
			// A missing name needs the SOA's and its own NSEC's: the second is past the share.
			expect(truncated(await askUdp(port, query('nx-one.erg', TYPE.A, 6, true)))).toBe(true);
			expect(truncated(await askUdp(port, query('nx-two.erg', TYPE.A, 7, true)))).toBe(true);
			// UDP used up its share; TCP has its own budget.
			const client = tcpClient(port);
			for (const [id, name] of [[8, 'nx-three.erg'], [9, 'nx-four.erg']] as const) {
				const reply = (await client.ask(query(name, TYPE.A, id, true)))!;
				expect([truncated(reply), rcode(reply)]).toEqual([false, RCODE.NOERROR]);
			}
			const past = (await client.ask(query('nx-five.erg', TYPE.A, 10, true)))!;
			expect([truncated(past), answers(past)]).toEqual([true, 0]);
			// Cached signatures and unsigned answers are not limited by either.
			expect(answers((await client.ask(query('alice.erg', TYPE.A, 11, true)))!)).toBe(2);
			expect(answers(await askUdp(port, query('alice.erg', TYPE.A, 12, true)))).toBe(2);
			expect(answers((await client.ask(query('alice.erg', TYPE.A, 13)))!)).toBe(1);
			expect(answers(await askUdp(port, query('alice.erg', TYPE.A, 14)))).toBe(1);
			client.socket.destroy();
		} finally {
			server.close();
		}
	});

	it('still signs over TCP while a UDP flood asks for new signatures', async () => {
		const { index } = world();
		await index.refresh();
		const signer = createSigner(generateKeyPem());
		const { server, port } = await serve({ view: index.view({ maxStaleMs: 900_000 }), rate: 100_000, signRate: 10, signer, log: () => {} });
		const socket = dgram.createSocket('udp4');
		const flood = async (name: (id: number) => string) => {
			const replies: Buffer[] = [];
			const listener = (reply: Buffer) => replies.push(reply);
			socket.on('message', listener);
			for (let id = 0; id < 200; id += 1) socket.send(query(name(id), TYPE.A, id, true), port, '127.0.0.1');
			for (let wait = 0; wait < 40 && replies.length < 200; wait += 1) await new Promise((resolve) => setTimeout(resolve, 50));
			socket.off('message', listener);
			return replies;
		};
		try {
			// 200 signed queries for the same name: one signature, then the cache.
			const same = await flood(() => 'alice.erg');
			expect(same.length).toBeGreaterThan(150);
			expect(same.filter(truncated)).toHaveLength(0);
			// 200 for missing names, each its own signature: past the network's share, truncated.
			const missing = await flood((id) => `nx-${id}.erg`);
			expect(missing.filter(truncated).length).toBeGreaterThan(150);
			// A validating resolver that retries over TCP gets a signed answer.
			const client = tcpClient(port);
			const reply = (await client.ask(query('nx-500.erg', TYPE.A, 500, true)))!;
			expect([rcode(reply), truncated(reply)]).toEqual([RCODE.NOERROR, false]);
			client.socket.destroy();
		} finally {
			socket.close();
			server.close();
		}
	});

	it('sends every 2nd query over the UDP limit an empty truncated answer, never larger than the query', async () => {
		const { index } = world();
		await index.refresh();
		// One query a second, burst 2: like a resolver whose /24 is being spoofed.
		const { server, port } = await serve({ view: index.view({ maxStaleMs: 900_000 }), rate: 1, signRate: 500, log: () => {} });
		const socket = dgram.createSocket('udp4');
		try {
			const replies = new Map<number, Buffer>();
			socket.on('message', (reply) => replies.set(reply.readUInt16BE(0), reply));
			const sent = new Map<number, Buffer>();
			for (let id = 1; id <= 100; id += 1) {
				// Every other query carries EDNS with the DO bit, so it is longer.
				const message = query('alice.erg', TYPE.A, id, id % 2 === 0);
				sent.set(id, message);
				socket.send(message, port, '127.0.0.1');
			}
			for (let wait = 0; wait < 40 && replies.size < 51; wait += 1) await new Promise((resolve) => setTimeout(resolve, 50));
			const answered = [...replies.values()].filter((reply) => answers(reply) > 0);
			const slipped = [...replies.values()].filter((reply) => truncated(reply));
			expect(answered).toHaveLength(2);
			// 98 over the limit: every 2nd gets TC.
			expect(slipped).toHaveLength(49);
			for (const reply of slipped) {
				const id = reply.readUInt16BE(0);
				expect(reply.length).toBeLessThanOrEqual(sent.get(id)!.length);
				// Header and question only: TC, NOERROR, one question, no records, no OPT.
				expect([rcode(reply), reply.readUInt16BE(4), answers(reply), reply.readUInt16BE(8), reply.readUInt16BE(10)]).toEqual([RCODE.NOERROR, 1, 0, 0, 0]);
				expect(reply.subarray(12)).toEqual(sent.get(id)!.subarray(12, reply.length));
			}
		} finally {
			socket.close();
			server.close();
		}
	});

	it('drops every query over the UDP limit with slip 0', async () => {
		const { index } = world();
		await index.refresh();
		const { server, port } = await serve({ view: index.view({ maxStaleMs: 900_000 }), rate: 1, slip: 0, signRate: 500, log: () => {} });
		const socket = dgram.createSocket('udp4');
		try {
			const replies: Buffer[] = [];
			socket.on('message', (reply) => replies.push(reply));
			for (let id = 1; id <= 50; id += 1) socket.send(query('alice.erg', TYPE.A, id), port, '127.0.0.1');
			await new Promise((resolve) => setTimeout(resolve, 300));
			expect(replies).toHaveLength(2);
			expect(replies.every((reply) => !truncated(reply))).toBe(true);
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
