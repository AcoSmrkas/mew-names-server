/*
 * Authoritative nameserver for the Handshake TLDs `erg` and `ergo`, answering
 * from the web records of Name Record V3 over UDP and TCP. Anyone can run one
 * and get the same answers from the chain. The only secret is the optional
 * DNSSEC signing key; every nameserver listed for a zone must sign with the
 * same key.
 */
import dgram from 'node:dgram';
import dns from 'node:dns';
import net from 'node:net';
import type { NameView } from '../chain/nameIndex';
import { throttledLogs } from '../log';
import { webName } from '../names/name';
import type { WebRecord } from '../names/webRecords';
import { createSignBudget, createTcpLimits, createUdpLimiter } from './limits';
import { createTargetCache } from './targets';
import { handleMessage, outsideTargets, slipResponse, type Signer, type ZoneData } from './zone';

export { networkOf } from './limits';

export type DnsServerOptions = {
	/** The index view to answer from; stale views answer SERVFAIL. */
	view: NameView;
	/** Addresses to bind. */
	listen: string[];
	/** UDP and TCP port. */
	port: number;
	/** Zones served, e.g. ['erg', 'ergo']. */
	zones: string[];
	/** NS names for the zones; the first is the SOA primary. */
	nameservers: string[];
	/** SOA contact as a domain, e.g. hostmaster.example.com. */
	hostmaster: string;
	/** UDP queries per second per client network (/24 or /56) and 2x per IPv6 /48, burst 2x; TCP gets 5x and 10x. */
	rate: number;
	/** Of the UDP queries over `rate`, every this-many-th gets an empty truncated answer (0: none). Default 2. */
	slip?: number;
	/** New signatures per second for all clients together, burst 2x: this many over UDP and as many again over TCP; one client network (/24 or /48) gets at most a tenth of each. Cached signatures are free. */
	signRate: number;
	signer?: Signer;
	/** DNSKEY RDATA of keys published but not signing (during a key change). */
	standbyKeys?: Uint8Array[];
	log?: (line: string) => void;
	/** TCP connections in all, the time a connection has for its first query, and the time a client has to take answers waiting to be sent; tests set them lower. */
	tcp?: { maxConnections?: number; firstQueryMs?: number; drainMs?: number };
};

/** Hosts without IPv6 egress: never try AAAA first. Call once at start-up, before any lookup. */
export function preferIpv4() {
	dns.setDefaultResultOrder('ipv4first');
	net.setDefaultAutoSelectFamily(false);
}

// Addresses of CNAME targets outside our zones (github.io and the like), looked up
// in the background and answered with the CNAME (see targets.ts). Bounded:
// targets come from name owners, and a lookup never runs on a query.
const MAX_TARGETS = 1000;
const MISSING = new Set(['ENODATA', 'ENOTFOUND', 'NOTFOUND', 'ENONAME']);

// TCP: one handshake per client, so no spoofing, but each connection is bounded:
// connections and queries per client network and IPv6 site, and connections in
// all (see limits.ts); time to the first query, and for every query to arrive
// in full once it has begun; queries per connection, lifetime, idle time, and
// query size. While an answer waits to be sent, no more queries are read, and
// the client has TCP_DRAIN_MS to take it, so a client that sends without
// reading holds at most one small socket buffer of answers, and a slot for no
// more than that. Buffers are kept small: at most about 26 KiB a connection,
// about 100 MB with every connection in use.
const TCP_FIRST_QUERY_MS = 2000;
/** Time for the client to take answers that wait to be sent (once the socket buffer is full). */
const TCP_DRAIN_MS = 2000;
/** Socket buffer size each way (Node's default is 64 KiB). */
const TCP_HIGH_WATER = 4096;
/** Queries received and not yet answered; a client that sends this much without reading answers is dropped. */
const TCP_MAX_UNREAD = 16 * 1024;
/** Answers not yet taken by the client. */
const TCP_MAX_UNSENT = 32 * 1024;
const TCP_MAX_QUERIES = 100;
const TCP_IDLE_MS = 10_000;
const TCP_LIFETIME_MS = 30_000;
/** A query is one question and an OPT record; anything this long is not one. */
const TCP_MAX_QUERY = 4096;

export async function startDnsServer(options: DnsServerOptions) {
	const log = options.log ?? console.log;
	// Errors that clients can trigger: never one log line per packet, and one
	// throttle per kind (CNAME lookups, UDP queries, sockets), so no kind hides another.
	const logError = throttledLogs(log);
	const { view } = options;
	const timers: NodeJS.Timeout[] = [];

	const lookups = new dns.promises.Resolver({ timeout: 2000, tries: 2 });
	const external = createTargetCache({
		async lookup(host, family) {
			try {
				const addresses = family === 'A' ? await lookups.resolve4(host, { ttl: true }) : await lookups.resolve6(host, { ttl: true });
				return { status: 'ok', addresses };
			} catch (error) {
				return MISSING.has((error as NodeJS.ErrnoException).code ?? '') ? { status: 'missing' } : { status: 'failed' };
			}
		}
	});

	let zone: (ZoneData & { source: Map<string, WebRecord[]> }) | null = null;
	/**
	 * DNS asks for emoji names in their ASCII (punycode) form, so 🐱.ergo arrives
	 * as xn--5o8h.ergo. Key the zone by that form; ASCII names map to themselves.
	 * Names without a DNS form of their own (see webName: an ASCII label starting
	 * xn--, an emoji that maps to other text, a DNS label over 63 characters) are
	 * left out, so no two names share a hostname.
	 */
	function dnsNames(names: Map<string, WebRecord[]>) {
		const out = new Map<string, WebRecord[]>();
		for (const [name, records] of names) {
			const ascii = webName(name);
			if (ascii) out.set(ascii, records);
		}
		return out;
	}
	let lastStatus = '';
	/** Logs only when the server switches between answering and SERVFAIL. */
	function report(status: string, message: string) {
		if (status === lastStatus) return;
		lastStatus = status;
		log(message);
	}
	/** The zone to answer from, or null (SERVFAIL) while the index cannot be trusted. */
	function current(): ZoneData | null {
		try {
			const names = view.activeNames();
			if (zone?.source !== names) {
				zone = { source: names, zones: options.zones, names: dnsNames(names), serial: Number(view.health().height), nameservers: options.nameservers, hostmaster: options.hostmaster, signer: options.signer, standbyKeys: options.standbyKeys ?? [], external };
			}
			if (lastStatus !== 'ok') report('ok', `DNS: serving ${names.size} active names at height ${zone.serial}.`);
			return zone;
		} catch (error) {
			report('fail', `DNS: answering SERVFAIL: ${(error as Error).message} ${view.health().lastError ?? ''}`.trim());
			return null;
		}
	}

	let refreshing = false;
	let soon: NodeJS.Timeout | null = null;
	async function refreshTargets() {
		if (refreshing || !zone) return;
		refreshing = true;
		try {
			await external.refresh(outsideTargets(zone.names, options.zones).slice(0, MAX_TARGETS));
		} catch (error) {
			logError('targets', `DNS: CNAME target lookups: ${(error as Error).message}`);
		} finally {
			refreshing = false;
			// Addresses that run out before the next pass are looked up again a second after
			// they do (when the upstream resolver has dropped them too), at most every 5 s.
			if (soon) clearTimeout(soon);
			soon = null;
			const next = external.nextExpiry();
			if (next !== null && next - Date.now() < 30_000) {
				soon = setTimeout(refreshTargets, Math.max(5000, next - Date.now() + 1000));
				soon.unref();
			}
		}
	}
	timers.push(setInterval(() => { current(); void refreshTargets(); }, 30_000));

	const udpLimit = createUdpLimiter(options.rate, options.slip ?? 2);
	// Each new signature is CPU on the one thread that also syncs the chain, so
	// signatures that are not cached have a budget; past it, answers are
	// truncated. UDP and TCP have one each: a spoofed UDP flood must not use up
	// the answers that validating resolvers get when they retry over TCP. One
	// network gets at most a tenth of either.
	const udpSign = createSignBudget(options.signRate);
	const tcpLimits = createTcpLimits({ rate: options.rate, signRate: options.signRate, maxConnections: options.tcp?.maxConnections });
	const firstQueryMs = options.tcp?.firstQueryMs ?? TCP_FIRST_QUERY_MS;
	const drainMs = options.tcp?.drainMs ?? TCP_DRAIN_MS;
	for (const timer of timers) timer.unref();

	function serveTcp(socket: net.Socket) {
		const address = socket.remoteAddress ?? '';
		let buffer: Buffer = Buffer.alloc(0);
		let answered = 0;
		let draining = false;
		const connection = tcpLimits.connect(address, {
			idle: () => buffer.length === 0 && socket.writableLength === 0,
			close: () => socket.destroy()
		});
		if (!connection) return socket.destroy();
		socket.once('close', connection.end);
		const canSign = () => tcpLimits.canSign(address);
		socket.on('error', () => socket.destroy());
		socket.setTimeout(TCP_IDLE_MS, () => socket.destroy());
		const lifetime = setTimeout(() => socket.destroy(), TCP_LIFETIME_MS);
		const firstQuery = setTimeout(() => socket.destroy(), firstQueryMs);
		// A query that has begun to arrive (even one byte of its length) must be
		// whole within firstQueryMs, so trickling bytes never holds a slot open.
		let partial: NodeJS.Timeout | null = null;
		const stopPartial = () => {
			if (partial) clearTimeout(partial);
			partial = null;
		};
		// Answers wait on the client: it must take them within drainMs. Reading a
		// few bytes now and then does not extend this, as it would the idle timeout.
		let late: NodeJS.Timeout | null = null;
		socket.once('close', () => { clearTimeout(lifetime); clearTimeout(firstQuery); stopPartial(); if (late) clearTimeout(late); });

		const answerQueries = () => {
			while (!draining && buffer.length >= 2) {
				const size = buffer.readUInt16BE(0);
				if (size > TCP_MAX_QUERY) return socket.destroy();
				if (buffer.length < 2 + size) return;
				clearTimeout(firstQuery);
				stopPartial();
				if (!tcpLimits.query(address)) return socket.destroy();
				const reply = handleMessage(buffer.subarray(2, 2 + size), 'tcp', current(), canSign, options.zones);
				buffer = buffer.subarray(2 + size);
				answered += 1;
				if (!reply || answered > TCP_MAX_QUERIES) return socket.destroy();
				connection.touch();
				const framed = Buffer.alloc(2 + reply.length);
				framed.writeUInt16BE(reply.length, 0);
				framed.set(reply, 2);
				if (!socket.write(framed)) {
					if (socket.writableLength > TCP_MAX_UNSENT) return socket.destroy();
					// Read nothing more until the client has taken the answers. Waiting
					// on the client is not a partial query: it has its own deadline.
					draining = true;
					stopPartial();
					socket.pause();
					late = setTimeout(() => socket.destroy(), drainMs);
					socket.once('drain', () => {
						if (late) clearTimeout(late);
						late = null;
						draining = false;
						socket.resume();
						work();
					});
				}
			}
		};
		const work = () => {
			try {
				answerQueries();
				if (buffer.length && !draining && !socket.destroyed) partial ??= setTimeout(() => socket.destroy(), firstQueryMs);
			} catch {
				socket.destroy();
			}
		};
		socket.on('data', (chunk: Buffer) => {
			buffer = buffer.length ? Buffer.concat([buffer, chunk]) : chunk;
			work();
			// Left over: at most one partial query, unless answers are waiting on the client.
			if (buffer.length > TCP_MAX_UNREAD) socket.destroy();
		});
	}

	const servers: (dgram.Socket | net.Server)[] = [];
	const closeAll = () => {
		for (const timer of timers) clearInterval(timer);
		if (soon) clearTimeout(soon);
		for (const server of servers) server.close();
	};
	try {
		for (const address of options.listen) {
			// `::` takes IPv6 only, so `0.0.0.0` and `::` can be listed together and
			// IPv4 clients never arrive as mapped addresses.
			const ipv6 = net.isIPv6(address);
			const udp = dgram.createSocket(ipv6 ? { type: 'udp6', ipv6Only: true } : { type: 'udp4' });
			udp.on('message', (message, remote) => {
				// A datagram from port 0 cannot be answered (send would throw). Nothing
				// a client sends may take the process down.
				try {
					if (!remote.port) return;
					const limit = udpLimit(remote.address);
					if (limit === 'drop') return;
					// Over the limit, every few queries get an empty truncated answer, so a
					// resolver whose network is being spoofed still retries over TCP.
					const reply = limit === 'slip' ? slipResponse(message) : handleMessage(message, 'udp', current(), () => udpSign(remote.address), options.zones);
					if (reply) udp.send(reply, remote.port, remote.address, () => {});
				} catch (error) {
					logError('udp', `DNS UDP ${address}: ${(error as Error).message}`);
				}
			});
			await new Promise<void>((resolve, reject) => {
				udp.once('error', reject);
				udp.bind(options.port, address, () => { udp.off('error', reject); resolve(); });
			});
			servers.push(udp);
			udp.on('error', (error) => logError('socket', `DNS UDP ${address}: ${error.message}`));

			const tcp = net.createServer({ highWaterMark: TCP_HIGH_WATER }, serveTcp);
			await new Promise<void>((resolve, reject) => {
				tcp.once('error', reject);
				tcp.listen({ port: options.port, host: address, ipv6Only: ipv6 }, () => { tcp.off('error', reject); resolve(); });
			});
			servers.push(tcp);
			tcp.on('error', (error) => logError('socket', `DNS TCP ${address}: ${error.message}`));
		}
	} catch (error) {
		closeAll();
		throw error;
	}

	return {
		/** The zone being served, or null while answering SERVFAIL. */
		current,
		close: closeAll
	};
}
