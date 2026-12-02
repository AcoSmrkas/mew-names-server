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
import { throttledLog } from '../log';
import { webName } from '../names/name';
import type { WebRecord } from '../names/webRecords';
import { createTargetCache } from './targets';
import { handleMessage, outsideTargets, type Signer, type ZoneData } from './zone';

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
	/** UDP queries per second per client network (/24 or /56), burst 2x; TCP gets 5x per network. */
	rate: number;
	/** Signed answers per second for all clients together (UDP and TCP), burst 2x. */
	signRate: number;
	signer?: Signer;
	/** DNSKEY RDATA of keys published but not signing (during a key change). */
	standbyKeys?: Uint8Array[];
	log?: (line: string) => void;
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

// UDP answers can be spoofed toward a victim, so each source network gets a
// small token bucket: a /24 for IPv4, a /56 for IPv6. TCP clients cannot spoof,
// so they get a larger bucket per network. Both tables are bounded: once one is
// full, new networks share one overflow bucket (existing ones are kept) until
// the sweep drops networks that went quiet.
export const MAX_BUCKETS = 100_000;
/** Queries per second for all networks that arrive while a table is full. */
const OVERFLOW_RATE = 20;

/** The client network a UDP bucket is kept for: /24 for IPv4, /56 for IPv6. */
export function networkOf(address: string): string {
	if (net.isIPv4(address)) return address.split('.').slice(0, 3).join('.');
	if (address.startsWith('::ffff:') && net.isIPv4(address.slice(7))) return networkOf(address.slice(7));
	// First 56 bits of an IPv6 address: three full groups and half of the fourth.
	const [head, tail = ''] = address.split('::');
	const left = head ? head.split(':') : [];
	const right = tail ? tail.split(':') : [];
	const groups = [...left, ...new Array(Math.max(0, 8 - left.length - right.length)).fill('0'), ...right].map((group) => group.padStart(4, '0'));
	return `${groups.slice(0, 3).join(':')}:${groups[3].slice(0, 2)}`;
}

type Bucket = { tokens: number; at: number };
export type Buckets = { table: Map<string, Bucket>; overflow: Bucket };
export const createBuckets = (): Buckets => ({ table: new Map(), overflow: { tokens: OVERFLOW_RATE * 2, at: Date.now() } });

/** Takes one token for `key`; false when its bucket is empty. */
export function take(buckets: Buckets, key: string, rate: number) {
	const now = Date.now();
	let bucket = buckets.table.get(key);
	if (!bucket && buckets.table.size >= MAX_BUCKETS) {
		// A flood of (spoofed) new networks shares one small bucket.
		bucket = buckets.overflow;
		rate = OVERFLOW_RATE;
	} else if (!bucket) {
		bucket = { tokens: rate * 2, at: now };
		buckets.table.set(key, bucket);
	}
	bucket.tokens = Math.min(rate * 2, bucket.tokens + ((now - bucket.at) / 1000) * rate);
	bucket.at = now;
	if (bucket.tokens < 1) return false;
	bucket.tokens -= 1;
	return true;
}

// TCP: one handshake per client, so no spoofing, but each connection is bounded:
// connections per client network (/24 or /56), queries per connection, lifetime,
// idle time, and unread output (a client that sends without reading is dropped).
const TCP_MAX_CONNECTIONS = 200;
const TCP_MAX_PER_NETWORK = 8;
const TCP_MAX_QUERIES = 100;
const TCP_IDLE_MS = 10_000;
const TCP_LIFETIME_MS = 30_000;
const TCP_MAX_UNREAD = 256 * 1024;
const TCP_MAX_BUFFER = 66_000;

export async function startDnsServer(options: DnsServerOptions) {
	const log = options.log ?? console.log;
	// Errors that clients can trigger: never one log line per packet.
	const logError = throttledLog(log);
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
			report('ok', `DNS: serving ${names.size} active names at height ${zone.serial}.`);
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
			logError(`DNS: CNAME target lookups: ${(error as Error).message}`);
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

	const udpBuckets = createBuckets();
	const tcpBuckets = createBuckets();
	const allowed = (address: string) => take(udpBuckets, networkOf(address), options.rate);
	const allowedTcp = (network: string) => take(tcpBuckets, network, options.rate * 5);
	// Each signature is CPU on the one thread that also syncs the chain: one global
	// budget for signed answers over UDP and TCP. Past it, answers are truncated.
	const signing = createBuckets();
	const canSign = () => take(signing, 'all', options.signRate);
	timers.push(setInterval(() => {
		const cutoff = Date.now() - 60_000;
		for (const { table } of [udpBuckets, tcpBuckets]) for (const [key, bucket] of table) if (bucket.at < cutoff) table.delete(key);
	}, 15_000));
	for (const timer of timers) timer.unref();

	const perNetwork = new Map<string, number>();
	function serveTcp(socket: net.Socket) {
		const network = networkOf(socket.remoteAddress ?? '');
		const open = perNetwork.get(network) ?? 0;
		if (open >= TCP_MAX_PER_NETWORK) return socket.destroy();
		perNetwork.set(network, open + 1);
		socket.once('close', () => {
			const left = (perNetwork.get(network) ?? 1) - 1;
			if (left > 0) perNetwork.set(network, left);
			else perNetwork.delete(network);
		});
		socket.on('error', () => socket.destroy());
		socket.setTimeout(TCP_IDLE_MS, () => socket.destroy());
		const lifetime = setTimeout(() => socket.destroy(), TCP_LIFETIME_MS);
		socket.once('close', () => clearTimeout(lifetime));

		let buffer = Buffer.alloc(0);
		let answered = 0;
		socket.on('data', (chunk: Buffer) => {
			try {
				buffer = Buffer.concat([buffer, chunk]);
				if (buffer.length > TCP_MAX_BUFFER) return socket.destroy();
				while (buffer.length >= 2 && buffer.length >= 2 + buffer.readUInt16BE(0)) {
					const size = buffer.readUInt16BE(0);
					if (!allowedTcp(network)) return socket.destroy();
					const reply = handleMessage(buffer.subarray(2, 2 + size), 'tcp', current(), canSign, options.zones);
					buffer = buffer.subarray(2 + size);
					answered += 1;
					if (!reply || answered > TCP_MAX_QUERIES) return socket.destroy();
					const framed = Buffer.alloc(2 + reply.length);
					framed.writeUInt16BE(reply.length, 0);
					framed.set(reply, 2);
					socket.write(framed);
					if (socket.writableLength > TCP_MAX_UNREAD) return socket.destroy();
				}
			} catch {
				socket.destroy();
			}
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
			const udp = dgram.createSocket(net.isIPv6(address) ? 'udp6' : 'udp4');
			udp.on('message', (message, remote) => {
				// A datagram from port 0 cannot be answered (send would throw). Nothing
				// a client sends may take the process down.
				try {
					if (!remote.port || !allowed(remote.address)) return;
					const reply = handleMessage(message, 'udp', current(), canSign, options.zones);
					if (reply) udp.send(reply, remote.port, remote.address, () => {});
				} catch (error) {
					logError(`DNS UDP ${address}: ${(error as Error).message}`);
				}
			});
			await new Promise<void>((resolve, reject) => {
				udp.once('error', reject);
				udp.bind(options.port, address, () => { udp.off('error', reject); resolve(); });
			});
			servers.push(udp);
			udp.on('error', (error) => logError(`DNS UDP ${address}: ${error.message}`));

			const tcp = net.createServer(serveTcp);
			tcp.maxConnections = TCP_MAX_CONNECTIONS;
			await new Promise<void>((resolve, reject) => {
				tcp.once('error', reject);
				tcp.listen(options.port, address, () => { tcp.off('error', reject); resolve(); });
			});
			servers.push(tcp);
			tcp.on('error', (error) => logError(`DNS TCP ${address}: ${error.message}`));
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
