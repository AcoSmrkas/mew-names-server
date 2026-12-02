/**
 * Per-client limits for the nameserver.
 *
 * UDP answers can be spoofed toward a victim, so each source network gets a
 * small token bucket: a /24 for IPv4, a /56 for IPv6. One IPv6 site (a /48,
 * which holds 256 /56s) is also limited as a whole, at twice a network's
 * rate. TCP clients cannot spoof, so they get more, with the same split.
 * Signatures have a budget for UDP and one for TCP, and no one network (/24,
 * or /48 for IPv6) can take more than a tenth of either.
 *
 * The buckets are a fixed array. A keyed hash (SipHash-2-4, with a random key
 * per process) picks a network's bucket: there is no table to fill, and
 * nobody can aim at the bucket of a given network. Networks that share a
 * bucket share its rate.
 */
import { randomBytes } from 'node:crypto';

export const BUCKETS = 65_536;

// ------------------------------------------------------------ addresses

const octets = new Uint8Array(4);
const groups = new Uint16Array(8);
const parsed = new Uint16Array(8);

/** Reads a dotted IPv4 address from `start` to `end` into `out` at `at`. */
function readV4(address: string, start: number, end: number, out: Uint8Array, at: number): boolean {
	let part = 0;
	let value = 0;
	let digits = 0;
	for (let i = start; i <= end; i += 1) {
		const code = i < end ? address.charCodeAt(i) : 46;
		if (code >= 48 && code <= 57) {
			// No leading zeros (Node never writes them; "01" would be ambiguous).
			if (digits === 1 && value === 0) return false;
			value = value * 10 + code - 48;
			digits += 1;
			if (value > 255) return false;
		} else if (code === 46 && digits > 0 && part < 4) {
			out[at + part] = value;
			part += 1;
			value = 0;
			digits = 0;
		} else {
			return false;
		}
	}
	return part === 4;
}

/** Reads an IPv6 address (a zone id after % is ignored) into `groups`. */
function readV6(address: string): boolean {
	let end = address.indexOf('%');
	if (end < 0) end = address.length;
	let count = 0;
	let gap = -1;
	let i = 0;
	if (address.charCodeAt(0) === 58) {
		if (address.charCodeAt(1) !== 58) return false;
		gap = 0;
		i = 2;
	}
	while (i < end) {
		let value = 0;
		let digits = 0;
		let j = i;
		for (; j < end; j += 1) {
			const code = address.charCodeAt(j);
			const digit = code >= 48 && code <= 57 ? code - 48 : code >= 97 && code <= 102 ? code - 87 : code >= 65 && code <= 70 ? code - 55 : -1;
			if (digit < 0) break;
			value = value * 16 + digit;
			digits += 1;
		}
		if (j < end && address.charCodeAt(j) === 46) {
			// An IPv4 address in the last 32 bits.
			if (count > 6 || !readV4(address, i, end, octets, 0)) return false;
			parsed[count++] = (octets[0] << 8) | octets[1];
			parsed[count++] = (octets[2] << 8) | octets[3];
			i = end;
			break;
		}
		if (digits === 0 || digits > 4 || count === 8) return false;
		parsed[count++] = value;
		if (j === end) {
			i = j;
			break;
		}
		if (address.charCodeAt(j) !== 58) return false;
		if (address.charCodeAt(j + 1) === 58) {
			if (gap >= 0) return false;
			gap = count;
			i = j + 2;
		} else {
			i = j + 1;
			if (i === end) return false;
		}
	}
	if (gap < 0) {
		if (count !== 8) return false;
		groups.set(parsed);
		return true;
	}
	if (count > 7) return false;
	groups.fill(0);
	for (let n = 0; n < gap; n += 1) groups[n] = parsed[n];
	const tail = count - gap;
	for (let n = 0; n < tail; n += 1) groups[8 - tail + n] = parsed[gap + n];
	return true;
}

/**
 * Parses a client address: 4 (IPv4, or IPv4-mapped IPv6) with the first three
 * octets in `octets`, 6 with the eight groups in `groups`, 0 if it is not an
 * IP address.
 */
function parseAddress(address: string): 0 | 4 | 6 {
	if (!address.includes(':')) return readV4(address, 0, address.length, octets, 0) ? 4 : 0;
	if (!readV6(address)) return 0;
	if (groups[0] === 0 && groups[1] === 0 && groups[2] === 0 && groups[3] === 0 && groups[4] === 0 && groups[5] === 0xffff) {
		octets[0] = groups[6] >> 8;
		octets[1] = groups[6] & 0xff;
		octets[2] = groups[7] >> 8;
		return 4;
	}
	return 6;
}

const hex4 = (value: number) => value.toString(16).padStart(4, '0');

/** The client network a bucket is picked for: /24 for IPv4, /56 for IPv6. */
export function networkOf(address: string): string {
	const family = parseAddress(address);
	if (family === 4) return `${octets[0]}.${octets[1]}.${octets[2]}`;
	if (family === 6) return `${hex4(groups[0])}:${hex4(groups[1])}:${hex4(groups[2])}:${(groups[3] >> 8).toString(16).padStart(2, '0')}`;
	return address;
}

/** The site of a client: its /48 for IPv6; for IPv4, its /24 (as networkOf). */
export function siteOf(address: string): string {
	const family = parseAddress(address);
	if (family === 6) return `${hex4(groups[0])}:${hex4(groups[1])}:${hex4(groups[2])}`;
	return networkOf(address);
}

/** Whether the address is IPv6 (not IPv4-mapped), so its /48 is limited too. */
export const isIpv6Client = (address: string) => parseAddress(address) === 6;

// ------------------------------------------------------------ SipHash-2-4

/**
 * SipHash-2-4 of `length` bytes of `data` under a 128-bit key (four
 * little-endian 32-bit words). Returns the low 32 bits of the hash and, with
 * `out`, writes [low, high] there. 64-bit words are kept as pairs of 32-bit
 * halves.
 */
export function sipHash24(key: Uint32Array, data: Uint8Array, length = data.length, out?: Uint32Array): number {
	let v0l = key[0] ^ 0x70736575, v0h = key[1] ^ 0x736f6d65;
	let v1l = key[2] ^ 0x6e646f6d, v1h = key[3] ^ 0x646f7261;
	let v2l = key[0] ^ 0x6e657261, v2h = key[1] ^ 0x6c796765;
	let v3l = key[2] ^ 0x79746573, v3h = key[3] ^ 0x74656462;
	let sum = 0;
	let t = 0;
	const whole = length - (length % 8);
	// Each step: a message word with 2 rounds; the last word holds the length
	// byte; then 4 rounds to finish.
	const steps = whole / 8 + 2;
	for (let step = 0; step < steps; step += 1) {
		let ml = 0;
		let mh = 0;
		let rounds = 2;
		const word = step < steps - 1;
		if (step < steps - 2) {
			const i = step * 8;
			ml = data[i] | (data[i + 1] << 8) | (data[i + 2] << 16) | (data[i + 3] << 24);
			mh = data[i + 4] | (data[i + 5] << 8) | (data[i + 6] << 16) | (data[i + 7] << 24);
		} else if (word) {
			mh = (length & 0xff) << 24;
			for (let i = whole; i < length; i += 1) {
				const shift = (i - whole) * 8;
				if (shift < 32) ml |= data[i] << shift;
				else mh |= data[i] << (shift - 32);
			}
		} else {
			rounds = 4;
			v2l ^= 0xff;
		}
		if (word) {
			v3l ^= ml;
			v3h ^= mh;
		}
		for (let round = 0; round < rounds; round += 1) {
			// v0 += v1; v1 <<<= 13; v1 ^= v0; v0 <<<= 32
			sum = (v0l >>> 0) + (v1l >>> 0); v0h = (v0h + v1h + (sum > 0xffffffff ? 1 : 0)) | 0; v0l = sum | 0;
			t = (v1h << 13) | (v1l >>> 19); v1l = (v1l << 13) | (v1h >>> 19); v1h = t;
			v1l ^= v0l; v1h ^= v0h;
			t = v0l; v0l = v0h; v0h = t;
			// v2 += v3; v3 <<<= 16; v3 ^= v2
			sum = (v2l >>> 0) + (v3l >>> 0); v2h = (v2h + v3h + (sum > 0xffffffff ? 1 : 0)) | 0; v2l = sum | 0;
			t = (v3h << 16) | (v3l >>> 16); v3l = (v3l << 16) | (v3h >>> 16); v3h = t;
			v3l ^= v2l; v3h ^= v2h;
			// v0 += v3; v3 <<<= 21; v3 ^= v0
			sum = (v0l >>> 0) + (v3l >>> 0); v0h = (v0h + v3h + (sum > 0xffffffff ? 1 : 0)) | 0; v0l = sum | 0;
			t = (v3h << 21) | (v3l >>> 11); v3l = (v3l << 21) | (v3h >>> 11); v3h = t;
			v3l ^= v0l; v3h ^= v0h;
			// v2 += v1; v1 <<<= 17; v1 ^= v2; v2 <<<= 32
			sum = (v2l >>> 0) + (v1l >>> 0); v2h = (v2h + v1h + (sum > 0xffffffff ? 1 : 0)) | 0; v2l = sum | 0;
			t = (v1h << 17) | (v1l >>> 15); v1l = (v1l << 17) | (v1h >>> 15); v1h = t;
			v1l ^= v2l; v1h ^= v2h;
			t = v2l; v2l = v2h; v2h = t;
		}
		if (word) {
			v0l ^= ml;
			v0h ^= mh;
		}
	}
	const low = (v0l ^ v1l ^ v2l ^ v3l) >>> 0;
	if (out) {
		out[0] = low;
		out[1] = (v0h ^ v1h ^ v2h ^ v3h) >>> 0;
	}
	return low;
}

// ------------------------------------------------------------ buckets

export type Buckets = { key: Uint32Array; tokens: Float64Array; at: Float64Array };

/** BUCKETS token buckets, all full, and a new random 128-bit key. */
export function createBuckets(): Buckets {
	const bytes = randomBytes(16);
	const key = Uint32Array.from([0, 4, 8, 12], (at) => bytes.readUInt32LE(at));
	return { key, tokens: new Float64Array(BUCKETS), at: new Float64Array(BUCKETS) };
}

const message = new Uint8Array(8);
const view = new DataView(message.buffer);

/**
 * The bucket of a client's network (/24 or /56) or site (/48 for IPv6). The
 * network goes into the hash as a tag byte and its prefix bits; anything that
 * is not an IP address shares one bucket.
 */
export function slotOf(buckets: Buckets, address: string, scope: 'network' | 'site' = 'network'): number {
	return slotFor(buckets, parseAddress(address), scope);
}

/**
 * The buckets of a client's network and, for IPv6, of its site (-1 for
 * IPv4), from one parse of the address.
 */
export function slotsOf(buckets: Buckets, address: string): [network: number, site: number] {
	const family = parseAddress(address);
	const network = slotFor(buckets, family, 'network');
	return [network, family === 6 ? slotFor(buckets, family, 'site') : -1];
}

/** The bucket for the address parseAddress read last. */
function slotFor(buckets: Buckets, family: 0 | 4 | 6, scope: 'network' | 'site'): number {
	if (family === 4) {
		view.setUint32(0, 0x04000000);
		view.setUint32(4, (octets[0] << 16) | (octets[1] << 8) | octets[2]);
	} else if (family === 6) {
		view.setUint32(0, ((scope === 'site' ? 0x30 : 0x06) << 24) | (groups[0] << 8) | (groups[1] >> 8));
		view.setUint32(4, (((groups[1] & 0xff) << 24) | (groups[2] << 8) | (scope === 'site' ? 0 : groups[3] >> 8)) >>> 0);
	} else {
		view.setUint32(0, 0);
		view.setUint32(4, 0);
	}
	return sipHash24(buckets.key, message, 8) % BUCKETS;
}

/** The tokens in bucket `slot` at `now` (`rate` a second, burst 2x). A bucket never used has `at` 0, so it starts full. */
const tokensIn = (buckets: Buckets, slot: number, rate: number, now: number) => Math.min(rate * 2, buckets.tokens[slot] + (Math.max(0, now - buckets.at[slot]) / 1000) * rate);

/** Whether bucket `slot` has a token, without taking it. */
export const hasToken = (buckets: Buckets, slot: number, rate: number, now = Date.now()) => tokensIn(buckets, slot, rate, now) >= 1;

/** Takes one token from bucket `slot` (`rate` a second, burst 2x); false when it is empty. */
export function take(buckets: Buckets, slot: number, rate: number, now = Date.now()) {
	const tokens = tokensIn(buckets, slot, rate, now);
	buckets.at[slot] = now;
	const allowed = tokens >= 1;
	buckets.tokens[slot] = allowed ? tokens - 1 : tokens;
	return allowed;
}

/**
 * One token bucket: `rate` a second, burst 2x. Returns a function that takes a
 * token (false when empty); its `available` says whether one is there without
 * taking it.
 */
export function tokenBucket(rate: number) {
	let tokens = rate * 2;
	let at = Date.now();
	const refill = (now: number) => {
		tokens = Math.min(rate * 2, tokens + (Math.max(0, now - at) / 1000) * rate);
		at = now;
	};
	const takeToken = (now = Date.now()) => {
		refill(now);
		if (tokens < 1) return false;
		tokens -= 1;
		return true;
	};
	return Object.assign(takeToken, {
		available(now = Date.now()) {
			refill(now);
			return tokens >= 1;
		}
	});
}

/**
 * Takes a token from the network's bucket and, for IPv6 (`site` not -1), from
 * the site's at `siteRate`. Both are checked before either is taken, so a
 * refused query costs nothing. Returns the bucket that refused, or -1.
 */
function takeBoth(buckets: Buckets, network: number, site: number, rate: number, siteRate: number, now: number): number {
	if (!hasToken(buckets, network, rate, now)) return network;
	if (site >= 0 && !hasToken(buckets, site, siteRate, now)) return site;
	take(buckets, network, rate, now);
	if (site >= 0) take(buckets, site, siteRate, now);
	return -1;
}

// ------------------------------------------------------------ signing

/**
 * A signing budget: `signRate` signatures a second for all clients together
 * (burst 2x), of which one network (/24, or /48 for IPv6) gets at most a
 * tenth. Returns a function that says whether a signature for this client may
 * be made now, and takes it; the share and the budget are both checked before
 * either is taken.
 */
export function createSignBudget(signRate: number) {
	const shares = createBuckets();
	const all = tokenBucket(signRate);
	const shareRate = Math.max(1, signRate / 10);
	return (address: string, now = Date.now()) => {
		const share = slotOf(shares, address, 'site');
		if (!hasToken(shares, share, shareRate, now) || !all.available(now)) return false;
		return take(shares, share, shareRate, now) && all(now);
	};
}

// ------------------------------------------------------------ UDP

/**
 * UDP queries per network (`rate` a second, burst 2x) and per IPv6 site (/48,
 * twice that). Of the queries over the limit, every `slip`-th gets an empty
 * truncated answer ('slip'), so a resolver whose network is being spoofed
 * still learns to retry over TCP; the others get nothing ('drop'). `slip` 0
 * drops them all.
 */
export function createUdpLimiter(rate: number, slip: number) {
	const buckets = createBuckets();
	const limited = new Uint32Array(BUCKETS);
	return (address: string, now = Date.now()): 'answer' | 'slip' | 'drop' => {
		const [network, site] = slotsOf(buckets, address);
		const refused = takeBoth(buckets, network, site, rate, rate * 2, now);
		if (refused < 0) return 'answer';
		limited[refused] += 1;
		return slip > 0 && limited[refused] % slip === 0 ? 'slip' : 'drop';
	};
}

// ------------------------------------------------------------ TCP

/** Open TCP connections per client network (/24 or /56). */
export const TCP_MAX_PER_NETWORK = 8;
/** Open TCP connections per IPv6 site (/48). */
export const TCP_MAX_PER_SITE = 16;
/** Open TCP connections in all, over every listen address. */
export const TCP_MAX_CONNECTIONS = 4096;
/** How many of the least recently active connections are looked at for one to close. */
const EVICT_SCAN = 64;

/** What the limits need from an open TCP connection. */
export type TcpConnection = {
	/** No partial query read and no answer waiting to be sent. */
	idle(): boolean;
	close(): void;
};

type TcpEntry = { keys: string[]; sets: Set<TcpEntry>[]; connection: TcpConnection; ended: boolean };

/**
 * TCP limits: connections and queries per client network (/24 or /56: 8, and
 * 5x the UDP rate) and per IPv6 site (/48: 16, and 10x the UDP rate), and
 * new signatures: `signRate` a second for all clients, of which one network
 * (/24, or /48 for IPv6) gets at most a tenth (see createSignBudget).
 *
 * When a network, a site or the whole server is full, the least recently
 * active idle connection in it is closed to make room; only when none of
 * those is idle is the new connection refused.
 */
export function createTcpLimits(options: { rate: number; signRate: number; maxConnections?: number }) {
	const groups = new Map<string, Set<TcpEntry>>();
	const all = new Set<TcpEntry>();
	const maxConnections = options.maxConnections ?? TCP_MAX_CONNECTIONS;
	const queries = createBuckets();
	const canSign = createSignBudget(options.signRate);
	const end = (entry: TcpEntry) => {
		if (entry.ended) return;
		entry.ended = true;
		for (const set of entry.sets) set.delete(entry);
		entry.keys.forEach((key, n) => entry.sets[n].size === 0 && groups.delete(key));
	};
	/** The least recently active idle connection in `set`, looking at no more than EVICT_SCAN. */
	const oldestIdle = (set: Set<TcpEntry>) => {
		let looked = 0;
		for (const entry of set) {
			if (looked++ >= EVICT_SCAN) break;
			if (entry.connection.idle()) return entry;
		}
		return null;
	};
	return {
		/**
		 * Counts a new connection. When its network, site or the server is full,
		 * closes the least recently active idle connection there; returns null
		 * when there is none. `touch` marks the connection active.
		 */
		connect(address: string, connection: TcpConnection = { idle: () => false, close() {} }): { end(): void; touch(): void } | null {
			const keys = [`n ${networkOf(address)}`];
			if (isIpv6Client(address)) keys.push(`s ${siteOf(address)}`);
			const limits = [TCP_MAX_PER_NETWORK, TCP_MAX_PER_SITE];
			// Networks sit inside sites, sites inside the server: closing one connection
			// in the smallest full group makes room in every group around it.
			const sets = [...keys.map((key) => groups.get(key)), all];
			const full = sets.findIndex((set, n) => set !== undefined && set.size >= (n < keys.length ? limits[n] : maxConnections));
			if (full >= 0) {
				const victim = oldestIdle(sets[full]!);
				if (!victim) return null;
				end(victim);
				victim.connection.close();
			}
			const entry: TcpEntry = { keys, sets: [], connection, ended: false };
			for (const key of keys) {
				let set = groups.get(key);
				if (!set) groups.set(key, (set = new Set()));
				entry.sets.push(set);
			}
			entry.sets.push(all);
			for (const set of entry.sets) set.add(entry);
			return {
				end: () => end(entry),
				touch() {
					if (entry.ended) return;
					for (const set of entry.sets) {
						set.delete(entry);
						set.add(entry);
					}
				}
			};
		},
		/**
		 * Takes one query from the client's network, and from its site for IPv6.
		 * Both are checked before either is taken, so a refused query costs nothing.
		 */
		query(address: string, now = Date.now()) {
			const [network, site] = slotsOf(queries, address);
			return takeBoth(queries, network, site, options.rate * 5, options.rate * 10, now) < 0;
		},
		/**
		 * Whether a signature for this client may be made over TCP: its share and
		 * the TCP budget are both checked before either is taken.
		 */
		canSign,
		/** Connections open now (for tests). */
		get open() {
			return all.size;
		}
	};
}
