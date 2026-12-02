/**
 * Name rules for Mew Names (`.erg` and `.ergo`), as Registrar V6 applies them.
 * No side effects: usable from a server, a wallet or a browser.
 */
export const DOMAIN_SUFFIXES = ['.erg', '.ergo'] as const;
export const MIN_LABEL_LENGTH = 1;
export const MAX_LABEL_LENGTH = 63;

/**
 * The Registrar V6 label rule. A character is a-z, 0-9, an inner hyphen or an
 * emoji from U+1F000-U+1FFFF (four UTF-8 bytes, F0 9F xx xx), except
 * U+1F100-U+1F16F and U+1F190 (digits with stops, parenthesized, circled and
 * squared letters, which NFKC maps to letters or digits) and U+1FB00-U+1FBFF
 * (Symbols for Legacy Computing, whose segmented digits look like 0-9). No
 * other Unicode, so letters from other
 * scripts that look like a-z cannot occur. Length is counted in characters
 * (code points), as the contracts count it.
 */
const LABEL_PATTERN =
	/^(?!-)(?:[a-z0-9-]|[\u{1F000}-\u{1F0FF}\u{1F170}-\u{1F18F}\u{1F191}-\u{1FAFF}\u{1FC00}-\u{1FFFF}])+(?<!-)$/u;

/** Characters in a label: an emoji counts as one. */
export const labelCharacters = (label: string) => [...label].length;

export const validLabel = (label: string) =>
	LABEL_PATTERN.test(label) && labelCharacters(label) >= MIN_LABEL_LENGTH && labelCharacters(label) <= MAX_LABEL_LENGTH;

/** Whether a normalized name follows the Registrar V6 rule. */
export const validV6Name = (name: string) => {
	const suffix = DOMAIN_SUFFIXES.find((item) => name.endsWith(item));
	return Boolean(suffix) && validLabel(name.slice(0, -suffix!.length));
};

/**
 * Emoji whose DNS form (UTS #46, as in browsers and Node) maps back to the same
 * emoji, taken from Node 22's domainToASCII and domainToUnicode (the Ada 2.9 URL
 * library) and frozen here, so DNS answers are the same on every Node version. Its IDNA data
 * stops at Unicode 15.1, so newer emoji (U+1FAE9, U+1FA89...) are not in the
 * table; adding them is a deliberate change (see name.test.ts). The
 * rest of U+1F000-U+1FFFF is unassigned, not valid in DNS, maps to other text
 * (U+1F130 to "a"), so it would share a hostname with another name, or is not
 * a valid V6 label character (U+1F100-U+1F16F, U+1F190 and U+1FB00-U+1FBFF,
 * where U+1FBF1 maps to "1").
 */
const WEB_EMOJI: [number, number][] = [
	[0x1f000, 0x1f02b], [0x1f030, 0x1f093], [0x1f0a0, 0x1f0ae], [0x1f0b1, 0x1f0bf], [0x1f0c1, 0x1f0cf],
	[0x1f0d1, 0x1f0f5], [0x1f170, 0x1f18f],
	[0x1f191, 0x1f1ad], [0x1f1e6, 0x1f1ff], [0x1f260, 0x1f265], [0x1f300, 0x1f6d7], [0x1f6dc, 0x1f6ec],
	[0x1f6f0, 0x1f6fc], [0x1f700, 0x1f776], [0x1f77b, 0x1f7d9], [0x1f7e0, 0x1f7eb], [0x1f7f0, 0x1f7f0],
	[0x1f800, 0x1f80b], [0x1f810, 0x1f847], [0x1f850, 0x1f859], [0x1f860, 0x1f887], [0x1f890, 0x1f8ad],
	[0x1f8b0, 0x1f8b1], [0x1f900, 0x1fa53], [0x1fa60, 0x1fa6d], [0x1fa70, 0x1fa7c], [0x1fa80, 0x1fa88],
	[0x1fa90, 0x1fabd], [0x1fabf, 0x1fac5], [0x1face, 0x1fadb], [0x1fae0, 0x1fae8], [0x1faf0, 0x1faf8]
];
const webEmoji = (codePoint: number) => WEB_EMOJI.some(([low, high]) => codePoint >= low && codePoint <= high);

/** Punycode (RFC 3492) of a label, without the xn-- prefix. */
export function punycode(label: string): string {
	const [base, tMin, tMax, skew, damp] = [36, 1, 26, 38, 700];
	const codePoints = [...label].map((character) => character.codePointAt(0)!);
	const digit = (value: number) => String.fromCharCode(value < 26 ? 97 + value : 22 + value);
	const adapt = (delta: number, points: number, first: boolean) => {
		delta = first ? Math.floor(delta / damp) : delta >> 1;
		delta += Math.floor(delta / points);
		let k = 0;
		for (; delta > ((base - tMin) * tMax) >> 1; k += base) delta = Math.floor(delta / (base - tMin));
		return k + Math.floor(((base - tMin + 1) * delta) / (delta + skew));
	};
	const basic = codePoints.filter((point) => point < 0x80);
	let output = String.fromCharCode(...basic) + (basic.length ? '-' : '');
	let [n, delta, bias, handled] = [0x80, 0, 72, basic.length];
	while (handled < codePoints.length) {
		const next = Math.min(...codePoints.filter((point) => point >= n));
		delta += (next - n) * (handled + 1);
		n = next;
		for (const point of codePoints) {
			if (point < n) delta++;
			if (point !== n) continue;
			let q = delta;
			for (let k = base; ; k += base) {
				const t = k <= bias ? tMin : k >= bias + tMax ? tMax : k - bias;
				if (q < t) break;
				output += digit(t + ((q - t) % (base - t)));
				q = Math.floor((q - t) / (base - t));
			}
			output += digit(q);
			bias = adapt(delta, handled + 1, handled === basic.length);
			delta = 0;
			handled++;
		}
		delta++;
		n++;
	}
	return output;
}

/**
 * The DNS (ASCII) form of a V6 name, e.g. "🐱.erg" -> "xn--5o8h.erg", or null
 * when it has none that is its own: a label starting "xn--" (that is another
 * name's DNS form), an emoji outside WEB_EMOJI, or a DNS label over 63
 * characters (about 15 to 56 emoji). Such names can exist on chain but get no
 * DNS.
 */
export function webName(name: string): string | null {
	if (!validV6Name(name)) return null;
	const suffix = DOMAIN_SUFFIXES.find((item) => name.endsWith(item))!;
	const label = name.slice(0, -suffix.length);
	if (label.startsWith('xn--')) return null;
	const characters = [...label];
	if (characters.every((character) => character.length === 1)) return name;
	if (!characters.every((character) => character.length === 1 || webEmoji(character.codePointAt(0)!))) return null;
	const ascii = `xn--${punycode(label)}`;
	return ascii.length <= MAX_LABEL_LENGTH ? `${ascii}${suffix}` : null;
}

/**
 * Trimmed and lowercased, without emoji variation selectors (U+FE0E, U+FE0F):
 * keyboards add them to some emoji, and the name is the same without them.
 */
export const canonicalName = (value: string) => value.trim().toLowerCase().replace(/[\uFE0E\uFE0F]/gu, '');
