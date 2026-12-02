import { createHash } from 'node:crypto';
import { domainToASCII, domainToUnicode } from 'node:url';
import { describe, expect, it } from 'vitest';
import { canonicalName, labelCharacters, punycode, validV6Name, webName } from '../src/names/name';

/** A name as a user types it: canonical form, then the V6 rule. */
const valid = (value: string) => validV6Name(canonicalName(value));

describe('name rules', () => {
	it('trims and lowercases, keeping the suffix as typed', () => {
		expect(canonicalName('  ALICE.ERG  ')).toBe('alice.erg');
		expect(canonicalName('  ALICE.ERGO  ')).toBe('alice.ergo');
		expect(valid('  ALICE.ERG  ')).toBe(true);
	});

	it('rejects labels that could be visually ambiguous or malformed', () => {
		expect(valid('a--b.erg')).toBe(true);
		expect(valid('-alice.erg')).toBe(false);
		expect(valid('alice-.erg')).toBe(false);
		expect(valid('a_b.erg')).toBe(false);
		expect(valid('école.erg')).toBe(false);
		expect(valid('alice')).toBe(false);
	});

	it('accepts 1- and 2-character labels', () => {
		expect(valid('a.erg')).toBe(true);
		expect(valid('ab.ergo')).toBe(true);
		expect(valid('.erg')).toBe(false);
		expect(valid('-.erg')).toBe(false);
		expect(valid(`${'a'.repeat(63)}.erg`)).toBe(true);
		expect(valid(`${'a'.repeat(64)}.erg`)).toBe(false);
	});

	it('accepts emoji from U+1F000-U+1FFFF and counts each as one character', () => {
		expect(valid('\u{1F98A}.ergo')).toBe(true);
		expect(valid('mew\u{1F431}.erg')).toBe(true);
		expect(labelCharacters('\u{1F44D}\u{1F3FD}')).toBe(2);
		expect(valid(`${'\u{1F431}'.repeat(63)}.erg`)).toBe(true);
		expect(valid(`${'\u{1F431}'.repeat(64)}.erg`)).toBe(false);
	});

	it('drops emoji variation selectors, so a name has one spelling', () => {
		expect(canonicalName('\u{1F98A}\uFE0F.erg')).toBe('\u{1F98A}.erg');
		expect(valid('\u{1F98A}\uFE0F.erg')).toBe(true);
	});

	it('rejects other Unicode: look-alike letters, older symbols and joined emoji', () => {
		expect(valid('ex\u0430mple.erg')).toBe(false); // Cyrillic a
		expect(valid('ex\u{1D41A}mple.erg')).toBe(false); // mathematical bold a
		expect(valid('\u2764.erg')).toBe(false); // heart, U+2764
		expect(valid('\u{1F468}\u200D\u{1F469}.erg')).toBe(false); // zero-width joiner
		expect(validV6Name('\u{1F98A}.erg')).toBe(true);
		expect(validV6Name('\u{1F98A}.com')).toBe(false);
	});

	it('rejects Symbols for Legacy Computing (U+1FB00-U+1FBFF), as Registrar V6 does', () => {
		for (const codePoint of [0x1fb00, 0x1fb40, 0x1fb80, 0x1fbf1, 0x1fbff]) {
			expect(validV6Name(`${String.fromCodePoint(codePoint)}.erg`)).toBe(false);
			expect(valid(`ab${String.fromCodePoint(codePoint)}.erg`)).toBe(false);
		}
		expect(validV6Name('\u{1FAFF}.erg')).toBe(true);
		expect(validV6Name('\u{1FC00}.erg')).toBe(true);
		expect(validV6Name('\u{1F0FF}.erg')).toBe(true);
		expect(validV6Name('\u{1F191}.erg')).toBe(true);
		// Letter-like emoji stay valid.
		for (const name of ['🅰.erg', '🅱.erg', '🅾.erg', '🅿.erg', '🆗.erg', '🅰🅱🅾🅿🆗.ergo']) expect(validV6Name(name)).toBe(true);
		expect(webName('🅰.erg')).not.toBeNull();
	});
});

describe('letter and digit look-alikes', () => {
	it('rejects U+1F100-U+1F16F and U+1F190, as Registrar V6 does', () => {
		// 🄰🄻🄸🄲🄴 reads as "alice"; NFKC maps each to a letter or digits.
		expect(validV6Name('\u{1F130}\u{1F13B}\u{1F138}\u{1F132}\u{1F134}.erg')).toBe(false);
		for (const codePoint of [0x1f100, 0x1f10b, 0x1f12b, 0x1f12f, 0x1f13f, 0x1f140, 0x1f150, 0x1f169, 0x1f16a, 0x1f16f, 0x1f190]) {
			expect(validV6Name(`${String.fromCodePoint(codePoint)}.erg`)).toBe(false);
			expect(valid(`ab${String.fromCodePoint(codePoint)}.erg`)).toBe(false);
		}
		// Flags and squared words outside the range stay valid.
		for (const name of ['🇺🇸.erg', '🅰.erg', '🆎.erg', '🆑.erg', '🆗.erg']) expect(validV6Name(name)).toBe(true);
	});
});

describe('webName', () => {
	it('gives each valid name its own DNS form', () => {
		expect(webName('alice.erg')).toBe('alice.erg');
		expect(webName('🦊.ergo')).toBe('xn--9s9h.ergo');
		expect(webName('a🐱-b.erg')).toBe(`xn--${punycode('a🐱-b')}.erg`);
		expect(punycode('🐱🐶')).toBe('5o8hka');
		expect(webName('🇺🇸.erg')).toBe('xn--w77hd.erg');
	});

	it('refuses names that would share a hostname or have none', () => {
		// The DNS form of 🦊.ergo, registered as plain text.
		expect(webName('xn--9s9h.ergo')).toBeNull();
		// Symbols that DNS maps to text: 🄰 -> a, 🯱 -> 1 (not a valid V6 label either).
		expect(webName('\u{1F130}.erg')).toBeNull();
		expect(webName('\u{1FBF1}.erg')).toBeNull();
		// Unassigned.
		expect(webName('\u{1FFFD}.erg')).toBeNull();
		// DNS labels stop at 63 characters: 56 cats fit, 57 do not.
		expect(webName(`${'🐱'.repeat(56)}.erg`)).not.toBeNull();
		expect(webName(`${'🐱'.repeat(57)}.erg`)).toBeNull();
		expect(validV6Name(`${'🐱'.repeat(57)}.erg`)).toBe(true);
	});

	it('gives the same DNS forms on every Node version', () => {
		// webName uses a frozen table and its own punycode, never the runtime's IDNA data,
		// so DNS answers do not change with Node's version.
		const forms: string[] = [];
		for (let codePoint = 0x1f000; codePoint <= 0x1ffff; codePoint++) {
			const ascii = webName(`${String.fromCodePoint(codePoint)}.erg`);
			if (ascii) forms.push(`${codePoint.toString(16)} ${ascii}`);
		}
		expect(forms.length).toBe(2171);
		expect(createHash('sha256').update(forms.join('\n')).digest('hex')).toBe('813eb2f9f30cbe8db050c5045f650cb730c4f066f344d5624621d70e144d93ab');
	});

	// The table was taken from Node 22, whose domainToASCII comes from the Ada 2 URL
	// library. Later Ada versions carry newer IDNA data that maps more emoji; moving
	// to it would change which names get DNS, so it is a deliberate change.
	it.runIf(process.versions.ada?.startsWith('2.'))('matches the IDNA mapping of Ada 2 for every emoji code point', () => {
		// U+1F100-U+1F16F, U+1F190 and U+1FB00-U+1FBFF are not valid V6 label characters, so they have no DNS form.
		const differ: string[] = [];
		for (let codePoint = 0x1f000; codePoint <= 0x1ffff; codePoint++) {
			const name = `${String.fromCodePoint(codePoint)}.erg`;
			const ascii = domainToASCII(name);
			const excluded =
				(codePoint >= 0x1f100 && codePoint <= 0x1f16f) || codePoint === 0x1f190 || (codePoint >= 0x1fb00 && codePoint <= 0x1fbff);
			const runtime = !excluded && ascii !== '' && domainToUnicode(ascii) === name ? ascii : null;
			if (webName(name) !== runtime) differ.push(codePoint.toString(16));
		}
		expect(differ).toEqual([]);
	});
});

