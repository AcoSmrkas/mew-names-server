import { describe, expect, it } from 'vitest';
import { throttledLog } from '../src/log';

describe('throttled log', () => {
	it('writes at most one line a minute and counts the lines it held back', () => {
		let at = 0;
		const lines: string[] = [];
		const log = throttledLog((line) => lines.push(line), 60_000, () => at);
		for (let n = 0; n < 1000; n += 1) log(`failed ${n}`);
		expect(lines).toEqual(['failed 0']);
		at = 59_999;
		log('still failing');
		expect(lines).toHaveLength(1);
		at = 60_000;
		log('failed again');
		expect(lines).toEqual(['failed 0', 'failed again (1000 more since the last line)']);
		at = 500_000;
		log('later');
		expect(lines.at(-1)).toBe('later');
	});
});
