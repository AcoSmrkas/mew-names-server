import { describe, expect, it } from 'vitest';
import { throttledLog, throttledLogs } from '../src/log';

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

	it('throttles each kind of error on its own, so one kind never hides another', () => {
		let at = 0;
		const lines: string[] = [];
		const log = throttledLogs((line) => lines.push(line), 60_000, () => at);
		for (let n = 0; n < 1000; n += 1) log('udp', `DNS UDP: failed ${n}`);
		log('socket', 'DNS TCP: socket failed');
		log('targets', 'DNS: CNAME target lookups: failed');
		log('udp', 'DNS UDP: failed again');
		expect(lines).toEqual(['DNS UDP: failed 0', 'DNS TCP: socket failed', 'DNS: CNAME target lookups: failed']);
		at = 60_000;
		log('udp', 'DNS UDP: later');
		log('socket', 'DNS TCP: later');
		expect(lines.slice(3)).toEqual(['DNS UDP: later (1000 more since the last line)', 'DNS TCP: later']);
	});
});
