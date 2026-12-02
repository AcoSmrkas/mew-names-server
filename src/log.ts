/**
 * A log for errors that clients can trigger: the first one is written, then at
 * most one line per interval, with the number left out in between. No timers.
 */
export function throttledLog(log: (line: string) => void, intervalMs = 60_000, now: () => number = Date.now) {
	let lastAt = -Infinity;
	let skipped = 0;
	return (line: string) => {
		const at = now();
		if (at - lastAt < intervalMs) {
			skipped += 1;
			return;
		}
		lastAt = at;
		log(skipped ? `${line} (${skipped} more since the last line)` : line);
		skipped = 0;
	};
}
