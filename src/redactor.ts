import type { Finding, RedactResult } from "./types.ts";
import { PLACEHOLDER_RE } from "./detectors/common.ts";

interface Span {
	start: number;
	end: number;
	finding: Finding;
}

/**
 * Holds the mapping between real secret values and their placeholders for the
 * current session. In memory only: never persisted, never sent to the model.
 */
export class Vault {
	private byValue = new Map<string, string>();
	private byPlaceholder = new Map<string, string>();
	private counter = 0;

	get size(): number {
		return this.byValue.size;
	}

	/** Continue numbering after placeholders already present in the session history. */
	seedCounter(max: number): void {
		if (max > this.counter) this.counter = max;
	}

	clear(): void {
		this.byValue.clear();
		this.byPlaceholder.clear();
	}

	has(placeholder: string): boolean {
		return this.byPlaceholder.has(placeholder);
	}

	/** Previously redacted values, so they stay redacted even without surrounding context. */
	findingsIn(text: string): Finding[] {
		const out: Finding[] = [];
		for (const [value, placeholder] of this.byValue) {
			// Short or plain-word values ("lattice", "sample-app") are only redacted where a
			// detector finds them in context. Re-redacting them everywhere hit URLs and code.
			if (!isWorthPropagating(value)) continue;
			if (text.includes(value)) {
				const type = /\[REDACTED:([a-z0-9_]+)#/.exec(placeholder)?.[1] ?? "secret";
				out.push({ value, type, source: "vault", confidence: 1 });
			}
		}
		return out;
	}

	placeholderFor(value: string, type: string): string {
		const existing = this.byValue.get(value);
		if (existing) return existing;
		this.counter += 1;
		const safeType = type.toLowerCase().replace(/[^a-z0-9_]/g, "_").slice(0, 40) || "secret";
		const placeholder = `[REDACTED:${safeType}#${this.counter}]`;
		this.byValue.set(value, placeholder);
		this.byPlaceholder.set(placeholder, value);
		return placeholder;
	}

	/**
	 * Replace every occurrence of every finding. Works on spans of the original
	 * text so overlapping findings and repeated values are handled in one pass.
	 */
	redact(text: string, findings: Finding[]): RedactResult {
		if (findings.length === 0) return { text, count: 0, types: [], values: [] };

		// Collect every occurrence of every distinct value.
		const best = new Map<string, Finding>();
		for (const f of findings) {
			if (!f.value) continue;
			const prev = best.get(f.value);
			if (!prev || f.confidence > prev.confidence) best.set(f.value, f);
		}

		// Only replace whole tokens: a value that starts/ends with a word character must not be
		// glued to another word character (so "correct" never turns "correctly" into a placeholder).
		const isWord = (c: string | undefined) => c !== undefined && /[A-Za-z0-9_]/.test(c);
		const spans: Span[] = [];
		for (const f of best.values()) {
			let from = 0;
			while (from <= text.length) {
				const idx = text.indexOf(f.value, from);
				if (idx === -1) break;
				const end = idx + f.value.length;
				const okStart = !isWord(f.value[0]) || !isWord(text[idx - 1]);
				const okEnd = !isWord(f.value[f.value.length - 1]) || !isWord(text[end]);
				if (okStart && okEnd) {
					spans.push({ start: idx, end, finding: f });
					from = end;
				} else {
					from = idx + 1;
				}
			}
		}
		if (spans.length === 0) return { text, count: 0, types: [], values: [] };

		// Never touch text that is already one of our placeholders.
		const protectedRanges: Array<[number, number]> = [];
		for (const m of text.matchAll(PLACEHOLDER_RE)) {
			if (m.index !== undefined) protectedRanges.push([m.index, m.index + m[0].length]);
		}
		const overlapsProtected = (s: Span) => protectedRanges.some(([a, b]) => s.start < b && s.end > a);

		// Prefer earlier, then longer spans; drop anything overlapping a chosen span.
		spans.sort((a, b) => a.start - b.start || b.end - b.start - (a.end - a.start));
		const chosen: Span[] = [];
		for (const s of spans) {
			if (overlapsProtected(s)) continue;
			const last = chosen[chosen.length - 1];
			if (last && s.start < last.end) {
				// Overlap: merge into one span covering both so no fragment of either leaks.
				if (s.end > last.end) {
					const longer = s.end - s.start > last.end - last.start ? s : last;
					const start = last.start;
					const end = s.end;
					chosen[chosen.length - 1] = {
						start,
						end,
						finding: { ...longer.finding, value: text.slice(start, end) },
					};
				}
				continue;
			}
			chosen.push(s);
		}

		let out = "";
		let cursor = 0;
		const replacedValues = new Set<string>();
		const types = new Set<string>();
		for (const s of chosen) {
			out += text.slice(cursor, s.start);
			out += this.placeholderFor(s.finding.value, s.finding.type);
			cursor = s.end;
			replacedValues.add(s.finding.value);
			types.add(s.finding.type);
		}
		out += text.slice(cursor);

		return { text: out, count: replacedValues.size, types: [...types], values: [...replacedValues] };
	}

	/** Collect placeholders found in a string. */
	static placeholdersIn(text: string): string[] {
		const found = new Set<string>();
		for (const m of text.matchAll(PLACEHOLDER_RE)) found.add(m[0]);
		return [...found];
	}

	/** Swap placeholders back to their real values. Unknown placeholders are left as-is. */
	restore(text: string): { text: string; restored: number; unknown: string[] } {
		let restored = 0;
		const unknown = new Set<string>();
		const out = text.replace(PLACEHOLDER_RE, (ph) => {
			const value = this.byPlaceholder.get(ph);
			if (value === undefined) {
				unknown.add(ph);
				return ph;
			}
			restored++;
			return value;
		});
		return { text: out, restored, unknown: [...unknown] };
	}
}

/** Values strong enough to redact everywhere they reappear in the session. */
function isWorthPropagating(value: string): boolean {
	if (value.length < 8) return false;
	if (/^[A-Za-z]+(?:[-_ .][A-Za-z]+)*$/.test(value)) return false; // words / slugs, no digits or symbols
	return true;
}

/** Highest placeholder number in a blob of text (used to seed the counter on resume). */
export function maxPlaceholderNumber(text: string): number {
	let max = 0;
	for (const m of text.matchAll(PLACEHOLDER_RE)) {
		const n = Number(m[2]);
		if (n > max) max = n;
	}
	return max;
}
