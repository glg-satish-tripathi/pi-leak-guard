import { existsSync, readFileSync } from "node:fs";
import { isAbsolute, join } from "node:path";
import type { Finding } from "../types.ts";
import { isSensitiveKey, isUnlikelySecretValue, shannonEntropy, typeFromKey, unquote } from "./common.ts";

interface KnownSecret {
	value: string;
	type: string;
}

/**
 * Exact-match detector for secrets that already exist on this machine:
 * values of secret-looking environment variables and project dotenv files.
 * Values are kept in memory only and are never logged or persisted.
 */
export class KnownSecrets {
	private secrets: KnownSecret[] = [];
	private sources: string[] = [];

	get size(): number {
		return this.secrets.length;
	}

	get sourceList(): string[] {
		return [...this.sources];
	}

	load(opts: { env: boolean; dotenvFiles: string[]; cwd: string; minLength: number }): void {
		const byValue = new Map<string, KnownSecret>();
		this.sources = [];

		const add = (key: string, raw: string, requireSensitiveKey: boolean) => {
			const value = unquote(raw.trim());
			if (value.length < Math.max(8, opts.minLength)) return;
			if (isUnlikelySecretValue(value, opts.minLength)) return;
			const sensitive = isSensitiveKey(key);
			// Non-sensitive keys only count when the value itself looks random.
			if (!sensitive && (requireSensitiveKey || shannonEntropy(value) < 3.5 || !/\d/.test(value))) return;
			// Never treat paths, plain URLs without credentials, or numbers as secrets.
			if (/^(\/|~\/|\.\/|[A-Za-z]:\\)/.test(value)) return;
			if (/^https?:\/\/[^@\s]+$/.test(value)) return;
			if (/^[\d.]+$/.test(value)) return;
			if (!byValue.has(value)) byValue.set(value, { value, type: typeFromKey(key) });
		};

		if (opts.env) {
			let count = 0;
			for (const [key, value] of Object.entries(process.env)) {
				if (!value) continue;
				const before = byValue.size;
				add(key, value, true);
				if (byValue.size > before) count++;
			}
			if (count) this.sources.push(`env (${count})`);
		}

		for (const file of opts.dotenvFiles) {
			const path = isAbsolute(file) ? file : join(opts.cwd, file);
			if (!existsSync(path)) continue;
			let content: string;
			try {
				content = readFileSync(path, "utf8");
			} catch {
				continue;
			}
			const before = byValue.size;
			for (const line of content.split(/\r?\n/)) {
				const m = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*=\s*(.*?)\s*$/.exec(line);
				if (!m) continue;
				let raw = m[2];
				if (!/^["']/.test(raw)) raw = raw.replace(/\s+#.*$/, "");
				add(m[1], raw, false);
			}
			const added = byValue.size - before;
			if (added) this.sources.push(`${file} (${added})`);
		}

		// Longest first so overlapping values resolve to the most specific match.
		this.secrets = [...byValue.values()].sort((a, b) => b.value.length - a.value.length);
	}

	detect(text: string): Finding[] {
		const findings: Finding[] = [];
		for (const s of this.secrets) {
			if (text.includes(s.value)) {
				findings.push({ value: s.value, type: s.type, source: "known", confidence: 1 });
			}
		}
		return findings;
	}
}
