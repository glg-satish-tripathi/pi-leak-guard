import type { RedactConfig } from "./config.ts";
import { detectHighEntropy } from "./detectors/entropy.ts";
import { detectKeyValues } from "./detectors/keyvalue.ts";
import type { KnownSecrets } from "./detectors/known.ts";
import { detectPatterns } from "./detectors/patterns.ts";
import type { CredSweeperEngine } from "./engines/credsweeper.ts";
import type { Vault } from "./redactor.ts";
import type { Finding, RedactResult, ScanOptions } from "./types.ts";

export interface ScanOutcome extends RedactResult {
	/** True when CredSweeper contributed to this scan. */
	engineUsed: boolean;
	/** Set when CredSweeper was wanted but failed; built-in results are still applied. */
	engineError?: string;
}

/** Pick a virtual file name so CredSweeper can apply the right rules. */
export function guessFileName(text: string, hint?: string): string {
	if (hint) {
		const base = hint.split(/[\\/]/).pop();
		if (base) return base;
	}
	const t = text.trimStart();
	if (/^[{[]/.test(t)) {
		try {
			JSON.parse(text);
			return "input.json";
		} catch {
			// fall through
		}
	}
	const lines = text.split(/\r?\n/).filter((l) => l.trim() && !l.trim().startsWith("#"));
	if (lines.length > 0 && lines.every((l) => /^\s*(export\s+)?[A-Za-z_][A-Za-z0-9_]*\s*=/.test(l))) return ".env";
	if (lines.length > 0 && lines.filter((l) => /^\s*[A-Za-z_][\w.-]*\s*:\s/.test(l)).length >= lines.length / 2) {
		return "input.yaml";
	}
	return "input.txt";
}

export class Scanner {
	/** Values the user allowed with `/redact allow` during this session. */
	readonly sessionAllow = new Set<string>();
	private compiledPatterns?: { source: string[]; res: RegExp[] };

	constructor(
		private readonly getConfig: () => RedactConfig,
		private readonly vault: Vault,
		private readonly known: KnownSecrets,
		private readonly engine: CredSweeperEngine,
	) {}

	private allowPatterns(cfg: RedactConfig): RegExp[] {
		const src = cfg.allowlist.patterns;
		if (this.compiledPatterns && this.compiledPatterns.source === src) return this.compiledPatterns.res;
		const res: RegExp[] = [];
		for (const p of src) {
			try {
				res.push(new RegExp(p));
			} catch {
				// invalid pattern: ignored (reported by /redact status)
			}
		}
		this.compiledPatterns = { source: src, res };
		return res;
	}

	private isAllowed(value: string, cfg: RedactConfig): boolean {
		if (this.sessionAllow.has(value)) return true;
		if (cfg.allowlist.values.includes(value)) return true;
		return this.allowPatterns(cfg).some((re) => re.test(value));
	}

	/** Fast, synchronous, built-in detectors only. */
	builtinFindings(text: string, opts: Pick<ScanOptions, "entropy">): Finding[] {
		const cfg = this.getConfig();
		const min = cfg.minSecretLength;
		const findings: Finding[] = [
			...this.vault.findingsIn(text),
			...this.known.detect(text),
			...detectPatterns(text, min),
			...detectKeyValues(text, min),
		];
		if (opts.entropy && cfg.entropy.enabled) {
			findings.push(...detectHighEntropy(text, { minLength: cfg.entropy.minLength, threshold: cfg.entropy.threshold }));
		}
		return findings.filter((f) => !this.isAllowed(f.value, cfg));
	}

	/** Whether the CredSweeper engine should be consulted for this scan. */
	private wantsEngine(cfg: RedactConfig): boolean {
		if (cfg.engine === "builtin") return false;
		if (cfg.engine === "credsweeper") return true;
		return this.engine.isUsable();
	}

	/** Full scan: built-in detectors plus CredSweeper when enabled. Returns redacted text. */
	async redact(text: string, opts: ScanOptions): Promise<ScanOutcome> {
		const cfg = this.getConfig();
		const findings = this.builtinFindings(text, opts);
		let engineUsed = false;
		let engineError: string | undefined;

		if (opts.useEngine && text.length >= 8 && this.wantsEngine(cfg)) {
			try {
				const extra = await this.engine.scan(text, guessFileName(text, opts.fileName));
				findings.push(...extra.filter((f) => !this.isAllowed(f.value, cfg)));
				engineUsed = true;
			} catch (err) {
				engineError = (err as Error).message;
			}
		}

		return { ...this.vault.redact(text, findings), engineUsed, engineError };
	}

	/** Built-in only, synchronous. Used for the per-request context safety net. */
	redactSync(text: string, opts: Pick<ScanOptions, "entropy">): RedactResult {
		return this.vault.redact(text, this.builtinFindings(text, opts));
	}
}
