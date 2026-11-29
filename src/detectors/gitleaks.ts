import type { Finding } from "../types.ts";
import { shannonEntropy } from "./common.ts";
import { GITLEAKS_GLOBAL_ALLOWLIST, GITLEAKS_META, GITLEAKS_RULES } from "./gitleaks-rules.generated.ts";
import type { GitleaksAllowlist, GitleaksRegex, GitleaksRule } from "./gitleaks-types.ts";

/**
 * Runs Gitleaks' default rule set (converted to JavaScript, see scripts/sync_gitleaks.py)
 * with Gitleaks' own semantics: keyword prefilter, secret group, entropy, allowlists.
 *
 * JavaScript regexes backtrack (Gitleaks' Go RE2 does not), so single-line rules run
 * line by line and very long lines are skipped to bound the worst case.
 */

const MAX_LINE_LENGTH = 8_000;

interface CompiledAllowlist {
	target: GitleaksAllowlist["target"];
	regexes: RegExp[];
	stopwords: string[];
}

interface CompiledRule {
	id: string;
	type: string;
	re: RegExp;
	multiline: boolean;
	keywords: string[];
	secretGroup?: number;
	entropy?: number;
	allowlists: CompiledAllowlist[];
	confidence: number;
	generic: boolean;
}

let compiled: CompiledRule[] | undefined;
let globalAllow: CompiledAllowlist | undefined;
const failedRules: string[] = [];

/** Compile with inline modifiers; fall back to flattening them on engines without support. */
function compile(src: GitleaksRegex, extraFlags: string): RegExp | undefined {
	try {
		return new RegExp(src.source, src.flags + extraFlags);
	} catch {
		// fall through
	}
	const flags = new Set((src.flags + extraFlags).split(""));
	const flat = src.source.replace(/\(\?(-?)([ims]+):/g, (_m, neg: string, fl: string) => {
		if (!neg) for (const c of fl) flags.add(c);
		return "(?:";
	});
	try {
		return new RegExp(flat, [...flags].join(""));
	} catch {
		return undefined;
	}
}

function compileAllowlist(al: GitleaksAllowlist): CompiledAllowlist {
	const regexes: RegExp[] = [];
	for (const r of al.regexes) {
		const re = compile(r, "");
		if (re) regexes.push(re);
	}
	return { target: al.target, regexes, stopwords: al.stopwords };
}

function isMultiline(rule: GitleaksRule): boolean {
	return rule.flags.includes("s") || /\\n|\[\\s\\S|\\r|\(\?[a-z]*s[a-z]*:/.test(rule.source);
}

function ensureCompiled(): CompiledRule[] {
	if (compiled) return compiled;
	compiled = [];
	for (const rule of GITLEAKS_RULES) {
		const re = compile(rule, "g");
		if (!re) {
			failedRules.push(rule.id);
			continue;
		}
		const generic = rule.id.startsWith("generic");
		compiled.push({
			id: rule.id,
			type: rule.id.replace(/[^a-z0-9]+/gi, "_").toLowerCase(),
			re,
			multiline: isMultiline(rule),
			keywords: rule.keywords,
			secretGroup: rule.secretGroup,
			entropy: rule.entropy,
			allowlists: rule.allowlists.map(compileAllowlist),
			confidence: generic ? 0.6 : 0.9,
			generic,
		});
	}
	globalAllow = compileAllowlist(GITLEAKS_GLOBAL_ALLOWLIST);
	return compiled;
}

export function gitleaksInfo(): { rules: number; failed: string[]; commit: string } {
	const rules = ensureCompiled();
	return { rules: rules.length, failed: [...failedRules], commit: GITLEAKS_META.commit };
}

/** Gitleaks semantics: the given secret group, else the first non-empty group, else the whole match. */
function pickSecret(m: RegExpMatchArray, secretGroup?: number): string | undefined {
	if (secretGroup) return m[secretGroup] || undefined;
	for (let i = 1; i < m.length; i++) if (m[i]) return m[i];
	return m[0] || undefined;
}

function allowed(al: CompiledAllowlist, secret: string, match: string, line: string): boolean {
	const target = al.target === "match" ? match : al.target === "line" ? line : secret;
	if (al.regexes.some((re) => re.test(target))) return true;
	if (al.stopwords.length) {
		const lower = secret.toLowerCase();
		if (al.stopwords.some((w) => lower.includes(w))) return true;
	}
	return false;
}

function lineAround(text: string, index: number): string {
	const start = text.lastIndexOf("\n", index) + 1;
	let end = text.indexOf("\n", index);
	if (end === -1) end = text.length;
	return text.slice(start, end);
}

export function detectGitleaks(text: string, disabled: ReadonlySet<string> = new Set()): Finding[] {
	const rules = ensureCompiled();
	const findings: Finding[] = [];
	const lowerText = text.toLowerCase();
	let lines: string[] | undefined;
	let lowerLines: string[] | undefined;

	const run = (rule: CompiledRule, target: string) => {
		for (const m of target.matchAll(rule.re)) {
			const secret = pickSecret(m, rule.secretGroup);
			if (!secret) continue;
			if (rule.entropy && shannonEntropy(secret) < rule.entropy) continue;
			// Gitleaks skips generic findings without a digit (mostly identifiers).
			if (rule.generic && !/\d/.test(secret)) continue;
			const line = rule.multiline ? lineAround(target, m.index ?? 0) : target;
			if (globalAllow && allowed(globalAllow, secret, m[0], line)) continue;
			if (rule.allowlists.some((al) => allowed(al, secret, m[0], line))) continue;
			findings.push({ value: secret, type: rule.type, source: "gitleaks", confidence: rule.confidence });
		}
	};

	for (const rule of rules) {
		if (disabled.has(rule.id)) continue;
		if (rule.keywords.length && !rule.keywords.some((k) => lowerText.includes(k))) continue;

		if (rule.multiline) {
			run(rule, text);
			continue;
		}
		lines ??= text.split("\n");
		lowerLines ??= lowerText.split("\n");
		for (let i = 0; i < lines.length; i++) {
			const line = lines[i];
			if (line.length > MAX_LINE_LENGTH) continue;
			if (rule.keywords.length && !rule.keywords.some((k) => lowerLines![i].includes(k))) continue;
			run(rule, line);
		}
	}
	return findings;
}
