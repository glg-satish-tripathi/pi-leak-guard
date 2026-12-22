import type { Finding } from "../types.ts";
import { isCdkLogicalId, isPublicIdentifier, isStructuredIdentifier, isUnlikelySecretValue, shannonEntropy } from "./common.ts";

/**
 * Candidate tokens: long runs of base64/base64url-ish characters.
 * "/" and "." are excluded on purpose so file paths, URLs, domains and
 * package names are split into short, low-entropy pieces.
 */
const TOKEN_RE = /(?<![A-Za-z0-9+=_~-])[A-Za-z0-9+=_~-]{16,512}(?![A-Za-z0-9+=_~-])/g;

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const HEX_RE = /^(0x)?[0-9a-f]+$/i;
const HASH_PREFIX_RE = /^(sha1|sha256|sha384|sha512|md5)[-_]/i;

export interface EntropyOptions {
	minLength: number;
	threshold: number;
}

function classCount(s: string): number {
	let n = 0;
	if (/[a-z]/.test(s)) n++;
	if (/[A-Z]/.test(s)) n++;
	if (/[0-9]/.test(s)) n++;
	if (/[+=_~-]/.test(s)) n++;
	return n;
}

export function detectHighEntropy(text: string, opts: EntropyOptions): Finding[] {
	const findings: Finding[] = [];
	for (const m of text.matchAll(TOKEN_RE)) {
		const token = m[0];
		if (token.length < opts.minLength) continue;
		// Hex is everywhere in dev output (git SHAs, digests, colors, addresses).
		if (HEX_RE.test(token)) continue;
		if (UUID_RE.test(token)) continue;
		if (HASH_PREFIX_RE.test(token)) continue;
		// Human-made names (AWS policy names, AMI names, CDK logical IDs), not random keys.
		if (isPublicIdentifier(token) || isStructuredIdentifier(token) || isCdkLogicalId(token)) continue;
		// Identifiers: CONSTANT_CASE, snake_case, kebab-case, camelCase without digits.
		if (!/[0-9]/.test(token)) continue;
		if (!/[a-z]/.test(token) || !/[A-Z]/.test(token)) continue;
		if (classCount(token) < 3) continue;
		// Mostly-word tokens such as "getUserById2FromCache".
		const wordChars = token.replace(/[0-9+=_~-]/g, "");
		if (/^([A-Z]?[a-z]{2,})+$/.test(wordChars) && token.length < 40) continue;
		if (isUnlikelySecretValue(token, opts.minLength)) continue;

		const h = shannonEntropy(token);
		if (h < opts.threshold) continue;
		findings.push({ value: token, type: "high_entropy_string", source: "entropy", confidence: 0.5 });
	}
	return findings;
}
