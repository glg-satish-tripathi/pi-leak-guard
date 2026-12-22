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

/** NAME=value inside one token. The "=" must not be base64 padding at the end. */
const ASSIGNMENT_RE = /^([A-Za-z_][A-Za-z0-9_-]{0,63})=(?!=*$)([^=].*)$/;

/** URL query parameters that carry analytics / ad-click IDs, not credentials. */
const TRACKING_PARAM_RE =
	/^(gclid|gbraid|wbraid|gclsrc|dclid|fbclid|msclkid|yclid|twclid|ttclid|li_fat_id|igshid|mc_[ce]id|_hsenc|_hsmi|_ga|_gl|_gac|_bt|_bk|_bm|_bn|_bg|utm_[a-z_]+|ref_src|spm|si)$/i;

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
		let token = m[0];
		// "NAME=value" (env lines, query strings): score only the value. Otherwise the variable
		// name inflates entropy, hex values hide behind it, and a real secret would hide the name.
		const kv = ASSIGNMENT_RE.exec(token);
		if (kv) {
			if (TRACKING_PARAM_RE.test(kv[1])) continue; // gclid=, utm_source=, ... are tracking IDs
			token = kv[2];
		}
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
