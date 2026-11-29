import type { Finding } from "../types.ts";

/**
 * Finds base64 / hex blobs, decodes them, and scans the decoded text with the
 * other detectors. If the decoded text contains a secret, the *encoded* blob is
 * redacted (e.g. `echo cGFzc3dvcmQ9aHVudGVyMg== | base64 -d`, Kubernetes
 * secrets, .dockerconfigjson, basic-auth headers).
 */

const BASE64_RE = /(?<![A-Za-z0-9+/_=-])[A-Za-z0-9+/_-]{16,}={0,2}(?![A-Za-z0-9+/_=-])/g;
const HEX_RE = /(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}){12,}(?![0-9A-Fa-f])/g;

/** Bound the work per scan. */
const MAX_CANDIDATES = 300;
const MAX_BLOB_LENGTH = 20_000;

export interface DecodeOptions {
	base64: boolean;
	hex: boolean;
	minLength: number;
}

/** Decoded bytes must look like text, otherwise it was random data (hash, key material, image). */
function looksLikeText(s: string): boolean {
	if (s.length < 8 || s.includes("\uFFFD")) return false;
	let printable = 0;
	for (const ch of s) {
		const c = ch.codePointAt(0) ?? 0;
		if ((c >= 0x20 && c < 0x7f) || c === 0x09 || c === 0x0a || c === 0x0d) printable++;
		else if (c < 0x20 || c === 0x7f) return false;
	}
	return printable / s.length >= 0.9;
}

function decodeBase64(s: string): string | undefined {
	const normalized = s.replace(/-/g, "+").replace(/_/g, "/");
	try {
		const out = Buffer.from(normalized, "base64").toString("utf8");
		return looksLikeText(out) ? out : undefined;
	} catch {
		return undefined;
	}
}

function decodeHex(s: string): string | undefined {
	try {
		const out = Buffer.from(s, "hex").toString("utf8");
		return looksLikeText(out) ? out : undefined;
	} catch {
		return undefined;
	}
}

function best(findings: Finding[]): Finding {
	return findings.reduce((a, b) => (b.confidence > a.confidence ? b : a));
}

export function detectEncoded(text: string, opts: DecodeOptions, scanDecoded: (decoded: string) => Finding[]): Finding[] {
	const out: Finding[] = [];
	let budget = MAX_CANDIDATES;
	const seen = new Set<string>();

	const consider = (blob: string, kind: "base64" | "hex", decode: (s: string) => string | undefined) => {
		if (budget <= 0 || seen.has(blob)) return;
		if (blob.length < opts.minLength || blob.length > MAX_BLOB_LENGTH) return;
		seen.add(blob);
		budget--;
		const decoded = decode(blob);
		if (!decoded) return;
		const inner = scanDecoded(decoded);
		if (inner.length === 0) return;
		const top = best(inner);
		out.push({
			value: blob,
			type: `${kind}_${top.type}`.slice(0, 40),
			source: "decoded",
			confidence: top.confidence * 0.95,
		});
	};

	if (opts.hex) {
		for (const m of text.matchAll(HEX_RE)) consider(m[0], "hex", decodeHex);
	}
	if (opts.base64) {
		for (const m of text.matchAll(BASE64_RE)) {
			// Pure hex is handled above (and is usually a digest).
			if (/^[0-9A-Fa-f]+$/.test(m[0])) continue;
			consider(m[0], "base64", decodeBase64);
		}
	}
	return out;
}
