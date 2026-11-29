import type { Finding } from "../types.ts";
import { isSensitiveKey, isUnlikelySecretValue, typeFromKey } from "./common.ts";

/**
 * Key/value assignments in JSON, YAML, .env, INI, TOML, HTTP headers and code:
 *   "password": "x"   password: x   PASSWORD=x   export TOKEN="x"   apiKey = 'x'   X-Api-Key: x
 */
const ASSIGN_RE =
	/(?<![A-Za-z0-9_$-])(["'`]?)([A-Za-z_$@][A-Za-z0-9_.$@-]{0,79})\1\s*(:=|=>|==|=|:)[ \t]*(?:"((?:[^"\\\r\n]|\\.)*)"|'((?:[^'\\\r\n]|\\.)*)'|`([^`\r\n]*)`|([^\s"'`,;{}()[\]<>]+))/g;

/** CLI flags: --password=x, --token x, --api-key "x" */
const FLAG_RE = /(?:^|[\s(])--?([A-Za-z][A-Za-z0-9_-]*)(?:=|[ \t]+)(?:"((?:[^"\\\r\n]|\\.)*)"|'([^'\r\n]*)'|([^\s"'|;&)]+))/g;

/** Prose: "the password is hunter2", "my token: abc123" */
const PHRASE_RE =
	/\b(password|passwd|passphrase|pwd|token|api[ _-]?key|secret(?:[ _-]?key)?|access[ _-]?key|private[ _-]?key)\s+(?:is|was|=|:|->)\s*["'`]?([^\s"'`]{4,})/gi;

const LINE_KEY_PREFIX_RE = /^[ \t]*(?:export[ \t]+|set[ \t]+|-[ \t]+)?["']?$/;

const TYPE_ANNOTATION_RE =
	/^(string|str|number|int|integer|float|bool|boolean|object|any|unknown|bytes|optional|list|dict|map|array|required|secretstr|secretbytes|text|varchar|char|password|uuid|null)$/i;

function normalizeKey(s: string): string {
	return s.toLowerCase().replace(/[^a-z0-9]/g, "");
}

function stripTrailingPunctuation(v: string): string {
	return v.replace(/[.,;:!?)\]}]+$/, "");
}

function isNoise(key: string, value: string, minLength: number): boolean {
	if (isUnlikelySecretValue(value, minLength)) return true;
	if (TYPE_ANNOTATION_RE.test(value)) return true;
	if (value.startsWith("-")) return true;
	// "token: token", "apiKey: apiKey"
	const nk = normalizeKey(key.split(".").pop() ?? key);
	if (nk && normalizeKey(value) === nk) return true;
	return false;
}

export function detectKeyValues(text: string, minLength: number): Finding[] {
	const findings: Finding[] = [];

	for (const m of text.matchAll(ASSIGN_RE)) {
		const key = m[2];
		if (!isSensitiveKey(key)) continue;
		const quoted = m[4] ?? m[5] ?? m[6];
		let value = quoted ?? m[7];
		if (value === undefined) continue;

		if (quoted === undefined && m.index !== undefined && m[3] === ":") {
			// For YAML-style "key: value" an unquoted value runs to end of line, so
			// "password: correct horse battery" is redacted as a whole. Not applied to "=",
			// where a space normally ends the value ("password=x key AKIA...").
			const lineStart = text.lastIndexOf("\n", m.index) + 1;
			const prefix = text.slice(lineStart, m.index);
			if (LINE_KEY_PREFIX_RE.test(prefix)) {
				const valueStart = m.index + m[0].length - value.length;
				let lineEnd = text.indexOf("\n", valueStart);
				if (lineEnd === -1) lineEnd = text.length;
				let rest = text.slice(valueStart, lineEnd).replace(/\r$/, "");
				rest = rest.replace(/\s+#.*$/, "").replace(/[\s,;]+$/, "");
				if (rest.length > value.length) value = rest;
			}
		}

		if (isNoise(key, value, minLength)) continue;
		findings.push({ value, type: typeFromKey(key), source: "keyvalue", confidence: quoted ? 0.8 : 0.7 });
	}

	for (const m of text.matchAll(FLAG_RE)) {
		const key = m[1];
		if (!isSensitiveKey(key)) continue;
		const value = m[2] ?? m[3] ?? m[4];
		if (!value || isNoise(key, value, minLength)) continue;
		findings.push({ value, type: typeFromKey(key), source: "keyvalue", confidence: 0.75 });
	}

	for (const m of text.matchAll(PHRASE_RE)) {
		const key = m[1];
		const value = stripTrailingPunctuation(m[2]);
		// Prose is noisy: require something that does not look like a plain word.
		if (!/[^A-Za-z]/.test(value)) continue;
		if (isNoise(key, value, minLength)) continue;
		findings.push({ value, type: typeFromKey(key), source: "keyvalue", confidence: 0.6 });
	}

	return findings;
}
