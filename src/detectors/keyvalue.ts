import type { Finding } from "../types.ts";
import { isSensitiveKey, isStructuredIdentifier, isUnlikelySecretValue, typeFromKey } from "./common.ts";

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

/** Ordinary words that show up as values in schemas, docs and configs, not secrets. */
const COMMON_VALUE_RE =
	/^(bearer|basic|digest|oauth2?|jwt|header|cookie|query|session|enabled|disabled|hidden|omitted|provided|sensitive|encrypted|plaintext|secure|insecure|invalid|missing|unset|notset|allowed|denied|granted|revoked|expired|generated|random|auto|manual|local|remote|inherit|inherited|env|environment|vault|keychain|prompt|interactive)$/i;

/** Unquoted code identifiers such as `auth: authHeader`, `password: hashed_pw`, `token: $token`. */
function isCodeIdentifier(value: string): boolean {
	if (!/^[A-Za-z_$][A-Za-z_$]*$/.test(value)) return false; // digits or symbols: could be a real secret
	return /[a-z][A-Z]/.test(value) || /[_$]/.test(value);
}

/** "Authorization: " inside a value, e.g. AUTH_HEADER="Authorization: Bearer $TOKEN". */
const AUTH_PREFIX_RE = /^(?:proxy-)?authorization\s*:\s*/i;
/** HTTP auth schemes. Only the credential after them is secret. */
const SCHEME_RE = /^(?:bearer|basic|token|digest|bot|apikey|api-key|ssws|negotiate|hmac)\s+/i;
/** Template / variable references: ${X}, {{x}}, $X, $(x), %X%, {x}, <x>. */
const TEMPLATE_REF_RE =
	/\$\{[^}]*\}|\{\{[^}]*\}\}|\$\(?[A-Za-z_][A-Za-z0-9_]*\)?|%[A-Za-z_][A-Za-z0-9_]*%|\{[A-Za-z_][\w.]*\}|<[^<>\n]{1,40}>/g;

/**
 * The parts of a value that could actually be the credential.
 * "Bearer abc" -> ["abc"], f"Bearer {token}" -> [], "Bearer 162512 ${TOKEN}" -> [] (ID + reference).
 */
function credentialParts(raw: string, minLength: number): string[] {
	let v = raw.trim();
	const pyString = /^[fbrFBR]{1,2}(["'`])([\s\S]*?)\1?[,;]?$/.exec(v); // Python f"..."/b"..."
	if (pyString) v = pyString[2];
	v = v.replace(/^["'`]+|["'`,;]+$/g, "").trim();
	const withoutPrefix = v.replace(AUTH_PREFIX_RE, "");
	if (SCHEME_RE.test(withoutPrefix)) {
		return withoutPrefix
			.replace(SCHEME_RE, "")
			.split(/\s+/)
			.map((p) => p.replace(/^["'`]+|["'`,;]+$/g, ""))
			.filter((p) => p && !/^\d+$/.test(p) && !isOnlyReferences(p));
	}
	// A value that is mostly template references ("${TOKEN}", "Bearer-less $X:$Y") is not a secret.
	if (raw.match(TEMPLATE_REF_RE)) {
		const rest = raw.replace(TEMPLATE_REF_RE, "").replace(/[\s"'`,;:+.()=-]/g, "");
		if (rest.length < minLength) return [];
	}
	return [raw];
}

function isOnlyReferences(p: string): boolean {
	return p.replace(TEMPLATE_REF_RE, "").replace(/[\s"'`,;:+.()=-]/g, "").length === 0;
}

/**
 * Readable names such as "lattice", "sample-app", "oidc", "github_app". Under auth/token
 * keys these are modes or fixture names, not credentials. (Password keys still flag them.)
 */
function isReadableName(value: string): boolean {
	return /^[A-Za-z][A-Za-z0-9_.-]*$/.test(value) && isStructuredIdentifier(value);
}

function normalizeKey(s: string): string {
	return s.toLowerCase().replace(/[^a-z0-9]/g, "");
}

function stripTrailingPunctuation(v: string): string {
	return v.replace(/[.,;:!?)\]}]+$/, "");
}

function isNoise(key: string, value: string, minLength: number, quoted = true): boolean {
	if (isUnlikelySecretValue(value, minLength)) return true;
	if (TYPE_ANNOTATION_RE.test(value)) return true;
	if (COMMON_VALUE_RE.test(value)) return true;
	if (!quoted && isCodeIdentifier(value)) return true;
	// An unquoted single plain word ("secret-redact: message", "password: correct horse")
	// is almost always prose, not a credential. Quoted values and values with digits,
	// symbols or spaces (passphrases on a "key: value" line) are still flagged.
	if (!quoted && /^[A-Za-z]+$/.test(value)) return true;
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

		const type = typeFromKey(key);
		for (const part of credentialParts(value, minLength)) {
			if (isNoise(key, part, minLength, quoted !== undefined || part !== value)) continue;
			if (type !== "password" && (isReadableName(part) || /^\d+$/.test(part))) continue; // names, numeric IDs
			findings.push({ value: part, type, source: "keyvalue", confidence: quoted ? 0.8 : 0.7 });
		}
	}

	for (const m of text.matchAll(FLAG_RE)) {
		const key = m[1];
		if (!isSensitiveKey(key)) continue;
		const value = m[2] ?? m[3] ?? m[4];
		if (!value) continue;
		const type = typeFromKey(key);
		for (const part of credentialParts(value, minLength)) {
			if (isNoise(key, part, minLength, m[4] === undefined || part !== value)) continue;
			if (type !== "password" && (isReadableName(part) || /^\d+$/.test(part))) continue;
			findings.push({ value: part, type, source: "keyvalue", confidence: 0.75 });
		}
	}

	for (const m of text.matchAll(PHRASE_RE)) {
		const key = m[1];
		const value = stripTrailingPunctuation(m[2]);
		// Prose is noisy: require something that does not look like a plain word or a number.
		if (!/[^A-Za-z]/.test(value)) continue;
		if (typeFromKey(key) !== "password" && /^\d+$/.test(value)) continue;
		if (isNoise(key, value, minLength)) continue;
		findings.push({ value, type: typeFromKey(key), source: "keyvalue", confidence: 0.6 });
	}

	return findings;
}
