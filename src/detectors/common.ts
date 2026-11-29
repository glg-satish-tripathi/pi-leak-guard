/** Shared helpers used by several detectors. */

/** Matches placeholders produced by this extension, e.g. [REDACTED:password#3]. */
export const PLACEHOLDER_RE = /\[REDACTED:([a-z0-9_]+)#(\d+)\]/g;

export function containsPlaceholder(text: string): boolean {
	return text.includes("[REDACTED:");
}

/** Key names that usually hold a secret value. */
const SENSITIVE_KEY_RE =
	/(pass(word|wd|phrase)?|pwd|secret|token|api[_.-]?key|apikey|access[_.-]?key|private[_.-]?key|priv[_.-]?key|client[_.-]?secret|auth|credential|creds?\b|session[_.-]?(key|id)|signing[_.-]?key|encryption[_.-]?key|master[_.-]?key|webhook|connection[_.-]?string|conn[_.-]?str|dsn|cookie|bearer|x-api-key)/i;

/** Key names that contain a sensitive word but normally hold non-secret metadata. */
const NON_SECRET_KEY_RE =
	/(^author(s|ed|ship|[_.-]?(name|email|id|url))?$|authority|oauth[_.-]?(url|uri|endpoint)|token[_.-]?(type|url|uri|endpoint|count|limit|length|expir\w*|ttl)|max[_.-]?tokens?|tokens?[_.-]?(max|used|usage|total)|tokeniz|auth[_.-]?(url|uri|type|method|mode|provider|domain|endpoint|enabled|required|header[_.-]?name|strategy|scheme)|password[_.-]?(policy|length|min|max|hint|reset|field|label|rules?|strength|changed\w*|expir\w*)|(secret|key|token|password|credential)s?[_.-]?(name|ref|arn|id|path|file|dir|type|size|length|version|source|provider|store|manager|location)$|^(public|pub)[_.-]?key|key[_.-]?(id|name|path|file)$|(_|-|\.|^)(file|path|dir|env|prompt)$)/i;

export function isSensitiveKey(key: string): boolean {
	return SENSITIVE_KEY_RE.test(key) && !NON_SECRET_KEY_RE.test(key);
}

/** Map a key name to the placeholder type. */
export function typeFromKey(key: string): string {
	const k = key.toLowerCase();
	if (/pass|pwd/.test(k)) return "password";
	if (/private[_.-]?key|priv[_.-]?key/.test(k)) return "private_key";
	if (/api[_.-]?key|apikey|x-api-key/.test(k)) return "api_key";
	if (/access[_.-]?key/.test(k)) return "access_key";
	if (/client[_.-]?secret/.test(k)) return "client_secret";
	if (/connection|conn[_.-]?str|dsn/.test(k)) return "connection_string";
	if (/cookie|session/.test(k)) return "session";
	if (/webhook/.test(k)) return "webhook_url";
	if (/token|bearer/.test(k)) return "token";
	if (/secret/.test(k)) return "secret";
	if (/auth/.test(k)) return "auth";
	return "credential";
}

const PLACEHOLDER_VALUE_RE =
	/^(x+|\*+|\.+|-+|_+|\?+|#+|0+|changeme|change[_-]?me|change[_-]?it|password|passwd|secret|token|apikey|api[_-]?key|null|nil|none|undefined|true|false|yes|no|on|off|example|sample|test|testing|dummy|fake|placeholder|redacted|hidden|masked|todo|tbd|n\/a|na|empty|default|string|value|your[_-].*|my[_-].*|<.*>|\{.*\}|\[.*\]|xxx.*|.*xxxx.*|\.\.\.+.*)$/i;

/** Values that are references to a secret rather than the secret itself. */
const REFERENCE_VALUE_RE =
	/^(\$\{?|\{\{|%\(?|<%|#\{|process\.env|os\.environ|os\.getenv|getenv\(|env\(|env\.|ENV\[|secrets\.|vars\.|\$\(|`|arn:|ref\+|vault:|op:\/\/|sm:\/\/|ssm:|awssm:|gcpsm:|azkv:)/;

/**
 * True if the value is obviously not a real secret: placeholder, variable
 * reference, empty, too short, or one of our own redaction placeholders.
 */
export function isUnlikelySecretValue(value: string, minLength: number): boolean {
	const v = value.trim();
	if (v.length < minLength) return true;
	if (containsPlaceholder(v) || /REDACTED/i.test(v)) return true;
	if (PLACEHOLDER_VALUE_RE.test(v)) return true;
	if (REFERENCE_VALUE_RE.test(v)) return true;
	// Pure small numbers, ports, booleans-ish.
	if (/^\d{1,5}$/.test(v)) return true;
	// Function calls or dotted identifiers in code: getPassword(), config.db.password
	if (/^[A-Za-z_$][\w$]*(\.[A-Za-z_$][\w$]*)*\(/.test(v)) return true;
	if (/^[A-Za-z_$][\w$]*(\.[A-Za-z_$][\w$]*){1,}$/.test(v) && !/\d/.test(v)) return true;
	return false;
}

/** Shannon entropy in bits per character. */
export function shannonEntropy(s: string): number {
	if (!s) return 0;
	const counts = new Map<string, number>();
	for (const ch of s) counts.set(ch, (counts.get(ch) ?? 0) + 1);
	let h = 0;
	const len = s.length;
	for (const c of counts.values()) {
		const p = c / len;
		h -= p * Math.log2(p);
	}
	return h;
}

/** Strip a single layer of surrounding quotes. */
export function unquote(s: string): string {
	if (s.length >= 2) {
		const a = s[0];
		const b = s[s.length - 1];
		if ((a === '"' || a === "'" || a === "`") && a === b) return s.slice(1, -1);
	}
	return s;
}
