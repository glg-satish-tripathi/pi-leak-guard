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
	/(^author(?!i[sz])|authority|oauth[_.-]?(url|uri|endpoint)|token[_.-]?(type|url|uri|endpoint|count|limit|length|expir\w*|ttl)|max[_.-]?tokens?|tokens?[_.-]?(max|used|usage|total)|tokeniz|auth(?:orization|entication|orizer)?[_.-]?(url|uri|type|method|mode|provider|domain|endpoint|enabled|required|header[_.-]?name|strategy|scheme|scopes?|flows?|id|arn|name|source)|^authorizer|cookies?[_.-]?(behaviou?r|config|names?|forward\w*|whitelist|policy|path|domain|secure|same[_.-]?site|max[_.-]?age|ttl)|credentials?[_.-]?(process|source|provider|type|chain)|password[_.-]?(policy|length|min|max|hint|reset|field|label|rules?|strength|changed\w*|expir\w*)|(secret|key|token|password|credential)s?[_.-]?(name|ref|arn|id|path|file|dir|type|size|length|version|source|provider|store|manager|location)$|^(public|pub)[_.-]?key|key[_.-]?(id|name|path|file)$|(_|-|\.|^)(file|path|dir|env|prompt)$)/i;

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
/** Values that say they are fake: sample-app, demo.token, my-test-key, fixture_user. */
const FIXTURE_WORD_RE =
	/(?:^|[^A-Za-z])(example|sample|dummy|fake|mock|demo|placeholder|fixture|synthetic|test)(?:[^A-Za-z]|$)/i;

export function isFixtureValue(value: string): boolean {
	return FIXTURE_WORD_RE.test(value);
}

/**
 * Documentation placeholders written as constant names: INSTALLATION_ACCESS_TOKEN,
 * YOUR-API-KEY, GITHUB_TOKEN. Random all-caps keys do not split into readable words.
 */
export function isPlaceholderName(value: string): boolean {
	if (!/^[A-Z][A-Z0-9]*(?:[_-][A-Z0-9]+)+$/.test(value)) return false;
	const parts = value.split(/[_-]/);
	return parts.every((p) => p.length <= 20) && parts.some((p) => PLACEHOLDER_WORD_RE.test(p));
}

/** Words that mark a CONSTANT_NAME as "put your value here". */
const PLACEHOLDER_WORD_RE =
	/^(TOKEN|TOKENS|KEY|KEYS|SECRET|SECRETS|PASSWORD|PASS|PASSWD|PWD|JWT|CREDENTIAL|CREDENTIALS|AUTH|ACCESS|API|YOUR|MY|HERE|VALUE|ID|APP|INSTALLATION|CLIENT|BEARER|PAT|SIGNATURE|CERT|CERTIFICATE|USERNAME|USER|NAME|CODE)$/;

export function isUnlikelySecretValue(value: string, minLength: number): boolean {
	const v = value.trim();
	if (v.length < minLength) return true;
	if (isFixtureValue(v) || isPlaceholderName(v)) return true;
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

/**
 * Splits camelCase / acronym / digit runs: "ELBSecurityPolicy-TLS13-1-2" ->
 * ELB Security Policy TLS 13 1 2.
 */
const PIECE_RE = /[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|\d+/g;

/** Vowel-less abbreviations common in infrastructure names (AWSEC2SqlHa..., VpnService). */
const TECH_ABBREVIATION_RE =
	/^(sql|vpn|ssm|kms|rds|dns|https?|tcp|udp|xml|ssh|ssl|tls|cdn|sns|sqs|ses|ecr|ecs|eks|acm|cli|grpc|jwt|ldap|smtp|ftp|nfs|pdf|png|jpg|svg|wss?|db|pg|js|ts|md|txt|cfn|cdk|sts|pkcs|rsa|ecdsa|gpg|pgp|mfa|sms|crm|cpu|gpu|vm|tf|gcp|gke|ml|nlb|alb|elb|hvm|gp|cw|xlsx?|csv|cfg|ctl|mgmt|svc|srv|src|dst|msg|pkg|lb|tg|sg|az|rg|kv|vnet|nsg)$/i;

/**
 * True for human-made names built from words, acronyms and short numbers, e.g.
 * ELBSecurityPolicy-TLS13-1-2-Res-2021-06, AmazonEC2ContainerRegistryReadOnly,
 * Windows_Server-2022-English-Full-Base. Random tokens fail: they split into many
 * one-letter pieces or vowel-less fragments ("aB3dE5", "Xk9pQ2wRt").
 */
export function isStructuredIdentifier(token: string): boolean {
	let pieces = 0;
	let letters = 0;
	let singles = 0;
	for (const part of token.split(/[-_.~+=]+/)) {
		if (!part) continue;
		const ps = part.match(PIECE_RE) ?? [];
		if (ps.join("") !== part) return false;
		for (const p of ps) {
			pieces++;
			if (/^\d+$/.test(p)) {
				if (p.length > 8) return false;
				continue;
			}
			letters++;
			if (p.length === 1) {
				singles++;
				continue;
			}
			if (/^[A-Z]+$/.test(p)) {
				if (p.length > 8) return false; // long all-caps runs look random
				continue;
			}
			if (!/[aeiouy]/i.test(p) && !TECH_ABBREVIATION_RE.test(p)) return false;
		}
	}
	return letters > 0 && singles <= 1 && token.length / Math.max(pieces, 1) >= 3;
}

/** AWS CDK / CloudFormation logical IDs: a readable name plus an 8-char hex hash, e.g. ApiDeploymentA1B2C3D4. */
export function isCdkLogicalId(token: string): boolean {
	const m = /^([A-Za-z][A-Za-z0-9]{4,})([0-9A-F]{8})$/.exec(token);
	return !!m && isStructuredIdentifier(m[1]);
}

/**
 * Public identifiers documented by AWS that look like keys but are not credentials:
 * - ELB/ALB/NLB TLS policies (docs: describe-ssl-policies)
 * - CloudFront viewer security policies (TLSv1.2_2021, ...)
 * - IAM unique IDs: users, roles, groups, policies, instance profiles, ... (docs: reference_identifiers).
 *   Access key prefixes (AKIA, ASIA, ABIA, ACCA) are deliberately NOT listed.
 */
const PUBLIC_IDENTIFIER_RES = [
	/^ELBSecurityPolicy[A-Za-z0-9-]*$/,
	/^(TLSv1(\.\d)?_\d{4}|SSLv3)$/,
	/^A(GPA|IDA|IPA|NPA|NVA|PKA|ROA|SCA|WPA|WPO)[A-Z0-9]{12,20}$/,
];

export function isPublicIdentifier(value: string): boolean {
	return PUBLIC_IDENTIFIER_RES.some((re) => re.test(value));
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
