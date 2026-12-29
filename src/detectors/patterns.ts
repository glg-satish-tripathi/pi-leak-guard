import type { Finding } from "../types.ts";
import { isUnlikelySecretValue } from "./common.ts";

interface PatternRule {
	type: string;
	re: RegExp;
	/** Capture group holding the secret. 0 = whole match. */
	group?: number;
	confidence?: number;
	/** Skip the placeholder/reference filter (for formats that are unambiguous). */
	strict?: boolean;
}

/**
 * Known credential formats. These have very low false-positive rates, so they
 * run on every scan. All regexes must be global.
 */
const RULES: PatternRule[] = [
	// Private keys (PEM, OpenSSH, PGP). Handles real and JSON-escaped (\n) newlines.
	{
		type: "private_key",
		re: /-----BEGIN[A-Z0-9 ]*PRIVATE KEY[A-Z ]*-----[\s\S]*?-----END[A-Z0-9 ]*PRIVATE KEY[A-Z ]*-----/g,
		confidence: 1,
		strict: true,
	},
	{
		// Truncated key without an END line (partial paste).
		type: "private_key",
		re: /-----BEGIN[A-Z0-9 ]*PRIVATE KEY[A-Z ]*-----[A-Za-z0-9+/=\s\\:,-]{40,}/g,
		confidence: 0.95,
		strict: true,
	},
	{ type: "pgp_private_key", re: /-----BEGIN PGP PRIVATE KEY BLOCK-----[\s\S]*?-----END PGP PRIVATE KEY BLOCK-----/g, confidence: 1, strict: true },
	{ type: "putty_private_key", re: /PuTTY-User-Key-File-\d+:[\s\S]*?Private-MAC:\s*[0-9a-f]+/g, confidence: 1, strict: true },
	{ type: "age_secret_key", re: /\bAGE-SECRET-KEY-1[0-9A-Z]{58}\b/g, confidence: 1, strict: true },

	// Cloud
	{ type: "aws_access_key", re: /\b((?:AKIA|ASIA|ABIA|ACCA|A3T[A-Z0-9])[A-Z0-9]{16})\b/g, group: 1, confidence: 0.95, strict: true },
	{
		type: "aws_secret_key",
		re: /aws[_.-]?secret[_.-]?(?:access[_.-]?)?key["']?\s*(?:[:=]|=>)\s*["']?([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])/gi,
		group: 1,
		confidence: 0.95,
	},
	{
		type: "aws_session_token",
		re: /aws[_.-]?session[_.-]?token["']?\s*(?:[:=]|=>)\s*["']?([A-Za-z0-9/+=]{100,})/gi,
		group: 1,
		confidence: 0.95,
	},
	{ type: "google_api_key", re: /\b(AIza[0-9A-Za-z_-]{35})(?![0-9A-Za-z_-])/g, group: 1, confidence: 0.95, strict: true },
	{ type: "google_oauth_secret", re: /\b(GOCSPX-[0-9A-Za-z_-]{28})(?![0-9A-Za-z_-])/g, group: 1, confidence: 0.95, strict: true },
	{ type: "google_oauth_token", re: /\b(ya29\.[0-9A-Za-z_-]{20,})/g, group: 1, confidence: 0.9, strict: true },
	{
		type: "azure_storage_key",
		re: /AccountKey=([A-Za-z0-9+/=]{60,})/g,
		group: 1,
		confidence: 0.95,
	},
	{
		type: "azure_sas_token",
		re: /[?&]sig=([A-Za-z0-9%+/=]{30,})/g,
		group: 1,
		confidence: 0.8,
	},
	{ type: "digitalocean_token", re: /\b(do[por]_v1_[a-f0-9]{64})\b/g, group: 1, confidence: 0.95, strict: true },

	// Source control / CI
	{ type: "github_token", re: /\b(gh[pousr]_[A-Za-z0-9]{36,255})\b/g, group: 1, confidence: 0.98, strict: true },
	{ type: "github_token", re: /\b(github_pat_[A-Za-z0-9_]{22,255})\b/g, group: 1, confidence: 0.98, strict: true },
	{ type: "gitlab_token", re: /\b(gl(?:pat|dt|ptt|rt|cbt|soat|ffct|imt|agent)-[A-Za-z0-9_-]{20,})(?![A-Za-z0-9_-])/g, group: 1, confidence: 0.95, strict: true },
	{ type: "npm_token", re: /\b(npm_[A-Za-z0-9]{36})\b/g, group: 1, confidence: 0.95, strict: true },
	{ type: "pypi_token", re: /\b(pypi-AgE[A-Za-z0-9_-]{50,})/g, group: 1, confidence: 0.95, strict: true },
	{ type: "docker_hub_token", re: /\b(dckr_pat_[A-Za-z0-9_-]{27,})/g, group: 1, confidence: 0.95, strict: true },

	// AI providers
	{ type: "anthropic_api_key", re: /\b(sk-ant-[A-Za-z0-9_-]{20,})(?![A-Za-z0-9_-])/g, group: 1, confidence: 0.98, strict: true },
	{ type: "openai_api_key", re: /\b(sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,})(?![A-Za-z0-9_-])/g, group: 1, confidence: 0.9, strict: true },
	{ type: "huggingface_token", re: /\b(hf_[A-Za-z0-9]{34,})\b/g, group: 1, confidence: 0.95, strict: true },
	{ type: "groq_api_key", re: /\b(gsk_[A-Za-z0-9]{48,})\b/g, group: 1, confidence: 0.95, strict: true },

	// SaaS
	{ type: "slack_token", re: /\b(xox[abposr]-[A-Za-z0-9-]{10,})(?![A-Za-z0-9-])/g, group: 1, confidence: 0.98, strict: true },
	{ type: "slack_token", re: /\b(xapp-\d-[A-Za-z0-9-]{10,})(?![A-Za-z0-9-])/g, group: 1, confidence: 0.95, strict: true },
	{
		type: "slack_webhook",
		re: /(https:\/\/hooks\.slack\.com\/(?:services|workflows|triggers)\/[A-Za-z0-9_/]{20,})/g,
		group: 1,
		confidence: 0.98,
		strict: true,
	},
	{
		type: "discord_webhook",
		re: /(https:\/\/(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\/\d+\/[A-Za-z0-9_-]{20,})/g,
		group: 1,
		confidence: 0.98,
		strict: true,
	},
	{ type: "stripe_key", re: /\b((?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,})\b/g, group: 1, confidence: 0.98, strict: true },
	{ type: "stripe_webhook_secret", re: /\b(whsec_[A-Za-z0-9]{24,})\b/g, group: 1, confidence: 0.95, strict: true },
	{ type: "sendgrid_api_key", re: /\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})(?![A-Za-z0-9_-])/g, group: 1, confidence: 0.98, strict: true },
	{ type: "twilio_api_key", re: /\b(SK[0-9a-fA-F]{32})\b/g, group: 1, confidence: 0.8, strict: true },
	{ type: "mailgun_api_key", re: /\b(key-[0-9a-f]{32})\b/g, group: 1, confidence: 0.85, strict: true },
	{ type: "shopify_token", re: /\b(shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32})\b/g, group: 1, confidence: 0.95, strict: true },
	{ type: "telegram_bot_token", re: /\b(\d{8,10}:AA[A-Za-z0-9_-]{33})(?![A-Za-z0-9_-])/g, group: 1, confidence: 0.9, strict: true },
	{ type: "square_token", re: /\b(EAAA[A-Za-z0-9_-]{60})(?![A-Za-z0-9_-])/g, group: 1, confidence: 0.85, strict: true },
	{ type: "databricks_token", re: /\b(dapi[a-f0-9]{32})(?:-\d)?\b/g, group: 1, confidence: 0.9, strict: true },
	{ type: "linear_api_key", re: /\b(lin_api_[A-Za-z0-9]{40})\b/g, group: 1, confidence: 0.95, strict: true },
	{ type: "notion_token", re: /\b((?:secret_|ntn_)[A-Za-z0-9]{43,})\b/g, group: 1, confidence: 0.85, strict: true },
	{ type: "atlassian_token", re: /\b(ATATT3[A-Za-z0-9_=-]{180,})/g, group: 1, confidence: 0.95, strict: true },
	{ type: "sentry_token", re: /\b(sntrys_[A-Za-z0-9_=+/-]{50,})/g, group: 1, confidence: 0.95, strict: true },

	// Generic structures
	{
		type: "jwt",
		re: /\b(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{0,})(?![A-Za-z0-9_-])/g,
		group: 1,
		confidence: 0.9,
		strict: true,
	},
	{
		// scheme://user:password@host  -> redact only the password.
		type: "url_password",
		re: /\b[a-zA-Z][a-zA-Z0-9+.-]{1,30}:\/\/[^\s:@/"'`<>]{1,128}:([^\s@/"'`<>]{1,256})@[^\s"'`<>]+/g,
		group: 1,
		confidence: 0.9,
	},
	{
		type: "auth_header",
		re: /\bAuthorization["']?\s*[:=]\s*["']?(?:Bearer|Basic|Token|Digest|Bot|ApiKey|SSWS)\s+([A-Za-z0-9._~+/=:-]{8,})/gi,
		group: 1,
		confidence: 0.95,
	},
	{
		type: "bearer_token",
		re: /\bBearer\s+([A-Za-z0-9._~+/-]{20,}=*)/g,
		group: 1,
		confidence: 0.85,
	},
	{
		// curl -u user:password / --user user:password
		type: "basic_auth",
		re: /(?:^|\s)(?:-u|--user)\s+["']?[^\s:"']+:([^\s"']{4,})/g,
		group: 1,
		confidence: 0.85,
	},
	{
		// MySQL-style -pPASSWORD (no space), common in pasted commands.
		type: "password",
		re: /\bmysql(?:dump|admin)?\b[^\n]*?\s-p(?!ort)([^\s"'-][^\s"']{3,})/g,
		group: 1,
		confidence: 0.8,
	},
];

export function detectPatterns(text: string, minLength: number): Finding[] {
	const findings: Finding[] = [];
	for (const rule of RULES) {
		rule.re.lastIndex = 0;
		for (const m of text.matchAll(rule.re)) {
			const value = m[rule.group ?? 0];
			if (!value) continue;
			if (!rule.strict && isUnlikelySecretValue(value, Math.min(minLength, 4))) continue;
			// "Authorization: Bearer 162512..." in Observe-style headers: a numeric account ID, not the token.
			if ((rule.type === "auth_header" || rule.type === "bearer_token") && /^\d+$/.test(value)) continue;
			findings.push({ value, type: rule.type, source: "pattern", confidence: rule.confidence ?? 0.9 });
		}
	}
	return findings;
}
