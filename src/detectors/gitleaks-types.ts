/** Shapes of the generated Gitleaks rule data (see scripts/sync_gitleaks.py). */

export interface GitleaksRegex {
	source: string;
	flags: string;
}

export interface GitleaksAllowlist {
	/** What the allowlist regexes are tested against. */
	target: "secret" | "match" | "line";
	regexes: GitleaksRegex[];
	/** Lowercase substrings; a secret containing one is ignored. */
	stopwords: string[];
}

export interface GitleaksRule {
	id: string;
	source: string;
	flags: string;
	/** Lowercase keywords; the rule only runs on text containing one of them. */
	keywords: string[];
	allowlists: GitleaksAllowlist[];
	secretGroup?: number;
	/** Minimum Shannon entropy of the secret. */
	entropy?: number;
}

export interface GitleaksMeta {
	repo: string;
	ref: string;
	commit: string;
	minVersion?: string | null;
	ruleCount: number;
	skipped: string[];
}
