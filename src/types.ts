/** A single detected secret value. */
export interface Finding {
	/** The exact secret text as it appears in the scanned content. */
	value: string;
	/** Short snake_case type used in the placeholder, e.g. "aws_access_key". */
	type: string;
	/** Which detector produced it: "pattern", "keyvalue", "entropy", "known", "vault", "credsweeper". */
	source: string;
	/** 0..1. Used only to pick a winner when findings overlap. */
	confidence: number;
}

/** Per-scan hints for detectors. */
export interface ScanOptions {
	/** Run high-entropy detection. */
	entropy: boolean;
	/** Ask the optional CredSweeper engine as well (slow path). */
	useEngine: boolean;
	/** Virtual file name passed to CredSweeper so it can pick rules by extension. */
	fileName?: string;
}

export interface RedactResult {
	text: string;
	/** Number of distinct secrets replaced. */
	count: number;
	/** Distinct secret types replaced. */
	types: string[];
	/** The replaced values (in memory only; used to honour "send unredacted" choices). */
	values: string[];
}
