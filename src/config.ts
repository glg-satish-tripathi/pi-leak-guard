import { existsSync, readFileSync, renameSync } from "node:fs";
import { join } from "node:path";
import { CONFIG_DIR_NAME, getAgentDir } from "@earendil-works/pi-coding-agent";

export type Mode = "redact" | "block" | "warn";
export type EngineChoice = "builtin" | "credsweeper" | "auto";
export type MlThreshold = "lowest" | "low" | "medium" | "high" | "highest" | number;

export interface RedactConfig {
	/** Master switch. `/leak-guard off` overrides this for the current session. */
	enabled: boolean;
	/**
	 * What to do when secrets are found:
	 * - redact: replace with placeholders and continue (default)
	 * - block:  do not send; tell the user
	 * - warn:   ask the user whether to send unredacted (falls back to redact without UI)
	 */
	mode: Mode;
	/** Scan text the user types or pastes. */
	scanInput: boolean;
	/** Scan tool output (read, bash, grep, MCP tools, ...). */
	scanToolResults: boolean;
	/** Final safety net: scan the full conversation before every model request (built-in detectors only). */
	scanContext: boolean;
	/** Show a notice when the safety net hides something in conversation history (off: silent, see /leak-guard status). */
	notifySafetyNet: boolean;
	/** Tool names whose results are scanned. "*" means every tool. */
	tools: string[];
	/** Tools that get real values restored into their arguments when the model uses placeholders. */
	restoreInTools: string[];
	/** Tools that are blocked (with an explanation) when their arguments contain placeholders. */
	blockPlaceholdersInTools: string[];
	/** If a scan throws, refuse to send rather than sending unscanned text. */
	failClosed: boolean;
	/** Ignore values shorter than this. */
	minSecretLength: number;
	entropy: {
		enabled: boolean;
		minLength: number;
		/** Shannon entropy in bits per character. */
		threshold: number;
		/** Glob-ish suffixes of file paths where entropy detection is skipped for read results. */
		skipPaths: string[];
	};
	gitleaks: {
		/** Run Gitleaks' default rule set (bundled, converted to JavaScript). */
		enabled: boolean;
		/** Gitleaks rule ids to skip, e.g. ["generic-api-key"]. */
		disabledRules: string[];
	};
	decode: {
		/** Decode base64 blobs and redact them when the decoded text contains a secret. */
		base64: boolean;
		/** Same for hex-encoded text. */
		hex: boolean;
		/** Shortest blob considered. */
		minLength: number;
	};
	knownSecrets: {
		/** Match values of secret-looking environment variables exactly. */
		env: boolean;
		/** Project-relative dotenv files whose values are matched exactly. */
		dotenvFiles: string[];
	};
	/** Detection engine. builtin always runs; credsweeper adds a second opinion. */
	engine: EngineChoice;
	credsweeper: {
		/** Explicit python interpreter that has credsweeper installed. Default: managed venv from `/leak-guard setup`. */
		python?: string;
		mlThreshold: MlThreshold;
		/** Per-request timeout. */
		timeoutMs: number;
		/** Time allowed for the worker to load its ML model. */
		startupTimeoutMs: number;
		/** Pinned version installed by `/leak-guard setup`. */
		version: string;
		/** CredSweeper rule names whose findings are ignored (identifiers, not credentials). */
		ignoreRules: string[];
	};
	allowlist: {
		/** Exact values that are never redacted. */
		values: string[];
		/** Regular expressions (source strings); a value matching any is never redacted. */
		patterns: string[];
	};
}

export const DEFAULT_CONFIG: RedactConfig = {
	enabled: true,
	mode: "redact",
	scanInput: true,
	scanToolResults: true,
	scanContext: true,
	notifySafetyNet: false,
	tools: ["*"],
	restoreInTools: ["edit", "write"],
	blockPlaceholdersInTools: ["bash"],
	failClosed: true,
	minSecretLength: 6,
	entropy: {
		enabled: true,
		minLength: 24,
		threshold: 4.0,
		skipPaths: [
			"package-lock.json",
			"pnpm-lock.yaml",
			"yarn.lock",
			".lock",
			".min.js",
			".min.css",
			".map",
			".svg",
		],
	},
	gitleaks: {
		enabled: true,
		disabledRules: [],
	},
	decode: {
		base64: true,
		hex: true,
		minLength: 16,
	},
	knownSecrets: {
		env: true,
		dotenvFiles: [".env", ".env.local", ".env.development", ".env.production", ".env.test"],
	},
	engine: "auto",
	credsweeper: {
		mlThreshold: "low",
		timeoutMs: 20_000,
		startupTimeoutMs: 120_000,
		version: "1.19.6",
		ignoreRules: ["UUID"],
	},
	allowlist: {
		values: [],
		patterns: [],
	},
};

export const CONFIG_FILE_NAME = "leak-guard.json";
/** Names used before the rename to pi-leak-guard; still read so existing setups keep working. */
const LEGACY_CONFIG_FILE_NAME = "secret-redact.json";
const LEGACY_DATA_DIR_NAME = "secret-redact";

/** Directory owned by this extension under pi's agent dir (venv lives here). */
export function extensionDataDir(): string {
	return join(getAgentDir(), "leak-guard");
}

/**
 * Move ~/.pi/agent/secret-redact (old name) to ~/.pi/agent/leak-guard once, so an
 * existing CredSweeper install keeps working. Returns a message when it moved something.
 */
export function migrateLegacyDataDir(): string | undefined {
	const legacy = join(getAgentDir(), LEGACY_DATA_DIR_NAME);
	const current = extensionDataDir();
	if (!existsSync(legacy) || existsSync(current)) return undefined;
	try {
		renameSync(legacy, current);
		return `moved ${legacy} to ${current}`;
	} catch {
		return undefined;
	}
}

/** Prefer the new file name; fall back to the legacy one if only that exists. */
function pickConfigFile(dir: string, warnings: string[]): string {
	const current = join(dir, CONFIG_FILE_NAME);
	const legacy = join(dir, LEGACY_CONFIG_FILE_NAME);
	if (!existsSync(current) && existsSync(legacy)) {
		warnings.push(`Using legacy config ${legacy}; rename it to ${CONFIG_FILE_NAME}.`);
		return legacy;
	}
	return current;
}

export function globalConfigPath(): string {
	return join(getAgentDir(), CONFIG_FILE_NAME);
}

export function projectConfigPath(cwd: string): string {
	return join(cwd, CONFIG_DIR_NAME, CONFIG_FILE_NAME);
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
	return typeof v === "object" && v !== null && !Array.isArray(v);
}

/** Deep merge where arrays and scalars from `override` replace those in `base`. */
function merge<T>(base: T, override: unknown): T {
	if (!isPlainObject(base) || !isPlainObject(override)) {
		return (override === undefined ? base : (override as T));
	}
	const out: Record<string, unknown> = { ...(base as Record<string, unknown>) };
	for (const [k, v] of Object.entries(override)) {
		if (v === undefined) continue;
		out[k] = k in out ? merge(out[k], v) : v;
	}
	return out as T;
}

function readJson(path: string, warnings: string[]): unknown {
	if (!existsSync(path)) return undefined;
	try {
		return JSON.parse(readFileSync(path, "utf8"));
	} catch (err) {
		warnings.push(`Ignoring invalid config ${path}: ${(err as Error).message}`);
		return undefined;
	}
}

export interface LoadedConfig {
	config: RedactConfig;
	sources: string[];
	warnings: string[];
}

/**
 * Load global config, then project config (only when the project is trusted).
 * A project config cannot turn protection off; it can only tighten or tune it.
 */
export function loadConfig(cwd: string, projectTrusted: boolean): LoadedConfig {
	const warnings: string[] = [];
	const sources: string[] = [];
	let config = structuredClone(DEFAULT_CONFIG);

	const globalPath = pickConfigFile(getAgentDir(), warnings);
	const globalRaw = readJson(globalPath, warnings);
	if (globalRaw !== undefined) {
		config = merge(config, globalRaw);
		sources.push(globalPath);
	}

	if (projectTrusted) {
		const projectPath = pickConfigFile(join(cwd, CONFIG_DIR_NAME), warnings);
		const projectRaw = readJson(projectPath, warnings);
		if (isPlainObject(projectRaw)) {
			const safe = { ...projectRaw };
			for (const key of ["enabled", "scanInput", "scanToolResults", "scanContext", "failClosed"] as const) {
				if (safe[key] === false) {
					warnings.push(`Project config cannot disable "${key}"; ignored (${projectPath}).`);
					delete safe[key];
				}
			}
			config = merge(config, safe);
			sources.push(projectPath);
		}
	}

	return { config, sources, warnings };
}
