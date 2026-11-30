/**
 * pi-leak-guard
 *
 * Detects credentials in user input and tool output and replaces them with
 * placeholders like [REDACTED:password#1] before anything reaches the model.
 *
 * Layers:
 *   1. input        – text you type or paste
 *   2. tool_result  – output of read, bash, grep, MCP tools, ...
 *   3. context      – final safety net over the whole conversation before every model request
 *   4. tool_call    – restores real values into edit/write arguments so files are not corrupted
 */
import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import type { ExtensionAPI, ExtensionContext } from "@earendil-works/pi-coding-agent";
import {
	DEFAULT_CONFIG,
	globalConfigPath,
	type LoadedConfig,
	loadConfig,
	migrateLegacyDataDir,
	type RedactConfig,
} from "./config.ts";
import { gitleaksInfo } from "./detectors/gitleaks.ts";
import { KnownSecrets } from "./detectors/known.ts";
import { CredSweeperEngine, isManagedInstallIncomplete } from "./engines/credsweeper.ts";
import { maxPlaceholderNumber, Vault } from "./redactor.ts";
import { Scanner, type ScanOutcome } from "./scanner.ts";
import { runSetup } from "./setup.ts";

const STATUS_KEY = "leak-guard";
/** Session entry (never sent to the model) remembering which history strings were already reported. */
const REPORTED_ENTRY = "leak-guard-reported";

/** Process-wide registry so two loaded copies (e.g. installed package + `pi -e`) can warn. */
const INSTANCES_KEY = Symbol.for("pi-leak-guard.instances");
function instances(): Map<symbol, string> {
	const g = globalThis as typeof globalThis & { [INSTANCES_KEY]?: Map<symbol, string> };
	g[INSTANCES_KEY] ??= new Map();
	return g[INSTANCES_KEY];
}
function modulePath(): string {
	try {
		return new URL(import.meta.url).pathname;
	} catch {
		return "unknown";
	}
}

/** Message fields that never carry user-visible text (ids, signatures, image data, ...). */
const SKIP_KEYS = new Set([
	"role",
	"type",
	"id",
	"toolCallId",
	"toolName",
	"api",
	"provider",
	"model",
	"responseModel",
	"responseId",
	"stopReason",
	"rawStopReason",
	"mimeType",
	"data",
	"textSignature",
	"thinkingSignature",
	"thoughtSignature",
	"thinking",
	"namespace",
	"customType",
	"timestamp",
	"fullOutputPath",
	"usage",
	"details",
	"diagnostics",
	"deferred",
	"providerThinkingLevel",
	"thinkingLevel",
	"display",
]);

function plural(n: number, word: string): string {
	return `${n} ${word}${n === 1 ? "" : "s"}`;
}

function summary(count: number, types: Iterable<string>): string {
	return `${plural(count, "secret")} (${[...new Set(types)].join(", ")})`;
}

/** Recursively visit string leaves, replacing them in place when `fn` returns a different string. */
function mapStrings(node: unknown, fn: (s: string) => string, depth = 0): unknown {
	if (depth > 40) return node;
	if (typeof node === "string") return fn(node);
	if (Array.isArray(node)) {
		for (let i = 0; i < node.length; i++) {
			const next = mapStrings(node[i], fn, depth + 1);
			if (next !== node[i]) node[i] = next;
		}
		return node;
	}
	if (node && typeof node === "object") {
		const obj = node as Record<string, unknown>;
		for (const key of Object.keys(obj)) {
			if (SKIP_KEYS.has(key)) continue;
			const next = mapStrings(obj[key], fn, depth + 1);
			if (next !== obj[key]) obj[key] = next;
		}
	}
	return node;
}

/** Collect placeholder strings from any string leaf (no keys skipped: tool args are plain data). */
function collectPlaceholders(node: unknown, out: Set<string>, depth = 0): void {
	if (depth > 40) return;
	if (typeof node === "string") {
		for (const p of Vault.placeholdersIn(node)) out.add(p);
	} else if (Array.isArray(node)) {
		for (const v of node) collectPlaceholders(v, out, depth + 1);
	} else if (node && typeof node === "object") {
		for (const v of Object.values(node)) collectPlaceholders(v, out, depth + 1);
	}
}

/** Replace placeholders with real values in every string leaf, in place. */
function restoreInPlace(node: unknown, vault: Vault, depth = 0): number {
	if (depth > 40 || !node || typeof node !== "object") return 0;
	let restored = 0;
	const entries: Array<[string | number, unknown]> = Array.isArray(node)
		? node.map((v, i): [number, unknown] => [i, v])
		: Object.entries(node as Record<string, unknown>);
	for (const [k, v] of entries) {
		if (typeof v === "string") {
			const r = vault.restore(v);
			if (r.restored > 0) {
				(node as Record<string | number, unknown>)[k] = r.text;
				restored += r.restored;
			}
		} else if (v && typeof v === "object") {
			restored += restoreInPlace(v, vault, depth + 1);
		}
	}
	return restored;
}

export default function leakGuard(pi: ExtensionAPI) {
	let loaded: LoadedConfig = { config: structuredClone(DEFAULT_CONFIG), sources: [], warnings: [] };
	let config: RedactConfig = loaded.config;
	/** `/leak-guard on|off` override for this session. */
	let sessionEnabled: boolean | undefined;

	const vault = new Vault();
	const known = new KnownSecrets();
	const engine = new CredSweeperEngine(() => config);
	const scanner = new Scanner(() => config, vault, known, engine);

	const stats = { input: 0, toolResults: 0, context: 0, restored: 0, blocked: 0 };
	let engineErrorShown = false;

	/** Context safety-net cache: generation:hash -> redacted text, or null when clean. */
	const contextCache = new Map<string, string | null>();
	/** Hashes of strings the safety net already reported, so repeats are not re-announced. */
	const reportedHashes = new Set<string>();

	const isEnabled = () => sessionEnabled ?? config.enabled;

	const engineLabel = (): string => {
		if (config.engine === "builtin") return "builtin";
		if (!engine.isInstalled()) return config.engine === "credsweeper" ? "builtin (credsweeper missing)" : "builtin";
		if (engine.state === "failed") return "builtin (credsweeper failed)";
		return "builtin+credsweeper";
	};

	const updateStatus = (ctx: ExtensionContext) => {
		if (!ctx.hasUI) return;
		if (!isEnabled()) {
			ctx.ui.setStatus(STATUS_KEY, "🔓 leak-guard: OFF");
			return;
		}
		// Current message + tool output only; silent safety-net hits are in /leak-guard status.
		const total = stats.input + stats.toolResults;
		ctx.ui.setStatus(STATUS_KEY, `🔒 leak-guard: ${engineLabel()}${total ? ` · ${total}` : ""}`);
	};

	const reportEngineError = (ctx: ExtensionContext, err: string | undefined) => {
		if (!err || engineErrorShown) return;
		engineErrorShown = true;
		if (ctx.hasUI) {
			ctx.ui.notify(
				`leak-guard: CredSweeper unavailable (${err}). Built-in detectors are still active. See /leak-guard status.`,
				"warning",
			);
		}
		updateStatus(ctx);
	};

	const reload = (ctx: ExtensionContext) => {
		loaded = loadConfig(ctx.cwd, ctx.isProjectTrusted());
		config = loaded.config;
		known.load({ ...config.knownSecrets, cwd: ctx.cwd, minLength: config.minSecretLength });
		contextCache.clear();
	};

	const toolSelected = (name: string) => config.tools.includes("*") || config.tools.includes(name);

	// ---------------------------------------------------------------- session

	const instanceId = Symbol("pi-leak-guard");

	pi.on("session_start", async (_event, ctx) => {
		instances().set(instanceId, modulePath());
		const loadedFrom = [...new Set(instances().values())];
		if (instances().size > 1 && ctx.hasUI) {
			ctx.ui.notify(
				`leak-guard is loaded ${instances().size} times, so commands become /leak-guard:1, /leak-guard:2 … and every message is scanned twice.\n` +
					`Loaded from:\n${loadedFrom.map((p) => `  ${p}`).join("\n")}\n` +
					"Keep one: remove the `-e` flag, or run `pi remove` for the installed package.",
				"warning",
			);
		}
		const migrated = migrateLegacyDataDir();
		if (migrated && ctx.hasUI) ctx.ui.notify(`leak-guard: ${migrated}`, "info");
		reload(ctx);
		try {
			const entries = ctx.sessionManager.getEntries();
			vault.seedCounter(maxPlaceholderNumber(JSON.stringify(entries)));
			// Restore "already reported" so the safety-net notice is shown once per session, not per restart.
			for (const entry of entries as Array<{ type?: string; customType?: string; data?: { hashes?: unknown } }>) {
				if (entry.type === "custom" && entry.customType === REPORTED_ENTRY && Array.isArray(entry.data?.hashes)) {
					for (const h of entry.data.hashes) if (typeof h === "string") reportedHashes.add(h);
				}
			}
		} catch {
			// best effort
		}
		if (ctx.hasUI) {
			for (const w of loaded.warnings) ctx.ui.notify(`leak-guard: ${w}`, "warning");
			if (config.engine === "credsweeper" && !engine.isInstalled()) {
				ctx.ui.notify(
					"leak-guard: engine is set to credsweeper but it is not installed. Run /leak-guard setup. Using built-in detectors.",
					"warning",
				);
			}
		}
		updateStatus(ctx);
	});

	pi.on("session_shutdown", async () => {
		instances().delete(instanceId);
		engine.stop();
		vault.clear();
		contextCache.clear();
		reportedHashes.clear();
	});

	// ---------------------------------------------------------------- 1. user input

	pi.on("input", async (event, ctx) => {
		if (!isEnabled() || !config.scanInput || !event.text) return { action: "continue" };

		const keepDraft = () => {
			if (ctx.hasUI && event.source === "interactive") ctx.ui.setEditorText(event.text);
		};

		let outcome: ScanOutcome;
		try {
			outcome = await scanner.redact(event.text, { entropy: true, useEngine: true });
		} catch (err) {
			if (config.failClosed) {
				stats.blocked++;
				if (ctx.hasUI) {
					ctx.ui.notify(
						`leak-guard: scan failed, message NOT sent (${(err as Error).message}). Use /leak-guard off to bypass.`,
						"error",
					);
				}
				keepDraft();
				return { action: "handled" };
			}
			if (ctx.hasUI) ctx.ui.notify(`leak-guard: scan failed, sending unscanned (${(err as Error).message})`, "warning");
			return { action: "continue" };
		}
		reportEngineError(ctx, outcome.engineError);

		if (outcome.count === 0) return { action: "continue" };
		const what = summary(outcome.count, outcome.types);

		if (config.mode === "block") {
			stats.blocked++;
			if (ctx.hasUI) {
				ctx.ui.notify(`leak-guard: message NOT sent, it contains ${what}. Remove them or use /leak-guard off.`, "error");
			}
			keepDraft();
			return { action: "handled" };
		}

		if (config.mode === "warn" && ctx.hasUI) {
			const sendOriginal = await ctx.ui.confirm(
				"Secrets detected in your message",
				`Your message contains ${what}.\n\nSend it UNREDACTED to the model?\n(No = send with placeholders)`,
			);
			if (sendOriginal) {
				// Otherwise the context safety net would redact them again before the request.
				for (const v of outcome.values) scanner.sessionAllow.add(v);
				contextCache.clear();
				return { action: "continue" };
			}
		}

		stats.input += outcome.count;
		if (ctx.hasUI) ctx.ui.notify(`leak-guard: redacted ${what} from your message.`, "warning");
		updateStatus(ctx);
		return { action: "transform", text: outcome.text, images: event.images };
	});

	// ---------------------------------------------------------------- 2. tool output

	pi.on("tool_result", async (event, ctx) => {
		if (!isEnabled() || !config.scanToolResults || !toolSelected(event.toolName)) return;
		const content = event.content ?? [];
		const hasText = content.some((c) => c.type === "text" && c.text);
		if (!hasText && event.structuredContent === undefined) return;

		const path = typeof event.input?.path === "string" ? (event.input.path as string) : undefined;
		const entropy = !(path && config.entropy.skipPaths.some((suffix) => path.endsWith(suffix)));

		try {
			let count = 0;
			const types: string[] = [];
			const values: string[] = [];
			const newContent: typeof content = [];
			for (const block of content) {
				if (block.type !== "text" || !block.text) {
					newContent.push(block);
					continue;
				}
				const outcome = await scanner.redact(block.text, { entropy, useEngine: true, fileName: path });
				reportEngineError(ctx, outcome.engineError);
				count += outcome.count;
				types.push(...outcome.types);
				values.push(...outcome.values);
				newContent.push(outcome.count ? { ...block, text: outcome.text } : block);
			}

			// Structured output (MCP / outputSchema tools) must be redacted too.
			let structured = event.structuredContent;
			let structuredChanged = false;
			if (structured !== undefined) {
				structured = structuredClone(structured);
				mapStrings(structured, (s) => {
					const r = scanner.redactSync(s, { entropy });
					if (r.count) {
						structuredChanged = true;
						count += r.count;
						types.push(...r.types);
						values.push(...r.values);
						return r.text;
					}
					return s;
				});
			}

			if (count === 0) return;
			// The same secret can appear in several blocks and in structured content; count it once.
			count = new Set(values).size || count;
			const what = summary(count, types);

			if (config.mode === "block") {
				stats.blocked++;
				if (ctx.hasUI) ctx.ui.notify(`leak-guard: withheld ${event.toolName} output containing ${what}.`, "error");
				return {
					content: [
						{
							type: "text",
							text: `[leak-guard] The output of this ${event.toolName} call was withheld because it contains ${what}. Ask the user how to proceed.`,
						},
					],
				};
			}

			if (config.mode === "warn" && ctx.hasUI) {
				const sendOriginal = await ctx.ui.confirm(
					`Secrets in ${event.toolName} output`,
					`The ${event.toolName} result contains ${what}.\n\nSend it UNREDACTED to the model?\n(No = send with placeholders)`,
				);
				if (sendOriginal) {
					for (const v of values) scanner.sessionAllow.add(v);
					contextCache.clear();
					return;
				}
			}

			stats.toolResults += count;
			if (ctx.hasUI) ctx.ui.notify(`leak-guard: redacted ${what} from ${event.toolName} output.`, "warning");
			updateStatus(ctx);
			return structured !== undefined && structuredChanged
				? { content: newContent, structuredContent: structured }
				: structured !== undefined
					? { content: newContent, structuredContent: event.structuredContent }
					: { content: newContent };
		} catch (err) {
			const msg = (err as Error).message;
			if (!config.failClosed) {
				if (ctx.hasUI) ctx.ui.notify(`leak-guard: scan of ${event.toolName} output failed (${msg}); sent unscanned.`, "warning");
				return;
			}
			stats.blocked++;
			if (ctx.hasUI) ctx.ui.notify(`leak-guard: scan of ${event.toolName} output failed; output withheld (${msg}).`, "error");
			return {
				content: [
					{
						type: "text",
						text: `[leak-guard] Output withheld: the secret scan failed (${msg}). Ask the user to check /leak-guard status.`,
					},
				],
			};
		}
	});

	// ---------------------------------------------------------------- 3. context safety net

	pi.on("context", async (event, ctx) => {
		if (!isEnabled() || !config.scanContext) return;
		if (contextCache.size > 20_000) contextCache.clear();
		if (reportedHashes.size > 20_000) reportedHashes.clear();

		let changed = false;
		const freshValues = new Set<string>();
		const freshTypes: string[] = [];
		const newlyReported: string[] = [];
		const generation = `${vault.size}:${known.size}`;

		mapStrings(event.messages, (s) => {
			if (s.length < config.minSecretLength) return s;
			const hash = createHash("sha1").update(s).digest("base64");
			const key = `${generation}:${hash}`;
			const cached = contextCache.get(key);
			if (cached !== undefined) {
				if (cached === null) return s;
				changed = true;
				return cached;
			}
			// Entropy is skipped here: it already ran (with path-aware exclusions) on input and tool output.
			const r = scanner.redactSync(s, { entropy: false });
			if (r.count === 0) {
				contextCache.set(key, null);
				return s;
			}
			// Redacting may grow the vault; cache under the post-redaction generation as well.
			contextCache.set(key, r.text);
			contextCache.set(`${vault.size}:${known.size}:${hash}`, r.text);
			changed = true;
			if (!reportedHashes.has(hash)) {
				reportedHashes.add(hash);
				newlyReported.push(hash);
				for (const v of r.values) freshValues.add(v);
				freshTypes.push(...r.types);
			}
			return r.text;
		});

		if (!changed) return;
		if (newlyReported.length > 0) {
			// Persist so the same history is not re-announced after a restart (not sent to the model).
			try {
				pi.appendEntry(REPORTED_ENTRY, { hashes: newlyReported });
			} catch {
				// best effort
			}
		}
		if (freshValues.size > 0) {
			stats.context += freshValues.size;
			// Silent by default: notices are for the current message and tool output only.
			if (ctx.hasUI && config.notifySafetyNet) {
				ctx.ui.notify(
					`leak-guard: safety net hid ${summary(freshValues.size, freshTypes)} found in the conversation history ` +
						"(e.g. from before Leak Guard was active). The model only sees placeholders. Shown once per session.",
					"warning",
				);
			}
			updateStatus(ctx);
		}
		return { messages: event.messages };
	});

	// ---------------------------------------------------------------- 4. restore placeholders in tool args

	pi.on("tool_call", async (event, ctx) => {
		if (!isEnabled()) return;
		const input = event.input as Record<string, unknown>;
		const placeholders = new Set<string>();
		collectPlaceholders(input, placeholders);
		if (placeholders.size === 0) return;
		const list = [...placeholders].join(", ");
		const name = event.toolName;

		if (config.restoreInTools.includes(name)) {
			const unknown = [...placeholders].filter((p) => !vault.has(p));
			if (unknown.length) {
				stats.blocked++;
				return {
					block: true,
					reason:
						`leak-guard: ${unknown.join(", ")} cannot be restored because the original value is no longer in memory ` +
						"(for example after a restart, reload or fork). Writing the placeholder would overwrite the real secret. " +
						"Ask the user to make this change manually or to paste the value again.",
				};
			}

			// Only silently restore into files that already contain the secret (normal edits).
			// Writing a secret somewhere new needs the user's approval.
			const rawPath = typeof input.path === "string" ? input.path : undefined;
			let existing = "";
			if (rawPath) {
				try {
					const abs = resolve(ctx.cwd, rawPath);
					if (existsSync(abs)) existing = readFileSync(abs, "utf8");
				} catch {
					existing = "";
				}
			}
			const novel = [...placeholders].filter((p) => {
				const value = vault.restore(p).text;
				return !existing.includes(value);
			});
			if (novel.length) {
				if (!ctx.hasUI) {
					stats.blocked++;
					return {
						block: true,
						reason: `leak-guard: writing ${novel.join(", ")} to a new location needs user approval, which is unavailable in this mode.`,
					};
				}
				const ok = await ctx.ui.confirm(
					"Write a secret to a new location?",
					`The model wants to write ${novel.join(", ")} into ${rawPath ?? name}, which does not contain that secret yet.\n\nAllow the real value to be written? (The model still only sees the placeholder.)`,
				);
				if (!ok) {
					stats.blocked++;
					return {
						block: true,
						reason: `leak-guard: the user declined writing ${novel.join(", ")} to ${rawPath ?? "this location"}.`,
					};
				}
			}

			const restored = restoreInPlace(input, vault);
			stats.restored += restored;
			if (ctx.hasUI && restored) {
				ctx.ui.notify(`leak-guard: restored ${plural(restored, "secret")} into ${name} (hidden from the model).`, "info");
			}
			return;
		}

		if (config.blockPlaceholdersInTools.includes(name)) {
			stats.blocked++;
			return {
				block: true,
				reason:
					`leak-guard: the arguments contain redacted placeholder(s) ${list}. The real values are hidden from you and are ` +
					`not substituted into ${name} commands, so secrets cannot leave through shell commands. ` +
					"Use the edit/write tools to change files that contain them, or ask the user to run this step.",
			};
		}
	});

	// ---------------------------------------------------------------- commands

	const SUBCOMMANDS = [
		{ value: "status", label: "status – show mode, engine and counters" },
		{ value: "on", label: "on – enable redaction for this session" },
		{ value: "off", label: "off – disable redaction for this session" },
		{ value: "test", label: "test <text> – preview what would be redacted" },
		{ value: "allow", label: "allow <value> – never redact this value (this session)" },
		{ value: "setup", label: "setup – install the optional CredSweeper engine" },
		{ value: "reload", label: "reload – re-read config and known secrets" },
	];

	pi.registerCommand("leak-guard", {
		description: "Leak Guard (secret redaction): status | on | off | test <text> | allow <value> | setup | reload",
		getArgumentCompletions: (prefix: string) => {
			const items = SUBCOMMANDS.filter((s) => s.value.startsWith(prefix.trim()));
			return items.length ? items : null;
		},
		handler: async (args, ctx) => {
			// pi passes everything after "/leak-guard " (possibly ""). No subcommand means status.
			const trimmed = (args ?? "").trim();
			const firstSpace = trimmed.search(/\s/);
			const sub = (firstSpace === -1 ? trimmed : trimmed.slice(0, firstSpace)).toLowerCase() || "status";
			const rest = firstSpace === -1 ? "" : trimmed.slice(firstSpace).trim();

			switch (sub) {
				case "on":
					sessionEnabled = true;
					ctx.ui.notify("leak-guard: enabled.", "info");
					break;

				case "off":
					sessionEnabled = false;
					ctx.ui.notify("leak-guard: DISABLED for this session. Secrets will be sent to the model as-is.", "warning");
					break;

				case "test": {
					// Only the text after "test" is scanned. (Test is not a mode: the next message is a normal prompt.)
					const text = rest;
					if (!text) {
						ctx.ui.notify(
							"Usage: /leak-guard test <text>\n" +
								"Put the text on the same line, e.g.\n" +
								"  /leak-guard test password: Summer2024!\n" +
								"Nothing is sent to the model.",
							"info",
						);
						break;
					}
					// Preview with a throwaway vault so test values do not affect the session.
					const preview = new Scanner(() => config, new Vault(), known, engine);
					const r = await preview.redact(text, { entropy: true, useEngine: true });
					reportEngineError(ctx, r.engineError);
					ctx.ui.notify(
						r.count
							? `Would redact ${summary(r.count, r.types)}${r.engineUsed ? " [builtin+credsweeper]" : " [builtin]"}:\n\n${r.text}`
							: `Nothing would be redacted${r.engineUsed ? " [builtin+credsweeper]" : " [builtin]"} in: ${JSON.stringify(text.length > 120 ? `${text.slice(0, 120)}…` : text)}`,
						"info",
					);
					break;
				}

				case "allow":
					if (!rest) {
						ctx.ui.notify("Usage: /leak-guard allow <exact value>", "info");
						break;
					}
					scanner.sessionAllow.add(rest);
					contextCache.clear();
					ctx.ui.notify(
						`leak-guard: value allowed for this session. To make it permanent add it to allowlist.values in ${globalConfigPath()}.`,
						"info",
					);
					break;

				case "setup":
					await runSetup(pi, ctx, config, engine);
					engineErrorShown = false;
					break;

				case "reload":
					reload(ctx);
					engine.reset();
					engineErrorShown = false;
					ctx.ui.notify(
						`leak-guard: reloaded (${loaded.sources.length ? loaded.sources.join(", ") : "defaults"}).`,
						"info",
					);
					for (const w of loaded.warnings) ctx.ui.notify(`leak-guard: ${w}`, "warning");
					break;

				case "status": {
					const lines = [
						`leak-guard: ${isEnabled() ? "ENABLED" : "DISABLED"}${sessionEnabled !== undefined ? " (session override)" : ""}`,
						`mode: ${config.mode}   fail closed: ${config.failClosed}`,
						`scanning: input=${config.scanInput} tools=${config.scanToolResults ? config.tools.join(",") : "off"} context=${config.scanContext}`,
						`engine: ${engineLabel()}  [config: ${config.engine}]`,
						`credsweeper: ${engine.isInstalled() ? `installed (${engine.pythonPath()})` : isManagedInstallIncomplete() ? "setup incomplete – run /leak-guard setup again" : "not installed – run /leak-guard setup"}` +
							`${engine.version ? ` v${engine.version}` : ""} state=${engine.state}${engine.lastError ? ` error=${engine.lastError}` : ""}`,
						(() => {
							if (!config.gitleaks.enabled) return "gitleaks rules: off";
							const g = gitleaksInfo();
							return `gitleaks rules: ${g.rules} (gitleaks@${g.commit.slice(0, 12)})${g.failed.length ? ` failed=${g.failed.join(",")}` : ""}${config.gitleaks.disabledRules.length ? ` disabled=${config.gitleaks.disabledRules.join(",")}` : ""}`;
						})(),
						`decode: base64=${config.decode.base64} hex=${config.decode.hex}`,
						`known local secrets: ${known.size}${known.sourceList.length ? ` from ${known.sourceList.join(", ")}` : ""}`,
						`placeholders this session: ${vault.size}`,
						`redacted: input=${stats.input} tool output=${stats.toolResults} safety net=${stats.context}   restored=${stats.restored}   blocked=${stats.blocked}`,
						`config: ${loaded.sources.length ? loaded.sources.join(", ") : `defaults (create ${globalConfigPath()} to customise)`}`,
						...loaded.warnings.map((w) => `warning: ${w}`),
					];
					ctx.ui.notify(lines.join("\n"), "info");
					break;
				}

				default:
					ctx.ui.notify(`Unknown subcommand "${sub}". Use: ${SUBCOMMANDS.map((s) => s.value).join(" | ")}`, "warning");
			}
			updateStatus(ctx);
		},
	});
}
