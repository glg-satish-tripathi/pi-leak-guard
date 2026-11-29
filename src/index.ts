/**
 * pi-secret-redact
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
import { DEFAULT_CONFIG, globalConfigPath, type LoadedConfig, loadConfig, type RedactConfig } from "./config.ts";
import { KnownSecrets } from "./detectors/known.ts";
import { CredSweeperEngine } from "./engines/credsweeper.ts";
import { maxPlaceholderNumber, Vault } from "./redactor.ts";
import { Scanner, type ScanOutcome } from "./scanner.ts";
import { runSetup } from "./setup.ts";

const STATUS_KEY = "secret-redact";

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

export default function secretRedact(pi: ExtensionAPI) {
	let loaded: LoadedConfig = { config: structuredClone(DEFAULT_CONFIG), sources: [], warnings: [] };
	let config: RedactConfig = loaded.config;
	/** `/redact on|off` override for this session. */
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
			ctx.ui.setStatus(STATUS_KEY, "🔓 redact: OFF");
			return;
		}
		const total = stats.input + stats.toolResults + stats.context;
		ctx.ui.setStatus(STATUS_KEY, `🔒 redact: ${engineLabel()}${total ? ` · ${total}` : ""}`);
	};

	const reportEngineError = (ctx: ExtensionContext, err: string | undefined) => {
		if (!err || engineErrorShown) return;
		engineErrorShown = true;
		if (ctx.hasUI) {
			ctx.ui.notify(
				`secret-redact: CredSweeper unavailable (${err}). Built-in detectors are still active. See /redact status.`,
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

	pi.on("session_start", async (_event, ctx) => {
		reload(ctx);
		try {
			vault.seedCounter(maxPlaceholderNumber(JSON.stringify(ctx.sessionManager.getEntries())));
		} catch {
			// best effort
		}
		if (ctx.hasUI) {
			for (const w of loaded.warnings) ctx.ui.notify(`secret-redact: ${w}`, "warning");
			if (config.engine === "credsweeper" && !engine.isInstalled()) {
				ctx.ui.notify(
					"secret-redact: engine is set to credsweeper but it is not installed. Run /redact setup. Using built-in detectors.",
					"warning",
				);
			}
		}
		updateStatus(ctx);
	});

	pi.on("session_shutdown", async () => {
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
						`secret-redact: scan failed, message NOT sent (${(err as Error).message}). Use /redact off to bypass.`,
						"error",
					);
				}
				keepDraft();
				return { action: "handled" };
			}
			if (ctx.hasUI) ctx.ui.notify(`secret-redact: scan failed, sending unscanned (${(err as Error).message})`, "warning");
			return { action: "continue" };
		}
		reportEngineError(ctx, outcome.engineError);

		if (outcome.count === 0) return { action: "continue" };
		const what = summary(outcome.count, outcome.types);

		if (config.mode === "block") {
			stats.blocked++;
			if (ctx.hasUI) {
				ctx.ui.notify(`secret-redact: message NOT sent, it contains ${what}. Remove them or use /redact off.`, "error");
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
		if (ctx.hasUI) ctx.ui.notify(`secret-redact: redacted ${what} from your message.`, "warning");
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
			const what = summary(count, types);

			if (config.mode === "block") {
				stats.blocked++;
				if (ctx.hasUI) ctx.ui.notify(`secret-redact: withheld ${event.toolName} output containing ${what}.`, "error");
				return {
					content: [
						{
							type: "text",
							text: `[secret-redact] The output of this ${event.toolName} call was withheld because it contains ${what}. Ask the user how to proceed.`,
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
			if (ctx.hasUI) ctx.ui.notify(`secret-redact: redacted ${what} from ${event.toolName} output.`, "warning");
			updateStatus(ctx);
			return structured !== undefined && structuredChanged
				? { content: newContent, structuredContent: structured }
				: structured !== undefined
					? { content: newContent, structuredContent: event.structuredContent }
					: { content: newContent };
		} catch (err) {
			const msg = (err as Error).message;
			if (!config.failClosed) {
				if (ctx.hasUI) ctx.ui.notify(`secret-redact: scan of ${event.toolName} output failed (${msg}); sent unscanned.`, "warning");
				return;
			}
			stats.blocked++;
			if (ctx.hasUI) ctx.ui.notify(`secret-redact: scan of ${event.toolName} output failed; output withheld (${msg}).`, "error");
			return {
				content: [
					{
						type: "text",
						text: `[secret-redact] Output withheld: the secret scan failed (${msg}). Ask the user to check /redact status.`,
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
		let fresh = 0;
		const freshTypes: string[] = [];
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
				fresh += r.count;
				freshTypes.push(...r.types);
			}
			return r.text;
		});

		if (!changed) return;
		if (fresh > 0) {
			stats.context += fresh;
			if (ctx.hasUI) {
				ctx.ui.notify(`secret-redact: safety net redacted ${summary(fresh, freshTypes)} from the conversation.`, "warning");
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
						`secret-redact: ${unknown.join(", ")} cannot be restored because the original value is no longer in memory ` +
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
						reason: `secret-redact: writing ${novel.join(", ")} to a new location needs user approval, which is unavailable in this mode.`,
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
						reason: `secret-redact: the user declined writing ${novel.join(", ")} to ${rawPath ?? "this location"}.`,
					};
				}
			}

			const restored = restoreInPlace(input, vault);
			stats.restored += restored;
			if (ctx.hasUI && restored) {
				ctx.ui.notify(`secret-redact: restored ${plural(restored, "secret")} into ${name} (hidden from the model).`, "info");
			}
			return;
		}

		if (config.blockPlaceholdersInTools.includes(name)) {
			stats.blocked++;
			return {
				block: true,
				reason:
					`secret-redact: the arguments contain redacted placeholder(s) ${list}. The real values are hidden from you and are ` +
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

	pi.registerCommand("redact", {
		description: "Secret redaction: status | on | off | test <text> | allow <value> | setup | reload",
		getArgumentCompletions: (prefix: string) => {
			const items = SUBCOMMANDS.filter((s) => s.value.startsWith(prefix.trim()));
			return items.length ? items : null;
		},
		handler: async (args, ctx) => {
			const trimmed = (args ?? "").trim();
			const [sub = "status", ...restParts] = trimmed.split(/\s+/);
			const rest = trimmed.slice(sub.length).trim();
			void restParts;

			switch (sub) {
				case "on":
					sessionEnabled = true;
					ctx.ui.notify("secret-redact: enabled.", "info");
					break;

				case "off":
					sessionEnabled = false;
					ctx.ui.notify("secret-redact: DISABLED for this session. Secrets will be sent to the model as-is.", "warning");
					break;

				case "test": {
					const text = rest || ctx.ui.getEditorText();
					if (!text) {
						ctx.ui.notify("Usage: /redact test <text>  (or type text in the editor and run /redact test)", "info");
						break;
					}
					// Preview with a throwaway vault so test values do not affect the session.
					const preview = new Scanner(() => config, new Vault(), known, engine);
					const r = await preview.redact(text, { entropy: true, useEngine: true });
					reportEngineError(ctx, r.engineError);
					ctx.ui.notify(
						r.count
							? `Would redact ${summary(r.count, r.types)}${r.engineUsed ? " [builtin+credsweeper]" : " [builtin]"}:\n\n${r.text}`
							: `Nothing would be redacted${r.engineUsed ? " [builtin+credsweeper]" : " [builtin]"}.`,
						"info",
					);
					break;
				}

				case "allow":
					if (!rest) {
						ctx.ui.notify("Usage: /redact allow <exact value>", "info");
						break;
					}
					scanner.sessionAllow.add(rest);
					contextCache.clear();
					ctx.ui.notify(
						`secret-redact: value allowed for this session. To make it permanent add it to allowlist.values in ${globalConfigPath()}.`,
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
						`secret-redact: reloaded (${loaded.sources.length ? loaded.sources.join(", ") : "defaults"}).`,
						"info",
					);
					for (const w of loaded.warnings) ctx.ui.notify(`secret-redact: ${w}`, "warning");
					break;

				case "status": {
					const lines = [
						`secret-redact: ${isEnabled() ? "ENABLED" : "DISABLED"}${sessionEnabled !== undefined ? " (session override)" : ""}`,
						`mode: ${config.mode}   fail closed: ${config.failClosed}`,
						`scanning: input=${config.scanInput} tools=${config.scanToolResults ? config.tools.join(",") : "off"} context=${config.scanContext}`,
						`engine: ${engineLabel()}  [config: ${config.engine}]`,
						`credsweeper: ${engine.isInstalled() ? `installed (${engine.pythonPath()})` : "not installed – run /redact setup"}` +
							`${engine.version ? ` v${engine.version}` : ""} state=${engine.state}${engine.lastError ? ` error=${engine.lastError}` : ""}`,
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
