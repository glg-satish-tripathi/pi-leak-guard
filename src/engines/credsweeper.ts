import { type ChildProcess, spawn } from "node:child_process";
import { existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import type { RedactConfig } from "../config.ts";
import { extensionDataDir } from "../config.ts";
import type { Finding } from "../types.ts";
import { isUnlikelySecretValue } from "../detectors/common.ts";

export type EngineState = "not-installed" | "stopped" | "starting" | "ready" | "failed";

interface Pending {
	resolve: (findings: Finding[]) => void;
	reject: (err: Error) => void;
	timer: NodeJS.Timeout;
}

interface WorkerFinding {
	rule: string;
	value: string;
	probability: number | null;
}

function moduleDir(): string {
	try {
		return dirname(fileURLToPath(import.meta.url));
	} catch {
		return __dirname;
	}
}

/** Path of the Python worker shipped with the package. */
export function workerScriptPath(): string {
	return join(moduleDir(), "..", "..", "python", "credsweeper_worker.py");
}

export function managedVenvDir(): string {
	return join(extensionDataDir(), "venv");
}

/** Written by /leak-guard setup only after CredSweeper imports successfully in the venv. */
export function installMarkerPath(): string {
	return join(managedVenvDir(), ".pi-leak-guard-installed.json");
}

/** Marker written by versions released as pi-secret-redact (before the rename). */
export function legacyInstallMarkerPath(): string {
	return join(managedVenvDir(), ".pi-secret-redact-installed.json");
}

export function hasInstallMarker(): boolean {
	return existsSync(installMarkerPath()) || existsSync(legacyInstallMarkerPath());
}

/** The managed venv exists but setup did not finish (no marker). */
export function isManagedInstallIncomplete(): boolean {
	return existsSync(managedVenvDir()) && !hasInstallMarker();
}

export function managedPythonPath(): string {
	return process.platform === "win32"
		? join(managedVenvDir(), "Scripts", "python.exe")
		: join(managedVenvDir(), "bin", "python");
}

function ruleToType(rule: string): string {
	const t = rule
		.toLowerCase()
		.replace(/[^a-z0-9]+/g, "_")
		.replace(/^_+|_+$/g, "");
	return t || "credential";
}

/**
 * Optional second-opinion detector backed by Samsung CredSweeper running in a
 * long-lived Python process. Started lazily, stopped on session shutdown.
 */
export class CredSweeperEngine {
	state: EngineState = "stopped";
	lastError?: string;
	version?: string;

	private proc?: ChildProcess;
	private buffer = "";
	private pending = new Map<number, Pending>();
	private nextId = 1;
	private starting?: Promise<void>;

	constructor(private readonly getConfig: () => RedactConfig) {}

	pythonPath(): string | undefined {
		const explicit = this.getConfig().credsweeper.python;
		if (explicit) return explicit;
		const managed = managedPythonPath();
		// Only trust the managed venv once setup has verified the install.
		return existsSync(managed) && hasInstallMarker() ? managed : undefined;
	}

	isInstalled(): boolean {
		return this.pythonPath() !== undefined && existsSync(workerScriptPath());
	}

	/** Usable right now or after a lazy start. */
	isUsable(): boolean {
		return this.isInstalled() && this.state !== "failed";
	}

	/** Allow another attempt after a failure (e.g. after `/leak-guard setup`). */
	reset(): void {
		this.stop();
		this.state = "stopped";
		this.lastError = undefined;
	}

	private start(): Promise<void> {
		if (this.state === "ready" && this.proc) return Promise.resolve();
		if (this.starting) return this.starting;

		const python = this.pythonPath();
		if (!python) {
			this.state = "not-installed";
			return Promise.reject(
				new Error(
					isManagedInstallIncomplete()
						? "CredSweeper setup did not finish (environment exists but the package is missing). Run /leak-guard setup again."
						: "CredSweeper is not installed. Run /leak-guard setup.",
				),
			);
		}

		const cfg = this.getConfig().credsweeper;
		this.state = "starting";
		this.starting = new Promise<void>((resolve, reject) => {
			let settled = false;
			const fail = (msg: string) => {
				this.state = "failed";
				this.lastError = msg;
				this.stop();
				if (!settled) {
					settled = true;
					reject(new Error(msg));
				}
			};

			let proc: ChildProcess;
			try {
				proc = spawn(python, [workerScriptPath(), String(cfg.mlThreshold)], {
					stdio: ["pipe", "pipe", "pipe"],
					env: { ...process.env, PYTHONUNBUFFERED: "1", PYTHONIOENCODING: "utf-8" },
				});
			} catch (err) {
				fail(`Cannot start CredSweeper worker: ${(err as Error).message}`);
				return;
			}
			this.proc = proc;

			const startupTimer = setTimeout(
				() => fail(`CredSweeper worker did not start within ${cfg.startupTimeoutMs} ms`),
				cfg.startupTimeoutMs,
			);

			proc.on("error", (err) => {
				clearTimeout(startupTimer);
				fail(`CredSweeper worker error: ${err.message}`);
			});
			proc.on("exit", (code, signal) => {
				clearTimeout(startupTimer);
				const msg = `CredSweeper worker exited (${signal ?? code})`;
				this.rejectAll(new Error(msg));
				this.proc = undefined;
				if (!settled) fail(msg);
				else if (this.state === "ready") this.state = "stopped";
			});
			// Drain stderr so the pipe never fills up; contents are discarded on purpose
			// because they may include scanned text.
			proc.stderr?.on("data", () => {});
			proc.stdout?.setEncoding("utf8");
			proc.stdout?.on("data", (chunk: string) => {
				this.buffer += chunk;
				let nl: number;
				while ((nl = this.buffer.indexOf("\n")) !== -1) {
					const line = this.buffer.slice(0, nl).trim();
					this.buffer = this.buffer.slice(nl + 1);
					if (!line) continue;
					let msg: any;
					try {
						msg = JSON.parse(line);
					} catch {
						continue;
					}
					if (!settled && "ready" in msg) {
						clearTimeout(startupTimer);
						if (msg.ready) {
							settled = true;
							this.state = "ready";
							this.version = msg.version;
							resolve();
						} else {
							fail(String(msg.error ?? "CredSweeper worker failed to start"));
						}
						continue;
					}
					this.handleResponse(msg);
				}
			});
		}).finally(() => {
			this.starting = undefined;
		});
		return this.starting;
	}

	private handleResponse(msg: { id?: number; ok?: boolean; findings?: WorkerFinding[]; error?: string }): void {
		if (typeof msg.id !== "number") return;
		const p = this.pending.get(msg.id);
		if (!p) return;
		this.pending.delete(msg.id);
		clearTimeout(p.timer);
		if (!msg.ok) {
			p.reject(new Error(`CredSweeper scan failed (${msg.error ?? "unknown error"})`));
			return;
		}
		const findings: Finding[] = [];
		const ignored = new Set((this.getConfig().credsweeper.ignoreRules ?? []).map(ruleToType));
		for (const f of msg.findings ?? []) {
			if (!f.value || isUnlikelySecretValue(f.value, 4)) continue;
			if (ignored.has(ruleToType(f.rule))) continue;
			findings.push({
				value: f.value,
				type: ruleToType(f.rule),
				source: "credsweeper",
				confidence: typeof f.probability === "number" ? f.probability : 0.85,
			});
		}
		p.resolve(findings);
	}

	private rejectAll(err: Error): void {
		for (const [id, p] of this.pending) {
			clearTimeout(p.timer);
			p.reject(err);
			this.pending.delete(id);
		}
	}

	async scan(text: string, fileName: string): Promise<Finding[]> {
		await this.start();
		const proc = this.proc;
		if (!proc || !proc.stdin) throw new Error("CredSweeper worker is not running");
		const id = this.nextId++;
		const timeoutMs = this.getConfig().credsweeper.timeoutMs;
		return new Promise<Finding[]>((resolve, reject) => {
			const timer = setTimeout(() => {
				this.pending.delete(id);
				reject(new Error(`CredSweeper scan timed out after ${timeoutMs} ms`));
				// A stuck worker is restarted on the next scan.
				this.stop();
			}, timeoutMs);
			this.pending.set(id, { resolve, reject, timer });
			proc.stdin!.write(`${JSON.stringify({ id, text, name: fileName })}\n`, (err) => {
				if (err) {
					clearTimeout(timer);
					this.pending.delete(id);
					reject(err);
				}
			});
		});
	}

	stop(): void {
		const proc = this.proc;
		this.proc = undefined;
		this.buffer = "";
		this.rejectAll(new Error("CredSweeper worker stopped"));
		if (proc && proc.exitCode === null) {
			try {
				proc.stdin?.end();
				proc.kill();
			} catch {
				// ignore
			}
		}
		if (this.state === "ready" || this.state === "starting") this.state = "stopped";
	}
}
