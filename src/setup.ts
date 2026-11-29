import { mkdirSync } from "node:fs";
import type { ExtensionAPI, ExtensionCommandContext } from "@earendil-works/pi-coding-agent";
import { extensionDataDir, type RedactConfig } from "./config.ts";
import { type CredSweeperEngine, managedPythonPath, managedVenvDir } from "./engines/credsweeper.ts";

type Step = { cmd: string; args: string[]; label: string };

async function tryExec(pi: ExtensionAPI, cmd: string, args: string[], timeout = 10_000) {
	try {
		return await pi.exec(cmd, args, { timeout });
	} catch {
		return undefined;
	}
}

/** Find a Python >= 3.11 on PATH (CredSweeper requirement). */
async function findPython(pi: ExtensionAPI): Promise<string | undefined> {
	const candidates =
		process.platform === "win32"
			? ["py", "python", "python3"]
			: ["python3.13", "python3.12", "python3.11", "python3.14", "python3", "python"];
	for (const c of candidates) {
		const r = await tryExec(pi, c, ["-c", "import sys; print(int(sys.version_info >= (3, 11)))"]);
		if (r && r.code === 0 && r.stdout.trim() === "1") return c;
	}
	return undefined;
}

function tail(s: string, lines = 8): string {
	return s.trim().split(/\r?\n/).slice(-lines).join("\n");
}

/**
 * `/redact setup`: create a private virtual environment under pi's agent dir and
 * install a pinned CredSweeper into it. Always asks before doing anything.
 */
export async function runSetup(
	pi: ExtensionAPI,
	ctx: ExtensionCommandContext,
	config: RedactConfig,
	engine: CredSweeperEngine,
): Promise<void> {
	if (!ctx.hasUI) {
		console.error("secret-redact: /redact setup needs an interactive session.");
		return;
	}

	const venv = managedVenvDir();
	const python = managedPythonPath();
	const pkg = `credsweeper==${config.credsweeper.version}`;
	const steps: Step[] = [];

	const uv = await tryExec(pi, "uv", ["--version"]);
	if (uv && uv.code === 0) {
		steps.push({ cmd: "uv", args: ["venv", "--python", "3.12", venv], label: "Create Python 3.12 environment (uv)" });
		steps.push({ cmd: "uv", args: ["pip", "install", "--python", python, pkg], label: `Install ${pkg} (uv)` });
	} else {
		const sysPython = await findPython(pi);
		if (!sysPython) {
			ctx.ui.notify(
				"secret-redact: CredSweeper needs Python 3.11+ and none was found.\n" +
					"Install uv (https://docs.astral.sh/uv/) or Python 3.11+, then run /redact setup again.\n" +
					"The built-in detectors keep working without it.",
				"error",
			);
			return;
		}
		steps.push({ cmd: sysPython, args: ["-m", "venv", venv], label: `Create environment (${sysPython} -m venv)` });
		steps.push({ cmd: python, args: ["-m", "pip", "install", "--upgrade", "pip"], label: "Upgrade pip" });
		steps.push({ cmd: python, args: ["-m", "pip", "install", pkg], label: `Install ${pkg}` });
	}

	const ok = await ctx.ui.confirm(
		"Install CredSweeper for secret-redact?",
		[
			"This enables the optional CredSweeper engine (rules + ML) on top of the built-in detectors.",
			"",
			`Location: ${venv}`,
			"Steps:",
			...steps.map((s) => `  • ${s.label}`),
			"",
			"It downloads packages from PyPI (a few hundred MB including the ML runtime).",
			"Nothing outside that folder is changed. Delete the folder to uninstall.",
		].join("\n"),
	);
	if (!ok) {
		ctx.ui.notify("secret-redact: setup cancelled.", "info");
		return;
	}

	mkdirSync(extensionDataDir(), { recursive: true });
	engine.stop();

	for (const [i, step] of steps.entries()) {
		ctx.ui.setStatus("secret-redact", `redact: setup ${i + 1}/${steps.length}…`);
		ctx.ui.notify(`secret-redact: ${step.label}…`, "info");
		const r = await tryExec(pi, step.cmd, step.args, 15 * 60_000);
		if (!r || r.code !== 0) {
			ctx.ui.notify(
				`secret-redact: setup failed at "${step.label}".\n${r ? tail(r.stderr || r.stdout) : "command could not be started"}`,
				"error",
			);
			ctx.ui.setStatus("secret-redact", undefined);
			return;
		}
	}

	engine.reset();
	ctx.ui.notify("secret-redact: loading CredSweeper model…", "info");
	try {
		await engine.scan("warmup = 1", "input.txt");
		ctx.ui.notify(`secret-redact: CredSweeper ${engine.version ?? ""} is ready.`, "info");
	} catch (err) {
		ctx.ui.notify(`secret-redact: CredSweeper installed but failed to start: ${(err as Error).message}`, "error");
	}
	ctx.ui.setStatus("secret-redact", undefined);
}
