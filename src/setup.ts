import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import type { ExtensionAPI, ExtensionCommandContext } from "@earendil-works/pi-coding-agent";
import { extensionDataDir, type RedactConfig } from "./config.ts";
import {
	type CredSweeperEngine,
	installMarkerPath,
	legacyInstallMarkerPath,
	managedPythonPath,
	managedVenvDir,
} from "./engines/credsweeper.ts";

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
 * `/leak-guard setup`: create a private virtual environment under pi's agent dir and
 * install a pinned CredSweeper into it. Always asks before doing anything.
 */
export async function runSetup(
	pi: ExtensionAPI,
	ctx: ExtensionCommandContext,
	config: RedactConfig,
	engine: CredSweeperEngine,
): Promise<void> {
	if (!ctx.hasUI) {
		console.error("leak-guard: /leak-guard setup needs an interactive session.");
		return;
	}

	const venv = managedVenvDir();
	const python = managedPythonPath();
	const pkg = `credsweeper==${config.credsweeper.version}`;
	const steps: Step[] = [];

	const uv = await tryExec(pi, "uv", ["--version"]);
	if (uv && uv.code === 0) {
		steps.push({
			cmd: "uv",
			args: ["venv", "--clear", "--python", "3.12", venv],
			label: "Create Python 3.12 environment (uv)",
		});
		steps.push({ cmd: "uv", args: ["pip", "install", "--python", python, pkg], label: `Install ${pkg} (uv)` });
	} else {
		const sysPython = await findPython(pi);
		if (!sysPython) {
			ctx.ui.notify(
				"leak-guard: CredSweeper needs Python 3.11+ and none was found.\n" +
					"Install uv (https://docs.astral.sh/uv/) or Python 3.11+, then run /leak-guard setup again.\n" +
					"The built-in detectors keep working without it.",
				"error",
			);
			return;
		}
		steps.push({
			cmd: sysPython,
			args: ["-m", "venv", "--clear", venv],
			label: `Create environment (${sysPython} -m venv)`,
		});
		steps.push({ cmd: python, args: ["-m", "pip", "install", "--upgrade", "pip"], label: "Upgrade pip" });
		steps.push({ cmd: python, args: ["-m", "pip", "install", pkg], label: `Install ${pkg}` });
	}

	const ok = await ctx.ui.confirm(
		"Install CredSweeper for leak-guard?",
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
		ctx.ui.notify("leak-guard: setup cancelled.", "info");
		return;
	}

	mkdirSync(extensionDataDir(), { recursive: true });
	engine.stop();
	// Remove any old marker so a failed run is never mistaken for a working install.
	rmSync(installMarkerPath(), { force: true });
	rmSync(legacyInstallMarkerPath(), { force: true });

	// Final step: prove the package imports in the venv before marking it installed.
	steps.push({
		cmd: python,
		args: ["-c", "import credsweeper; print(credsweeper.__version__)"],
		label: "Verify CredSweeper imports",
	});

	for (const [i, step] of steps.entries()) {
		ctx.ui.setStatus("leak-guard", `leak-guard: setup ${i + 1}/${steps.length}…`);
		ctx.ui.notify(`leak-guard: ${step.label}…`, "info");
		const r = await tryExec(pi, step.cmd, step.args, 15 * 60_000);
		if (!r || r.code !== 0) {
			ctx.ui.notify(
				`leak-guard: setup failed at "${step.label}".\n${r ? tail(r.stderr || r.stdout) : "command could not be started"}`,
				"error",
			);
			ctx.ui.setStatus("leak-guard", undefined);
			return;
		}
	}

	writeFileSync(
		installMarkerPath(),
		JSON.stringify({ package: pkg, installedAt: new Date().toISOString() }, null, 2),
	);

	engine.reset();
	ctx.ui.notify("leak-guard: loading CredSweeper model…", "info");
	try {
		await engine.scan("warmup = 1", "input.txt");
		ctx.ui.notify(`leak-guard: CredSweeper ${engine.version ?? ""} is ready.`, "info");
	} catch (err) {
		ctx.ui.notify(`leak-guard: CredSweeper installed but failed to start: ${(err as Error).message}`, "error");
	}
	ctx.ui.setStatus("leak-guard", undefined);
}
