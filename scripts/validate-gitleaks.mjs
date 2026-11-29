#!/usr/bin/env node
/**
 * Validates src/detectors/gitleaks-rules.generated.ts after a sync:
 *   1. every rule and allowlist regex compiles in this Node version
 *   2. the rule count did not collapse (protects against a broken upstream file)
 *   3. no rule is pathologically slow on adversarial input (JS regexes backtrack;
 *      Go RE2 does not, so a rule that is fine in Gitleaks can freeze pi)
 *
 * Usage: node scripts/validate-gitleaks.mjs [--min-rules 150] [--max-ms 300]
 * Exit code 1 on any failure.
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const file = join(root, "src", "detectors", "gitleaks-rules.generated.ts");

const arg = (name, fallback) => {
	const i = process.argv.indexOf(name);
	return i === -1 ? fallback : Number(process.argv[i + 1]);
};
const MIN_RULES = arg("--min-rules", 150);
const MAX_MS = arg("--max-ms", 300);
/** Matches MAX_LINE_LENGTH in src/detectors/gitleaks.ts: single-line rules never see longer input. */
const LINE = 8000;

function extract(text, name) {
	const marker = `export const ${name}`;
	const start = text.indexOf(marker);
	if (start === -1) throw new Error(`${name} not found`);
	const eq = text.indexOf("=", start);
	const next = text.indexOf("\nexport const ", eq);
	const raw = text.slice(eq + 1, next === -1 ? undefined : next).trim().replace(/;$/, "");
	return JSON.parse(raw);
}

function compile(source, flags) {
	try {
		return new RegExp(source, flags);
	} catch {
		const f = new Set(flags.split(""));
		const flat = source.replace(/\(\?(-?)([ims]+):/g, (_m, neg, fl) => {
			if (!neg) for (const c of fl) f.add(c);
			return "(?:";
		});
		return new RegExp(flat, [...f].join("")); // throws if still invalid
	}
}

const text = readFileSync(file, "utf8");
const rules = extract(text, "GITLEAKS_RULES");
const globalAllow = extract(text, "GITLEAKS_GLOBAL_ALLOWLIST");
const meta = extract(text, "GITLEAKS_META");
const errors = [];

if (rules.length < MIN_RULES) errors.push(`only ${rules.length} rules (expected at least ${MIN_RULES})`);

const compiled = [];
for (const r of rules) {
	try {
		compiled.push({ rule: r, re: compile(r.source, `${r.flags}g`) });
	} catch (e) {
		errors.push(`rule ${r.id}: does not compile (${e.message})`);
	}
	for (const al of r.allowlists) {
		for (const x of al.regexes) {
			try {
				compile(x.source, x.flags);
			} catch (e) {
				errors.push(`rule ${r.id} allowlist: does not compile (${e.message})`);
			}
		}
	}
}
for (const x of globalAllow.regexes) {
	try {
		compile(x.source, x.flags);
	} catch (e) {
		errors.push(`global allowlist: does not compile (${e.message})`);
	}
}

// Adversarial inputs: long runs that make backtracking regexes explode.
function inputsFor(rule) {
	const kw = rule.keywords[0] ?? "key";
	const fill = (s) => s.repeat(Math.ceil(LINE / s.length)).slice(0, LINE);
	return [
		fill("a"),
		fill("a1"),
		fill(" "),
		fill("=-"),
		`${kw}=${fill("a1B2")}`.slice(0, LINE),
		`${kw}: "${fill("x")}`.slice(0, LINE),
		`${kw}${fill(" \t")}`.slice(0, LINE),
		`curl ${fill("-H ")}`.slice(0, LINE),
		`-----BEGIN PRIVATE KEY-----${"A".repeat(20000)}`,
	];
}

const slow = [];
for (const { rule, re } of compiled) {
	let worst = 0;
	for (const input of inputsFor(rule)) {
		const t0 = performance.now();
		for (const _ of input.matchAll(re)) {
			// consume
		}
		worst = Math.max(worst, performance.now() - t0);
	}
	if (worst > MAX_MS) slow.push(`${rule.id} (${worst.toFixed(0)} ms)`);
}
if (slow.length) errors.push(`slow rules over ${MAX_MS} ms: ${slow.join(", ")}`);

console.log(`gitleaks@${String(meta.commit).slice(0, 12)}: ${rules.length} rules, ${compiled.length} compiled, node ${process.version}`);
if (errors.length) {
	for (const e of errors) console.error(`✗ ${e}`);
	process.exit(1);
}
console.log("✓ all checks passed");
