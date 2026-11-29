# pi-secret-redact

A [pi](https://pi.dev) extension that stops credentials from reaching the model.

When you paste a JSON file, a `.env`, a stack trace or a `curl` command, or when the agent
reads a config file or runs `env`, the extension finds the secrets and replaces them with
placeholders such as `[REDACTED:password#1]` **before** anything is sent to the model.

```
you paste / tool output
   → secret-redact scans it locally
   → "password": "S3cr3t!"   becomes   "password": "[REDACTED:password#1]"
   → only the redacted text is sent to the model
```

Nothing is sent anywhere by this extension. Detection runs locally, in memory.

> **This reduces accidental leaks. It is not a guarantee.** Unusual or custom secret formats can
> slip through. Keep using a secret manager and rotate anything that leaks.

---

## Install

```bash
# from git
pi install git:github.com/<you>/pi-secret-redact

# or from a local checkout
pi install ./secret-detection-extension-pi

# project-only (writes to .pi/settings.json so the whole team gets it)
pi install --local git:github.com/<you>/pi-secret-redact
```

It works right after install. There is nothing else to set up. The footer shows
`🔒 redact: builtin` when it is active.

To try it once without installing:

```bash
pi -e ./secret-detection-extension-pi/src/index.ts
```

## What gets scanned

| Where | When | Detectors |
|---|---|---|
| **Your input** | every message you type or paste | all, including CredSweeper if installed |
| **Tool output** | `read`, `bash`, `grep`, MCP tools, … (all tools by default) | all, including CredSweeper if installed |
| **Safety net** | the whole conversation, before every model request | fast built-in detectors only |

The safety net catches anything the first two layers missed, such as output of `!` shell
commands or secrets that reappear without context later.

## How it detects secrets

Built-in detectors (pure TypeScript, no dependencies):

1. **Known local secrets:** exact matches of values from secret-looking environment
   variables (`*_TOKEN`, `*_SECRET`, `*_PASSWORD`, …) and project `.env` files. No false positives.
2. **Known formats:** AWS, GitHub, GitLab, Slack, Stripe, OpenAI, Anthropic, Google, Azure,
   npm, PyPI, SendGrid, JWTs, private keys (PEM/OpenSSH/PGP), credentials in URLs,
   `Authorization` headers and more.
3. **Key/value context:** values assigned to keys like `password`, `api_key`, `client_secret`
   or `token` in JSON, YAML, `.env`, INI, code, HTTP headers and CLI flags (`--password=…`).
   It also catches prose such as "the password is hunter2".
4. **High entropy:** long random-looking strings. Hex digests, UUIDs and lock files are skipped
   to keep false positives down.

Optional **CredSweeper** engine (Samsung, rules + ML model). See below.

## Editing files that contain secrets

The model only sees placeholders, so the extension takes care of edits:

- If the model calls `edit` or `write` with a placeholder, the **real value is restored** just
  before the tool runs. Your file keeps the real secret, and the model never sees it.
- Restoring into a file that **already contains** that secret happens automatically.
  Writing a secret to a **new place** asks for your approval first.
- Placeholders whose value is no longer known (after a restart, `/reload` or a fork) are
  **blocked**, so a placeholder can never overwrite your real secret.
- `bash` commands containing placeholders are **blocked** with an explanation. Real secrets are
  never substituted into shell commands, where they could be sent somewhere.

The placeholder ↔ value map lives in memory only. It is never written to disk or added to the
conversation.

## Commands

| Command | What it does |
|---|---|
| `/redact` or `/redact status` | Mode, engine, counters, config files in use |
| `/redact off` / `/redact on` | Turn redaction off or on for this session |
| `/redact test <text>` | Preview what would be redacted (or run with no text to test the editor contents) |
| `/redact allow <value>` | Never redact this exact value in this session (false positive) |
| `/redact setup` | Install the optional CredSweeper engine (asks first) |
| `/redact reload` | Re-read config files and known local secrets |

## Optional: CredSweeper engine

[CredSweeper](https://github.com/Samsung/CredSweeper) adds an ML model that is better at
generic passwords and filters out fake or test values. It needs Python 3.11+.

```
/redact setup
```

This command:

- uses `uv` if available (it downloads Python 3.12 if needed), otherwise a Python 3.11+ on your PATH
- creates a private environment in `~/.pi/agent/secret-redact/venv`
- installs a pinned version (`credsweeper==1.19.6`)
- asks for confirmation before doing anything

After setup the footer shows `🔒 redact: builtin+credsweeper`. CredSweeper runs as one
long-lived local process (its model loads once) and scans text in memory. Nothing is written
to disk. If it fails or is missing, the extension falls back to the built-in detectors and tells you.

To uninstall it, delete `~/.pi/agent/secret-redact/`.

## Configuration

Optional. Create `~/.pi/agent/secret-redact.json` (global) or `.pi/secret-redact.json` (project,
only read when the project is trusted). Only the keys you set are changed. See
[`secret-redact.example.json`](./secret-redact.example.json).

| Key | Default | Meaning |
|---|---|---|
| `mode` | `"redact"` | `redact` = replace with placeholders, `block` = refuse to send, `warn` = ask each time |
| `failClosed` | `true` | If a scan fails, refuse to send instead of sending unscanned text |
| `scanInput` / `scanToolResults` / `scanContext` | `true` | Turn individual layers on or off |
| `tools` | `["*"]` | Which tools' output to scan |
| `restoreInTools` | `["edit", "write"]` | Tools that get real values restored into their arguments |
| `blockPlaceholdersInTools` | `["bash"]` | Tools that are blocked when their arguments contain placeholders |
| `minSecretLength` | `6` | Ignore shorter values |
| `entropy.enabled` / `minLength` / `threshold` | `true` / `24` / `4.0` | High-entropy detection |
| `entropy.skipPaths` | lock files, `.min.js`, `.map`, … | Files read with `read` that skip entropy detection |
| `knownSecrets.env` | `true` | Exact-match values of secret-looking env vars |
| `knownSecrets.dotenvFiles` | `.env`, `.env.local`, … | Project dotenv files whose values are exact-matched |
| `engine` | `"auto"` | `auto` = use CredSweeper if installed, `builtin`, or `credsweeper` |
| `credsweeper.mlThreshold` | `"low"` | `lowest` … `highest`, or a number. Lower catches more |
| `credsweeper.python` | managed venv | Use your own Python that has `credsweeper` installed |
| `allowlist.values` / `allowlist.patterns` | `[]` | Values or regexes that are never redacted |

A project config **cannot turn protection off** (`enabled`, `scanInput`, `scanToolResults`,
`scanContext` and `failClosed` set to `false` are ignored there), so a cloned repository cannot
silently disable it.

## Limitations

- **Unknown formats:** a short custom password with no telling key name may not be detected.
- **Encoded output:** secrets printed as base64, hex or split into pieces (e.g. `base64 .env`)
  are not recognised unless they look random enough for the entropy check.
- **Images and screenshots** are not scanned.
- **Local session files:** the transcript in `~/.pi/agent/sessions` stores the redacted text you
  sent, but tool arguments that had secrets restored into them can contain the real value
  locally. The model still receives placeholders thanks to the safety net.
- **After a restart** the placeholder map is gone. Old placeholders in a resumed session can no
  longer be restored, so edits that use them are blocked rather than corrupting files.
- **Performance:** with CredSweeper enabled, each message and tool result is scanned by the
  worker (usually milliseconds to a few hundred ms). The per-request safety net uses only the
  fast built-in detectors and caches results.

## Project layout

```
src/
  index.ts              hooks (input, tool_result, context, tool_call) + /redact command
  config.ts             defaults and config loading
  scanner.ts            combines detectors and the optional engine
  redactor.ts           placeholder vault: redact / restore
  setup.ts              /redact setup (managed CredSweeper venv)
  detectors/
    patterns.ts         known credential formats
    keyvalue.ts         key-name context (JSON/YAML/env/code/flags/prose)
    entropy.ts          high-entropy strings
    known.ts            exact match against local env / .env values
    common.ts           shared helpers
  engines/
    credsweeper.ts      long-lived Python worker client
python/
  credsweeper_worker.py JSON-lines worker that scans text in memory
```

## Development

```bash
npm install      # dev dependencies only (types, TypeScript)
npm run check    # type-check
```

## License

MIT
