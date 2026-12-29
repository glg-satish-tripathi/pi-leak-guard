<p align="center">
  <img src="assets/logo.svg" width="120" alt="Pi Leak Guard logo">
</p>

<h1 align="center">Pi Leak Guard</h1>

<p align="center">
  <b>Stop secrets from reaching the model.</b><br>
  Redacts API keys, passwords and tokens from your prompts and tool output.<br>
  Runs locally, before anything is sent.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/pi-package-4f46e5" alt="pi package">
  <img src="https://img.shields.io/badge/runs-100%25%20local-14b8a6" alt="runs locally">
  <img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT">
</p>

---

## How it works

```
 you paste a file  ─┐
 agent runs a tool ─┼─►  🛡️ leak-guard (on your machine)  ─►  model
                    │      "password": "S3cr3t!"
                    │          becomes
                    │      "password": "[REDACTED:password#1]"
```

The model only ever sees placeholders. Your real values never leave your machine.

## Quick start

**1. Install**

```bash
pi install git:github.com/glg-satish-tripathi/pi-leak-guard
```

**2. Start pi.** The footer shows `🔒 leak-guard: builtin`. You're protected now.

**3. Try it**

```
/leak-guard test password=hunter2pass key AKIAIOSFODNN7EXAMPLE
```

```
Would redact 2 secrets (password, aws_access_key) [builtin]:

password=[REDACTED:password#1] key [REDACTED:aws_access_key#2]
```

**4. Optional: turn on the ML engine for better accuracy**

```
/leak-guard setup
```

- Confirm the prompt and wait for **"CredSweeper 1.19.6 is ready"**.
- It needs [`uv`](https://docs.astral.sh/uv/) or Python 3.11+.
- The footer then shows `🔒 leak-guard: builtin+credsweeper`.

**5. Check everything**

```
/leak-guard status
```

```
leak-guard: ENABLED
mode: redact   fail closed: true
scanning: input=true tools=* context=true
engine: builtin+credsweeper  [config: auto]
credsweeper: installed (~/.pi/agent/leak-guard/venv/bin/python) v1.19.6 state=ready
known local secrets: 1 from .env (1)
placeholders this session: 3
redacted: input=0 tool output=3 safety net=0   restored=0   blocked=0
```

> `state=stopped` is normal before the first scan. The engine starts the first time it's needed.

## Commands

| Command | What it does |
|---|---|
| `/leak-guard status` | Show mode, engine and counters |
| `/leak-guard test <text>` | Preview what would be redacted (nothing is sent) |
| `/leak-guard setup` | Install the optional CredSweeper engine |
| `/leak-guard off` · `on` | Pause or resume for this session |
| `/leak-guard allow <value>` | Stop flagging a false positive (this session) |
| `/leak-guard reload` | Re-read config and local secrets |

---

<details>
<summary><b>🤔 Why Gitleaks + CredSweeper?</b></summary>

No single scanner catches every secret: independent comparisons show different tools miss different leaks.
So Leak Guard combines two tools with complementary strengths, and nothing ever leaves your machine.

**[Gitleaks](https://github.com/gitleaks/gitleaks): for known token formats**
- Among the largest open, actively maintained rule sets: 221 rules covering 129 providers, with new ones added regularly.
- Its rules are plain data (TOML). We convert them to JavaScript and bundle them, so there's **no binary to install** and it works right after `pi install`.
- Built-in keyword filters and allowlists keep false positives low.
- MIT licensed. Updates arrive via a weekly sync PR.

**[CredSweeper](https://github.com/Samsung/CredSweeper) (Samsung): for generic passwords and context**
- A scanner with its own rules **plus a small ML classifier**. The rules find candidates, and the model scores each one so only likely-real secrets are kept. It's not a language model; it runs on your CPU in milliseconds.
- This catches generic passwords like `db_pass = "Summer2024!"` and filters out fake or test values that plain rules would flag.
- Runs **fully locally** and scans text **in memory** through its Python API.
- MIT licensed, actively maintained, with a published training dataset.
- Optional, because it needs Python. Leak Guard works without it.

**Why not the alternatives?**

| Tool | Why not the main engine |
|---|---|
| TruffleHog | Its key verification sends your secret to the provider to test it. That's the opposite of what we want |
| detect-secrets | Fewer format rules than Gitleaks, and no ML |
| secretlint | Native JavaScript, but a much smaller rule set |
| GitGuardian, Nightfall | Cloud services: you'd send the secret away to check it |
| A local LLM | Understands context, but too slow to run on every message and tool result |

On top of both, Leak Guard adds what neither tool does for an AI agent:
- exact matching against *your* env vars and `.env` values
- base64/hex decoding
- a safety net over the whole conversation before every request
- restoring real values into edits, so files aren't corrupted
</details>

<details>
<summary><b>🔍 What gets scanned</b></summary>

| Where | When |
|---|---|
| Your input | Every message you type or paste |
| Tool output | Every tool: `read`, `bash`, `grep`, MCP tools… |
| Safety net | The whole conversation, before every model request. **Silent**: counts appear in `/leak-guard status` |

**Detectors** (built in, no dependencies):
- **[Gitleaks](https://github.com/gitleaks/gitleaks) rules:** all 221 of its default rules, covering 129 providers, bundled and converted to JavaScript
- 47 extra format rules of our own (AWS, GitHub, Slack, Stripe, OpenAI, Anthropic, JWTs, private keys, credentials in URLs…)
- exact matches of your secret env vars and `.env` values
- key names like `password`, `api_key` or `token` in JSON, YAML, `.env`, code and CLI flags
- long random-looking strings (names built from words and numbers, like `ELBSecurityPolicy-TLS13-1-2-2021-06`, are skipped)
- **base64 and hex decoding:** encoded blobs are decoded and scanned. If they hide a secret, the whole blob is redacted

CredSweeper adds an ML model on top of these when installed.
</details>

<details>
<summary><b>✏️ Editing files that contain secrets</b></summary>

- When the model edits a file using a placeholder, the **real value is put back** just before the edit runs. Your file stays correct.
- Writing a secret to a **new** file asks you first.
- `bash` commands that contain placeholders are **blocked**, so secrets can't be sent out through shell commands.
- After a restart, old placeholders can't be restored, so edits that use them are blocked rather than corrupting your file.
</details>

<details>
<summary><b>🧠 CredSweeper engine</b></summary>

- Installed into a private virtual environment: `~/.pi/agent/leak-guard/venv`. Nothing is installed globally.
- Version is pinned (`credsweeper==1.19.6`). It's installed once per user and used by every project.
- It runs as one local background process and scans text in memory.
- If it fails, Leak Guard falls back to the built-in detectors and warns you.
- Uninstall: `rm -rf ~/.pi/agent/leak-guard`

**Using the ML model.** There's nothing to call: after setup it scores every candidate automatically.

- Check it: `/leak-guard test db_pass = "Summer2024!"` ends with `[builtin+credsweeper]`.
- Tune it in `~/.pi/agent/leak-guard.json`, then run `/leak-guard reload`:

  ```json
  { "credsweeper": { "mlThreshold": "low" } }
  ```

  | Value | Effect |
  |---|---|
  | `lowest` · `low` (default) | Catch more, with more false alarms |
  | `medium` | CredSweeper's own default |
  | `high` · `highest` | Fewer false alarms, more missed secrets |
  | e.g. `0.8` | Exact probability cut-off |

- Results are **combined**: anything the built-in detectors **or** CredSweeper flags is redacted. The model adds findings, but it doesn't remove built-in ones.
- Run it on a file outside pi:

  ```bash
  ~/.pi/agent/leak-guard/venv/bin/python -m credsweeper --path config.json --ml_threshold low --save-json out.json
  ```

  Each result's `ml_probability` is the model's score.
</details>

<details>
<summary><b>⚙️ Configuration</b></summary>

Optional. Create `~/.pi/agent/leak-guard.json` (global) or `.pi/leak-guard.json` (project):

```json
{
  "mode": "redact",
  "engine": "auto",
  "allowlist": { "values": [], "patterns": [] }
}
```

| Key | Default | Meaning |
|---|---|---|
| `mode` | `redact` | `redact`, `block` (refuse to send) or `warn` (ask each time) |
| `engine` | `auto` | `auto`, `builtin` or `credsweeper` |
| `failClosed` | `true` | If a scan fails, don't send the text |
| `tools` | `["*"]` | Which tools' output to scan |
| `notifySafetyNet` | `false` | Also show a notice when the safety net hides something in history |
| `credsweeper.mlThreshold` | `low` | `lowest`…`highest`. Lower catches more |
| `credsweeper.ignoreRules` | `["UUID"]` | CredSweeper rules to ignore |
| `gitleaks.enabled` | `true` | Use the bundled Gitleaks rules |
| `gitleaks.disabledRules` | `[]` | Gitleaks rule ids to skip, e.g. `["generic-api-key"]` |
| `decode.base64` / `decode.hex` | `true` | Decode and scan encoded blobs |
| `allowlist` | empty | Values or regexes that are never redacted |

Full list: [`leak-guard.example.json`](./leak-guard.example.json) and [`src/config.ts`](./src/config.ts).
A project config can't turn protection off.
</details>

<details>
<summary><b>🧪 Test it yourself</b></summary>

```bash
bash scripts/make-playground.sh          # fake secrets in /tmp/redact-playground
cd /tmp/redact-playground
pi -e <path-to-repo>/src/index.ts
```

Ask pi to *"read config.json"*. You should see `leak-guard: redacted 3 secrets…`.

To prove nothing leaked, log the exact model requests with pi's
`examples/extensions/provider-payload.ts` (add it with a second `-e`), then run:

```bash
grep -F -f /tmp/redact-secrets.list .pi/provider-payload.log && echo "LEAK" || echo "clean"
```
</details>

<details>
<summary><b>🛠️ Troubleshooting</b></summary>

| Symptom | Fix |
|---|---|
| `setup incomplete` in status | Run `/leak-guard setup` again |
| `No module named 'credsweeper'` | Run `/leak-guard setup` again. It now checks that the import works |
| No `🔒` in the footer | Check the extension loaded: `pi list`, then `/reload` |
| Too many false positives | `/leak-guard allow <value>`, or add it to `allowlist` |
</details>

<details>
<summary><b>⚠️ Limitations</b></summary>

- It reduces accidental leaks. It is **not a guarantee**.
- Custom formats with no telling key name can slip through.
- Values containing `test`, `demo`, `sample`, `example`, `mock`, `fake` or `dummy` as a word are treated as fixtures and not redacted (known token formats still are).
- Encoding is only decoded one level deep, and only for base64 and hex. Text inside images is not detected.
- Your local session file can contain real values that were restored into edits. The model still sees only placeholders.
</details>

<details>
<summary><b>🔄 Keeping Gitleaks rules up to date</b></summary>

The Gitleaks rules are bundled, so the extension works offline and doesn't change behaviour silently.

1. **Every Monday**, the [`Sync Gitleaks rules`](.github/workflows/sync-gitleaks.yml) workflow regenerates them and opens a PR when they changed. The PR lists added, removed and changed rules.
2. **CI checks** every rule compiles in JavaScript and none is slow enough to freeze pi (`npm run validate:gitleaks`).
3. **You review and merge**, then release:
   - bump `version` in `package.json` and add a `CHANGELOG.md` entry
   - users run `pi update --extensions`, and pi shows them the changelog

Run it by hand any time:

```bash
npm run sync:gitleaks          # regenerate (needs uv)
npm run validate:gitleaks      # check
```

One-time repo setting: *Settings → Actions → General → Allow GitHub Actions to create and approve pull requests*.
</details>

<details>
<summary><b>📁 Project layout</b></summary>

```
src/index.ts            hooks + /leak-guard command
src/scanner.ts          combines detectors and the engine
src/redactor.ts         placeholders: redact / restore
src/detectors/          gitleaks rules, patterns, key/value, entropy, decode, known secrets
src/engines/            CredSweeper worker client
python/                 CredSweeper worker (in-memory scanning)
scripts/                test playground, Gitleaks rule sync
```

Dev: `npm install && npm run check`

Gitleaks is MIT licensed, see [THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md).
</details>

---

<p align="center"><sub><a href="./LICENSE">MIT</a> · Built for <a href="https://pi.dev">pi</a></sub></p>
