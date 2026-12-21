# Changelog

Pi shows entries newer than the installed version under "Extension Updates" after `pi update`.
Bump `version` in `package.json` together with a new heading here.

## [Unreleased]

- Fixed false positives: prose like `secret-redact: message …` or `password: correct horse` in comments was
  treated as a credential. Unquoted single plain words after a key are no longer flagged (quoted values,
  values with digits or symbols, and passphrases on their own `key: value` line still are).
- Fixed: redacted values were also replaced inside longer words (e.g. a flagged word inside `…ly`).
  Replacement now only matches whole tokens.

## [0.1.2]

- New: social preview banner (`assets/social-preview.png`, 1280×640, with its SVG source).
- The pi package gallery image (`pi.image`) now uses the banner instead of the square logo.

## [0.1.1]

- Fixed: CredSweeper was not used after the rename (old install marker name). Both names are accepted now.
- Fixed: bare `/leak-guard` showed `Unknown subcommand ""`. It now shows status.
- Fixed: `/leak-guard test` without text scanned the command itself. It now shows usage, and results echo what was scanned.
- Changed: the conversation safety net is silent by default. Notices are only shown for the current message and tool output. Counts are in `/leak-guard status`; opt in with `"notifySafetyNet": true`.
- Changed: safety-net counts are distinct values, and are remembered per session.
- Fewer false positives: unquoted code identifiers (`auth: authHeader`) and common schema words (`bearer`, `required`, `enabled`, …) are no longer flagged.
- New: warning when the extension is loaded twice (installed package + `pi -e`).

## [0.1.0]

- First release: redacts secrets from input, tool output and conversation context.
- Built-in detectors: 221 Gitleaks rules (gitleaks@5f6ec56cfa6f), 47 extra format rules,
  key/value context, entropy, exact match of local secrets, base64/hex decoding.
- Optional CredSweeper ML engine via `/leak-guard setup`.
- Restores real values into `edit`/`write`; blocks placeholders in `bash`.
