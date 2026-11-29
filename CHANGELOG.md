# Changelog

Pi shows entries newer than the installed version under "Extension Updates" after `pi update`.
Bump `version` in `package.json` together with a new heading here.

## [0.1.0]

- First release: redacts secrets from input, tool output and conversation context.
- Built-in detectors: 221 Gitleaks rules (gitleaks@5f6ec56cfa6f), 47 extra format rules,
  key/value context, entropy, exact match of local secrets, base64/hex decoding.
- Optional CredSweeper ML engine via `/leak-guard setup`.
- Restores real values into `edit`/`write`; blocks placeholders in `bash`.
