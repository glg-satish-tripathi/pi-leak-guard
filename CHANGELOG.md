# Changelog

Pi shows entries newer than the installed version under "Extension Updates" after `pi update`.
Bump `version` in `package.json` together with a new heading here.

## [0.1.6]

Fewer false positives in authentication code, fixtures and docs:
- `Authorization` headers: only the credential after `Bearer`/`Basic`/… is checked and hidden. Template
  references (`${TOKEN}`, `$TOKEN`, `{token}`, `<JWT>`), numeric account IDs and placeholder names
  (`INSTALLATION_ACCESS_TOKEN`, `YOUR-TOKEN`) are no longer redacted.
- Values that say they are fake are not secrets: containing `sample`, `example`, `demo`, `test`, `mock`,
  `fake`, `dummy`, `fixture`, `placeholder` or `synthetic` as a word (known token formats are still redacted).
- Readable names and numeric IDs under `auth`/`token` keys (`auth: "lattice"`, `authorization: 'sample-app'`)
  are not redacted. Under `password` keys they still are.
- `author_*` keys (`author_login`) are no longer treated as `auth`.
- Session vault: only strong values (8+ characters with digits or symbols) are re-redacted everywhere they
  reappear. Plain words are no longer replaced inside URLs and unrelated code.
- New regression test suite (`npm test`, run in CI) covering every false positive reported so far and the
  secrets that must stay redacted.

## [0.1.5]

- Fixed false positives in the random-string check for `NAME=value` tokens (env lines, URL query strings):
  only the value is scored now. Git SHAs such as `COMMIT_SHA=<sha>` and config lines such as
  `NGINX_…_TIMEOUT=295s` are no longer redacted.
- When a value *is* random, only the value is hidden: the model sees `API_TOKEN=[REDACTED:…]` instead of a
  placeholder for the whole line.
- URL tracking parameters (`gclid`, `fbclid`, `msclkid`, `utm_*`, `_ga`, …) are no longer redacted.

## [0.1.4]

Fewer false positives on AWS and infrastructure code (checked against the AWS documentation):
- ELB/ALB/NLB TLS policy names (`ELBSecurityPolicy-TLS13-1-2-Res-2021-06`, 49/49 from the AWS docs) are no
  longer redacted. Before: 48/49 were.
- AWS managed policy names (`AmazonEC2ContainerRegistryReadOnly`, 132/132 from the AWS docs). Before: 99/132 were.
- CloudFront security policies (`TLSv1.2_2021`), IAM unique IDs (`AIDA…`, `AROA…`, `ANPA…`; not credentials per
  the IAM docs), AMI names and CDK logical IDs.
- Terraform settings: `authorization_type`, `authentication_mode`, `authorizer_id`, `auth_flow`,
  `cookie_behavior`, `credential_process`.
- The random-string check now skips names made of words, acronyms and short numbers. Random tokens are still
  caught (0.012% newly skipped in a 50,000-token test).
- CredSweeper's `UUID` rule is ignored (IDs such as pi session IDs are not secrets). Configurable via
  `credsweeper.ignoreRules`.
- Access key IDs (`AKIA…`, `ASIA…`) and secret access keys are still redacted.

## [0.1.3]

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
