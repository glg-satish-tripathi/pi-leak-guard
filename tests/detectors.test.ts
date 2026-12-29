/**
 * Detector regression tests: every false positive reported so far must stay clean,
 * and real-looking secrets must stay redacted.
 *
 * Run: npm test   (node --experimental-transform-types --test tests/*.test.ts)
 *
 * Fake secrets are assembled from pieces (j("ab|cd")) so this file never contains a
 * literal token that secret scanners (GitHub push protection, Leak Guard itself) would block.
 */
import assert from "node:assert/strict";
import { randomBytes, randomInt } from "node:crypto";
import { test } from "node:test";
import { DEFAULT_CONFIG } from "../src/config.ts";
import { KnownSecrets } from "../src/detectors/known.ts";
import { detectHighEntropy } from "../src/detectors/entropy.ts";
import { Vault } from "../src/redactor.ts";
import { Scanner } from "../src/scanner.ts";

const j = (s: string) => s.split("|").join("");

function scanner() {
	const cfg = { ...DEFAULT_CONFIG, engine: "builtin" as const, knownSecrets: { env: false, dotenvFiles: [] } };
	const engine = { isUsable: () => false } as unknown as ConstructorParameters<typeof Scanner>[3];
	return new Scanner(() => cfg, new Vault(), new KnownSecrets(), engine);
}

async function redacted(text: string): Promise<{ count: number; text: string }> {
	return scanner().redact(text, { entropy: true, useEngine: false });
}

function clean(name: string, lines: string[]) {
	test(`not a secret: ${name}`, async () => {
		for (const line of lines) {
			const r = await redacted(line);
			assert.equal(r.count, 0, `unexpected redaction in: ${line}\n-> ${r.text}`);
		}
	});
}

// ---------------------------------------------------------------- false positives (must stay clean)

clean("AWS ELB TLS policies", [
	'ssl_policy = "ELBSecurityPolicy-2016-08"',
	'ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"',
	'ssl_policy = "ELBSecurityPolicy-TLS13-1-2-Res-2021-06"',
	'ssl_policy = "ELBSecurityPolicy-FS-1-2-Res-2020-10"',
	'ssl_policy = "ELBSecurityPolicy-TLS-1-2-Ext-2018-06"',
	'ssl_policy = "ELBSecurityPolicy-TLS13-1-3-FIPS-2023-04"',
]);

clean("AWS managed policies, CloudFront, IAM unique IDs, AMI, CDK", [
	'policy_arn = "arn:aws:iam::aws:policy/AmazonEC2ContainerRegistryReadOnly"',
	"AmazonDynamoDBFullAccess_v2 AmazonEBSCSIDriverPolicyV2 AmazonEC2ContainerServiceforEC2Role",
	"AWSEC2SqlHaInstancePolicy",
	'minimum_protocol_version = "TLSv1.2_2021"',
	"RoleId: AROADBQP57FF2AEXAMPLE",
	"UserId: AIDACKCEVSQ6C2EXAMPLE",
	"Windows_Server-2022-English-Full-Base-2024.03.13",
	"MyApiDeploymentA1B2C3D4",
]);

clean("Terraform settings", [
	'authorization_type = "AWS_IAM"',
	'authentication_mode = "API_AND_CONFIG_MAP"',
	'authorizer_id = "abc123"',
	'auth_flow = "USER_SRP_AUTH"',
	'cookie_behavior = "whitelist"',
	'credential_process = "aws-vault exec dev --json"',
]);

clean("NAME=value lines and URLs", [
	`export COMMIT_SHA=${"9a3f".repeat(10)}  # Example SHA`,
	"NGINX_PROXY_READ_TIMEOUT=295s",
	"NGINX_CLIENT_HEADER_KEEPALIVE_TIMEOUT=75s",
	`https://www.nginx.com/resources/wiki/?_bt=541137080527&gclid=Cj0KCQiA${"x7Yq2LmP9wRt".repeat(6)}`,
]);

clean("auth code, fixtures and docs", [
	"const approved = { authorization: 'sample-app' };",
	"    case 'other-app':",
	`auth: "lattice"`,
	"https://docs.aws.amazon.com/vpc-lattice/latest/ug/what-is-vpc-lattice.html",
	"token: 'demo.' + randomUUID(),",
	`"Authorization": f"Bearer {token}",`,
	'"Authorization: Bearer ${OBSERVE_AUTH_TOKEN}",',
	'AUTH_HEADER="Authorization: Bearer $OBSERVE_API_TOKEN"',
	'"Authorization: Bearer 162512345678 ${OBSERVE_AUTH_TOKEN}",',
	'--header "Authorization: Bearer INSTALLATION_ACCESS_TOKEN"',
	"In the following example, replace INSTALLATION_ACCESS_TOKEN with an installation access token",
	"Authorization: Bearer <JWT>",
	"Authorization: Bearer YOUR-TOKEN",
	`author_login: "@GDS/platform-team",`,
	"pass extra inputs as plain IDs (`-i 42192187 -i 42192188`) and use `@\"42192187\".name`",
]);

clean("prose and identifiers", [
	'notify("secret-redact: message NOT sent", "error");',
	'// "password: correct horse battery" is redacted as a whole',
	"auth: authHeader,",
	"max_tokens: 4096",
	"author: Jane Doe",
	`uuid ${"0f8fad5b-d9cb-469f-a165-70867728950e"}`,
]);

// ---------------------------------------------------------------- true positives (must stay redacted)

const secrets: Array<[string, string]> = [
	[j("ghp_aB3dE5fG7hJ9kL1m|N3pQ5rS7tU9vW1xY3zA5"), j("ghp_aB3dE5fG7hJ9kL1m|N3pQ5rS7tU9vW1xY3zA5")],
	[j("aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRf|iCYzEXAMPLEKEY"), j("wJalrXUtnFEMI/K7MDENG/bPxRf|iCYzEXAMPLEKEY")],
	[j("AKIAIOSFODNN7EX|AMPLE"), j("AKIAIOSFODNN7EX|AMPLE")],
	[j("aB3dE5fG7hJ9kL1m|N3pQ5rS7tU"), j("aB3dE5fG7hJ9kL1m|N3pQ5rS7tU")],
	[j(`password: "hun|ter2"`), j("hun|ter2")],
	[j(`password: "lat|tice"`), j("lat|tice")],
	[j(`token: "s3cr3tT0|kenValue"`), j("s3cr3tT0|kenValue")],
	[j(`api_key: "abc123|def456"`), j("abc123|def456")],
	[j("AUTH_TOKEN=9f8e7d6c5b|4a3f2e1d0c"), j("9f8e7d6c5b|4a3f2e1d0c")],
	[j(`authorization: "Bearer aB3dE5fG7hJ9kL1m|N3pQ5rS7tU9v"`), j("aB3dE5fG7hJ9kL1m|N3pQ5rS7tU9v")],
	[j(`headers: { Authorization: "Basic dXNlcjpw|YXNzd29yZA==" }`), j("dXNlcjpw|YXNzd29yZA==")],
	[j("psql postgres://admin:S3cretP|assw0rd@db.internal:5432/app"), j("S3cretP|assw0rd")],
	[j("my db password is Summer|2024"), j("Summer|2024")],
	[j("echo cGFzc3dvcmQ9aHVu|dGVyMnBhc3M= | base64 -d"), j("cGFzc3dvcmQ9aHVu|dGVyMnBhc3M=")],
];

test("real-looking secrets are redacted", async () => {
	for (const [text, secret] of secrets) {
		const r = await redacted(text);
		assert.ok(!r.text.includes(secret), `secret not redacted in: ${text.slice(0, 50)}…`);
	}
});

test("only the value of NAME=value / Bearer is hidden", async () => {
	const tok = randomBytes(24).toString("base64url");
	assert.equal((await redacted(`API_TOKEN=${tok}`)).text.startsWith("API_TOKEN=[REDACTED:"), true);
	assert.equal((await redacted(`Authorization: Bearer ${tok}`)).text.startsWith("Authorization: Bearer [REDACTED:"), true);
});

test("random tokens are still caught by the entropy check (>= 98%)", () => {
	const A = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
	let hit = 0;
	const N = 2000;
	for (let i = 0; i < N; i++) {
		const t = Array.from({ length: randomInt(24, 49) }, () => A[randomInt(A.length)]).join("");
		if (detectHighEntropy(t, { minLength: 24, threshold: 4 }).length) hit++;
	}
	assert.ok(hit / N >= 0.98, `only ${((hit / N) * 100).toFixed(1)}% flagged`);
});

test("session vault: strong values spread, plain words do not", () => {
	const v = new Vault();
	const strong = j("S3cr3t|Pass!x");
	v.redact(`password: "${strong}"`, [{ value: strong, type: "password", source: "keyvalue", confidence: 0.8 }]);
	v.redact(`auth: "lattice"`, [{ value: "lattice", type: "auth", source: "keyvalue", confidence: 0.8 }]);
	assert.equal(v.findingsIn(`echo ${strong}`).length, 1);
	assert.equal(v.findingsIn("https://docs.aws.amazon.com/vpc-lattice/").length, 0);
	// whole tokens only: a stored value is never replaced inside a longer word
	const glued = `${strong}ly`;
	assert.equal(v.redact(glued, v.findingsIn(glued)).text, glued);
});
