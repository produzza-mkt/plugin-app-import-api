import assert from "node:assert/strict";
import test from "node:test";
import { loadApp } from "../../../tests/helpers/real-db.mjs";
import { memoryBucket } from "../../../tests/helpers/memory-bucket.mjs";

// Pre-binding an imported account to its single sign-on identity (`oidcSubject`), under the configured issuer only. The
// import may bind only an account it created, that nobody has signed in to and that is not an admin. Real migrations on
// in-memory SQLite and the real handler; account creation and licensing are the only stand-ins.

const ISSUER = "https://auth.example.com/application/o/mailflare";

const { app, newDatabase } = await loadApp("import-prelink", `
	export { handleImportApiRequest } from "./packages/plugin-app-import-api/src/import-api/handler.ts";
	export { issueImportCredential } from "./packages/plugin-app-import-api/src/import-api/credentials.ts";
	export { findIdentity } from "./src/lib/auth/oidc/identities.ts";
	export { hasPasswordHash } from "./src/lib/auth/password.ts";
	export { applyPluginMigrations } from "./src/lib/plugins/migrations.ts";
`, {
	mocks: {
		"@/lib/licenses/service": "export async function getLicenseEntitlements(){return {canManageAccounts:true,canShareMailboxes:true,canForwardEmail:true}} export async function getLicenseStatus(){return {}}",
		"@/lib/domains/service": "export async function addDomainForUser(){throw new Error('not in these tests')} export async function getDomainForUser(){return null}",
		"@/app/api/accounts/create": `
			import { getDb } from "@/db";
			import { users, mailboxes } from "@/db/schema";
			export async function createAccountResponse(env, actor, input){
				const db = getDb(env);
				const id = "usr_" + input.username;
				const [domain] = await env.DB.db.prepare("select hostname from domains where id = ?").all(input.domainId);
				await db.insert(users).values({ id, email: input.username + "@" + domain.hostname, passwordHash: "$2b$12$x", name: input.username, role: "user", createdByUserId: actor.id });
				await db.insert(mailboxes).values({ id: "mbx_" + input.username, userId: id, domainId: input.domainId, localPart: input.username, useAllDomains: input.useAllDomains });
				return Response.json({ account: { id } }, { status: 201 });
			}`,
	},
});

const SEED = `
	INSERT INTO users (id, email, password_hash, name, role, is_primary_admin, created_at) VALUES ('admin', 'admin@example.com', 'hash', 'Admin', 'admin', 1, 1);
	INSERT INTO users (id, email, password_hash, name, role, created_at) VALUES ('bob', 'bob@example.com', 'hash', 'Bob', 'user', 1);
	INSERT INTO domains (id, user_id, hostname, zone_id, status, receiving_provider, created_at) VALUES ('dom-1', 'admin', 'example.com', 'manual', 'pending', 'none', 1);
	INSERT INTO mailboxes (id, user_id, domain_id, local_part, type, created_at) VALUES ('mb-admin', 'admin', 'dom-1', 'admin', 'personal', 1);
	INSERT INTO mailboxes (id, user_id, domain_id, local_part, type, created_at) VALUES ('mb-bob', 'bob', 'dom-1', 'bob', 'personal', 1);
`;

const OIDC = { COWORKINC_OIDC_ISSUER: `${ISSUER}/`, COWORKINC_OIDC_CLIENT_ID: "mailflare", COWORKINC_OIDC_CLIENT_SECRET: "secret", APP_URL: "https://mail.example.com" };

async function world(t, { oidc = true } = {}) {
	const base = await newDatabase(t);
	await app.applyPluginMigrations(base.env.DB, "sqlite");
	base.sqlite.exec(SEED);
	const env = { ...base.env, BUCKET: memoryBucket(), MAILFLARE_IMPORT_API: "1", OUTBOUND_QUEUE: { send: async () => {} }, INBOUND_QUEUE: { send: async () => {} }, ...(oidc ? OIDC : {}) };
	const { secret, credential } = await app.issueImportCredential(env, { name: "test", scopes: ["accounts"], days: 1, createdByUserId: "admin" });
	return { ...base, env, secret, credentialId: credential.id };
}

function account(env, secret, body) {
	const url = new URL("https://mail.example.com/api/migration/v1/accounts");
	return app.handleImportApiRequest(env, new Request(url, { method: "POST", headers: { Authorization: `Bearer ${secret}`, "Content-Type": "application/json" }, body: JSON.stringify(body) }), ["accounts"]);
}

const identity = (sqlite, userId) => sqlite.prepare("select issuer, subject, last_login_at from user_identities where user_id = ?").get(userId);
const boundAudits = (sqlite) => sqlite.prepare("select actor_user_id, target_user_id, metadata from audit_logs where action = 'auth.oidc_bound'").all();
const userCount = (sqlite) => sqlite.prepare("select count(*) n from users").get().n;
const passwordHash = (sqlite, userId) => sqlite.prepare("select password_hash h from users where id = ?").get(userId).h;

test("conta criada com oidcSubject nasce vinculada ao emissor configurado, sem senha, com audit de origem import", async (t) => {
	const { env, sqlite, secret, credentialId } = await world(t);
	const res = await account(env, secret, { email: "ana@example.com", sourceKey: "g:account:1:me", oidcSubject: "sub-ana" });
	assert.equal(res.status, 201);
	const body = await res.json();
	assert.equal(body.created, true);
	assert.equal(body.oidcBound, true);
	const row = identity(sqlite, body.userId);
	assert.ok(row, "the account is bound");
	assert.equal(row.issuer, ISSUER);
	assert.equal(row.subject, "sub-ana");
	assert.equal(row.last_login_at, null);
	assert.equal(app.hasPasswordHash(passwordHash(sqlite, body.userId)), false, "no password: the person can set the first one");
	const audits = boundAudits(sqlite);
	assert.equal(audits.length, 1);
	assert.equal(audits[0].actor_user_id, "admin");
	assert.equal(audits[0].target_user_id, body.userId);
	const meta = JSON.parse(audits[0].metadata);
	assert.equal(meta.source, "import");
	assert.equal(meta.credentialId, credentialId);
	assert.equal(meta.issuer, ISSUER);
	assert.equal(meta.subject, "sub-ana");
});

test("o primeiro SSO da conta pré-vinculada acha a conta; outro sub não acha", async (t) => {
	const { env, secret } = await world(t);
	const { userId } = await (await account(env, secret, { email: "ana@example.com", sourceKey: "g:account:1:me", oidcSubject: "sub-ana" })).json();
	assert.equal((await app.findIdentity(env, ISSUER, "sub-ana")).user.id, userId);
	assert.equal(await app.findIdentity(env, ISSUER, "sub-intruder"), null);
});

test("o emissor não vem da importação: um oidcIssuer no corpo não muda o que é gravado", async (t) => {
	const { env, sqlite, secret } = await world(t);
	const res = await account(env, secret, { email: "ana@example.com", sourceKey: "g:account:1:me", oidcSubject: "sub-ana", oidcIssuer: "https://evil.example.org/" });
	assert.equal(res.status, 201);
	assert.equal(identity(sqlite, (await res.json()).userId).issuer, ISSUER);
});

test("repetir o mesmo vínculo é idempotente e não reabre uma identidade que já entrou", async (t) => {
	const { env, sqlite, secret } = await world(t);
	const { userId } = await (await account(env, secret, { email: "ana@example.com", sourceKey: "g:account:1:me", oidcSubject: "sub-ana" })).json();
	// The person signed in through SSO meanwhile: the identity is active, with a sign-in time.
	sqlite.prepare("update user_identities set last_login_at = 5 where user_id = ?").run(userId);
	sqlite.prepare("update users set last_sign_in_at = 5, password_hash = '$2b$12$dela' where id = ?").run(userId);
	const again = await account(env, secret, { email: "ana@example.com", sourceKey: "g:account:1:me", oidcSubject: "sub-ana" });
	assert.equal(again.status, 200);
	const body = await again.json();
	assert.equal(body.created, false);
	assert.equal(body.oidcBound, true);
	const row = identity(sqlite, userId);
	assert.equal(row.last_login_at, 5);
	assert.equal(passwordHash(sqlite, userId), "$2b$12$dela", "the password the person set stays");
	assert.equal(boundAudits(sqlite).length, 1, "no second audit row for the same binding");
});

test("conta importada antes, sem vínculo, é vinculada numa nova chamada com oidcSubject", async (t) => {
	const { env, sqlite, secret } = await world(t);
	const first = await account(env, secret, { email: "ana@example.com", sourceKey: "g:account:1:me" });
	assert.equal(first.status, 201);
	const firstBody = await first.json();
	assert.equal(firstBody.oidcBound, undefined, "no oidcSubject, no binding: behaviour as before");
	assert.equal(identity(sqlite, firstBody.userId), undefined);
	const later = await account(env, secret, { email: "ana@example.com", sourceKey: "g:account:1:me", oidcSubject: "sub-ana" });
	assert.equal(later.status, 200);
	assert.equal((await later.json()).oidcBound, true);
	assert.equal(identity(sqlite, firstBody.userId).subject, "sub-ana");
	assert.equal(boundAudits(sqlite).length, 1);
});

test("falha depois de criar a conta: repetir a chamada completa o vínculo", async (t) => {
	const { env, sqlite, secret } = await world(t);
	const body = { email: "ana@example.com", sourceKey: "g:account:1:me", oidcSubject: "sub-ana" };
	sqlite.exec("create trigger boom before insert on user_identities begin select raise(abort, 'boom'); end");
	assert.equal((await account(env, secret, body)).status, 500);
	sqlite.exec("drop trigger boom");
	const again = await account(env, secret, body);
	assert.equal(again.status, 200);
	assert.equal(identity(sqlite, "usr_ana").subject, "sub-ana");
	assert.equal(app.hasPasswordHash(passwordHash(sqlite, "usr_ana")), false);
	assert.equal(boundAudits(sqlite).length, 1);
});

test("sem OIDC configurado (ou configuração incompleta), 422 e nada é criado", async (t) => {
	const { env, sqlite, secret } = await world(t, { oidc: false });
	const before = userCount(sqlite);
	const res = await account(env, secret, { email: "ana@example.com", sourceKey: "g:account:1:me", oidcSubject: "sub-ana" });
	assert.equal(res.status, 422);
	assert.equal((await res.json()).code, "oidc_not_configured");
	assert.equal(userCount(sqlite), before);
	const broken = { ...env, COWORKINC_OIDC_ISSUER: ISSUER };
	const res2 = await account(broken, secret, { email: "ana@example.com", sourceKey: "g:account:1:me", oidcSubject: "sub-ana" });
	assert.equal(res2.status, 422);
	assert.equal(userCount(sqlite), before);
	// Without oidcSubject the account is created as before.
	assert.equal((await account(env, secret, { email: "ana@example.com", sourceKey: "g:account:1:me" })).status, 201);
});

test("oidcSubject inválido é 400, nunca ignorado, e nada é criado", async (t) => {
	const { env, sqlite, secret } = await world(t);
	const before = userCount(sqlite);
	for (const oidcSubject of ["", "   ", 42, null, "x".repeat(192), ["sub"]]) {
		const res = await account(env, secret, { email: "ana@example.com", sourceKey: "g:account:1:me", oidcSubject });
		assert.equal(res.status, 400, `oidcSubject ${JSON.stringify(oidcSubject)}`);
	}
	assert.equal(userCount(sqlite), before);
});

test("sub já vinculado a outra conta é 409 e a conta nova não é criada", async (t) => {
	const { env, sqlite, secret } = await world(t);
	assert.equal((await account(env, secret, { email: "ana@example.com", sourceKey: "g:account:1:me", oidcSubject: "sub-shared" })).status, 201);
	const before = userCount(sqlite);
	const res = await account(env, secret, { email: "carla@example.com", sourceKey: "g:account:2:me", oidcSubject: "sub-shared" });
	assert.equal(res.status, 409);
	assert.equal((await res.json()).code, "oidc_subject_taken");
	assert.equal(userCount(sqlite), before);
	// Also for an account that exists: refused, nothing bound.
	assert.equal((await account(env, secret, { email: "dani@example.com", sourceKey: "g:account:3:me" })).status, 201);
	const existing = await account(env, secret, { email: "dani@example.com", sourceKey: "g:account:3:me", oidcSubject: "sub-shared" });
	assert.equal(existing.status, 409);
	assert.equal((await existing.json()).code, "oidc_subject_taken");
	assert.equal(identity(sqlite, "usr_dani"), undefined);
	assert.equal(boundAudits(sqlite).length, 1);
});

test("conta que já tem outro vínculo é 409 e o vínculo dela não muda", async (t) => {
	const { env, sqlite, secret } = await world(t);
	const { userId } = await (await account(env, secret, { email: "ana@example.com", sourceKey: "g:account:1:me", oidcSubject: "sub-ana" })).json();
	const res = await account(env, secret, { email: "ana@example.com", sourceKey: "g:account:1:me", oidcSubject: "sub-other" });
	assert.equal(res.status, 409);
	assert.equal((await res.json()).code, "oidc_account_bound");
	assert.equal(identity(sqlite, userId).subject, "sub-ana");
	assert.equal(boundAudits(sqlite).length, 1);
});

test("não reabre o A1: conta que a importação não criou, admin, ou conta em que alguém já entrou não é vinculada", async (t) => {
	const { env, sqlite, secret } = await world(t);
	// An account that existed before the import (it may have a password someone knows).
	const bob = await account(env, secret, { email: "bob@example.com", sourceKey: "g:account:9:me", oidcSubject: "sub-bob" });
	assert.equal(bob.status, 409);
	assert.equal((await bob.json()).code, "oidc_prelink_refused");
	assert.equal(identity(sqlite, "bob"), undefined);
	// The issuing admin itself.
	const admin = await account(env, secret, { email: "admin@example.com", sourceKey: "g:account:0:me", oidcSubject: "sub-admin" });
	assert.equal(admin.status, 409);
	assert.equal((await admin.json()).code, "oidc_prelink_refused");
	assert.equal(identity(sqlite, "admin"), undefined);
	// Imported, then promoted to admin.
	assert.equal((await account(env, secret, { email: "eva@example.com", sourceKey: "g:account:4:me" })).status, 201);
	sqlite.prepare("update users set role = 'admin' where id = 'usr_eva'").run();
	const eva = await account(env, secret, { email: "eva@example.com", sourceKey: "g:account:4:me", oidcSubject: "sub-eva" });
	assert.equal(eva.status, 409);
	assert.equal((await eva.json()).code, "oidc_prelink_refused");
	// Imported, and someone has signed in to it since (a password was set and used).
	assert.equal((await account(env, secret, { email: "fabi@example.com", sourceKey: "g:account:5:me" })).status, 201);
	sqlite.prepare("update users set last_sign_in_at = 7 where id = 'usr_fabi'").run();
	const fabi = await account(env, secret, { email: "fabi@example.com", sourceKey: "g:account:5:me", oidcSubject: "sub-fabi" });
	assert.equal(fabi.status, 409);
	assert.equal((await fabi.json()).code, "oidc_prelink_refused");
	// Imported, and a password was set (by mail or by an admin) but not used yet.
	assert.equal((await account(env, secret, { email: "lia@example.com", sourceKey: "g:account:6:me" })).status, 201);
	sqlite.prepare("update users set password_hash = '$2b$12$lia', security_version = 1 where id = 'usr_lia'").run();
	const lia = await account(env, secret, { email: "lia@example.com", sourceKey: "g:account:6:me", oidcSubject: "sub-lia" });
	assert.equal((await lia.json()).code, "oidc_prelink_refused");
	assert.equal(passwordHash(sqlite, "usr_lia"), "$2b$12$lia");
	// Imported, and the person enrolled a passkey, used an API key, or signed in on a phone.
	const marks = {
		gil: "update users set passkey_count = 1 where id = 'usr_gil'",
		hugo: "insert into api_keys (id, user_id, name, prefix, key_hash, scopes, kind, last_used_at, created_at) values ('k1', 'usr_hugo', 'k', 'p1', 'h1', '[]', 'user', 5, 1)",
		iris: "insert into audit_logs (id, actor_user_id, target_user_id, action, created_at) values ('a1', 'usr_iris', 'usr_iris', 'auth.device_login', 1)",
	};
	for (const [name, sql] of Object.entries(marks)) {
		assert.equal((await account(env, secret, { email: `${name}@example.com`, sourceKey: `g:account:${name}` })).status, 201);
		sqlite.exec(sql);
		const res = await account(env, secret, { email: `${name}@example.com`, sourceKey: `g:account:${name}`, oidcSubject: `sub-${name}` });
		assert.equal(res.status, 409, name);
		assert.equal((await res.json()).code, "oidc_prelink_refused", name);
		assert.equal(passwordHash(sqlite, `usr_${name}`), "$2b$12$x", name);
	}
	assert.equal(sqlite.prepare("select count(*) n from user_identities").get().n, 0);
	assert.equal(boundAudits(sqlite).length, 0);
});
