import assert from "node:assert/strict";
import test from "node:test";
import { loadApp } from "../../../tests/helpers/real-db.mjs";
import { memoryBucket } from "../../../tests/helpers/memory-bucket.mjs";

// Fork (docs/import-api.md): the operator import API. Real migrations on in-memory SQLite, the real handler and
// credential code; account creation, licensing and Cloudflare are the only stand-ins. Each "tenant" is its own env
// with its own database, the way a tenant runtime is.

const { app, newDatabase } = await loadApp("import-api", `
	export { handleImportApiRequest, IMPORT_API_OPERATIONS } from "./packages/plugin-app-import-api/src/import-api/handler.ts";
	export { issueImportCredential, revokeImportCredential } from "./packages/plugin-app-import-api/src/import-api/credentials.ts";
	export { authenticateApiKeyValue } from "./src/lib/api/key-auth.ts";
	export { generateApiKey } from "./src/lib/api-keys.ts";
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
				await db.insert(users).values({ id, email: input.username + "@" + domain.hostname, passwordHash: "x", name: input.username, role: "user", createdByUserId: actor.id });
				await db.insert(mailboxes).values({ id: "mbx_" + input.username, userId: id, domainId: input.domainId, localPart: input.username, useAllDomains: input.useAllDomains });
				return Response.json({ account: { id } }, { status: 201 });
			}`,
	},
});

const SEED = `
	INSERT INTO users (id, email, password_hash, name, role, created_at) VALUES ('admin', 'admin@example.com', 'hash', 'Admin', 'admin', 1);
	INSERT INTO users (id, email, password_hash, name, role, created_at) VALUES ('outsider', 'x@other.org', 'hash', 'X', 'admin', 1);
	INSERT INTO domains (id, user_id, hostname, zone_id, status, receiving_provider, created_at) VALUES ('dom-1', 'admin', 'example.com', 'manual', 'pending', 'none', 1);
	INSERT INTO domains (id, user_id, hostname, zone_id, status, receiving_provider, created_at) VALUES ('dom-2', 'outsider', 'other.org', 'manual', 'active', 'none', 1);
	INSERT INTO mailboxes (id, user_id, domain_id, local_part, type, created_at) VALUES ('mb-admin', 'admin', 'dom-1', 'admin', 'personal', 1);
	INSERT INTO mailboxes (id, user_id, domain_id, local_part, type, created_at) VALUES ('mb-outsider', 'outsider', 'dom-2', 'x', 'personal', 1);
`;

async function world(t, { enabled = true } = {}) {
	const base = await newDatabase(t);
	await app.applyPluginMigrations(base.env.DB, "sqlite");
	base.sqlite.exec(SEED);
	const queued = [];
	const env = {
		...base.env,
		BUCKET: memoryBucket(),
		MAILFLARE_IMPORT_API: enabled ? "1" : "",
		OUTBOUND_QUEUE: { send: async (m) => queued.push(m) },
		INBOUND_QUEUE: { send: async (m) => queued.push(m) },
	};
	return { ...base, env, queued };
}

async function credential(env, scopes, extra = {}) {
	return app.issueImportCredential(env, { name: "test", scopes, days: 7, createdByUserId: "admin", ...extra });
}

function call(env, secret, method, path, { query, json, body, contentType } = {}) {
	const url = new URL(`https://mail.example.com/api/migration/v1/${path}`);
	for (const [k, v] of Object.entries(query ?? {})) url.searchParams.set(k, String(v));
	const headers = { ...(secret ? { Authorization: `Bearer ${secret}` } : {}) };
	let payload;
	if (json !== undefined) {
		payload = JSON.stringify(json);
		headers["Content-Type"] = "application/json";
	} else if (body !== undefined) {
		payload = body;
		headers["Content-Type"] = contentType ?? "application/octet-stream";
	}
	return app.handleImportApiRequest(env, new Request(url, { method, headers, body: payload }), path.split("/"));
}

const RAW = (id, extra = "") => `From: Alice <alice@sender.test>\r\nTo: bob@example.com\r\nSubject: Hello ${id}\r\nMessage-ID: <${id}@sender.test>\r\nDate: Tue, 01 Mar 2022 10:00:00 +0000\r\n${extra}Content-Type: text/plain\r\n\r\nBody ${id}\r\n`;

test("the API answers 404 everywhere until MAILFLARE_IMPORT_API is set", async (t) => {
	const { env } = await world(t, { enabled: false });
	const { secret } = await credential(env, ["mail"]);
	const res = await call(env, secret, "GET", "whoami");
	assert.equal(res.status, 404);
});

test("credentials: missing, malformed, revoked, expired and foreign keys are refused; scopes are enforced and audited", async (t) => {
	const { env, sqlite } = await world(t);
	assert.equal((await call(env, null, "GET", "whoami")).status, 401);
	assert.equal((await call(env, "mfi_short", "GET", "whoami")).status, 401);
	const { secret, credential: cred } = await credential(env, ["mail"]);
	assert.equal((await call(env, secret, "GET", "whoami")).status, 200);
	// A scope it lacks.
	const refused = await call(env, secret, "GET", "directory");
	assert.equal(refused.status, 403);
	assert.equal(sqlite.prepare("select outcome from import_audit where credential_id = ? and action = 'directory'").get(cred.id).outcome, "refused_scope");
	// Revoked.
	await app.revokeImportCredential(env, cred.id);
	assert.equal((await call(env, secret, "GET", "whoami")).status, 401);
	// Expired.
	const other = await credential(env, ["mail"]);
	sqlite.prepare("update import_credentials set expires_at = 1 where id = ?").run(other.credential.id);
	assert.equal((await call(env, other.secret, "GET", "whoami")).status, 401);
	// The issuing admin lost the admin role.
	const third = await credential(env, ["mail"]);
	sqlite.exec("update users set role = 'user' where id = 'admin'");
	assert.equal((await call(env, third.secret, "GET", "whoami")).status, 403);
});

test("an import credential is not an API key, and an API key is not an import credential", async (t) => {
	const { env, sqlite } = await world(t);
	const { secret } = await credential(env, ["mail", "accounts"]);
	assert.equal(await app.authenticateApiKeyValue(env, secret), null);
	const key = await app.generateApiKey();
	sqlite.prepare("insert into api_keys (id, kind, user_id, name, prefix, key_hash, key_sha256, scopes, created_at) values ('k1', 'legacy', 'admin', 'k', ?, ?, ?, '[\"read\",\"accounts\"]', 1)").run(key.prefix, key.hash, key.sha256);
	assert.equal((await call(env, key.fullKey, "GET", "whoami")).status, 401);
});

test("rate limit: over the credential's per-minute budget answers 429", async (t) => {
	const { env } = await world(t);
	const { secret } = await credential(env, ["mail"], { ratePerMinute: 60 });
	let last;
	for (let i = 0; i < 61; i++) last = await call(env, secret, "GET", "whoami");
	assert.equal(last.status, 429);
});

test("mail: placement, flags, date, labels, conversation and owner as given; a repeat changes nothing; nothing is sent or harvested", async (t) => {
	const { env, sqlite, queued } = await world(t);
	const { secret } = await credential(env, ["mail", "accounts", "settings"]);
	// Forwarding and a forward rule are on: imported mail must not trigger them.
	sqlite.exec("update users set forwarding_email = 'fwd@else.test' where id = 'admin'");
	const f = await (await call(env, secret, "POST", "folders", { json: { mailboxId: "mb-admin", name: "Clientes/2022" } })).json();
	const f2 = await (await call(env, secret, "POST", "folders", { json: { mailboxId: "mb-admin", name: "clientes/2022" } })).json();
	assert.equal(f2.folderId, f.folderId);
	const query = { mailboxId: "mb-admin", sourceKey: "gmail:u1:m1", status: "received", folderId: f.folderId, labels: f.folderId, read: 1, starred: 1, important: 1, receivedAt: "2022-03-01T10:05:00.000Z", threadKey: "t1" };
	const first = await call(env, secret, "POST", "messages", { query, body: RAW("m1"), contentType: "message/rfc822" });
	assert.equal(first.status, 201);
	const { messageId, threadId } = await first.json();
	const row = sqlite.prepare("select * from messages where id = ?").get(messageId);
	assert.equal(row.user_id, "admin");
	assert.equal(row.status, "received");
	assert.equal(row.folder_id, f.folderId);
	assert.equal(row.read, 1);
	assert.equal(row.starred, 1);
	assert.equal(row.created_at, Date.parse("2022-03-01T10:05:00.000Z") / 1000);
	assert.ok(row.raw_r2_key.startsWith("imports/"), "stored as imported mail, which the authentication panel reports as not verifiable");
	assert.equal(row.thread_id, threadId);
	assert.match(sqlite.prepare("select keywords from imap_message_flags where message_id = ?").get(messageId).keywords, /\$Important/);
	assert.equal(sqlite.prepare("select count(*) n from conversation_labels where thread_key = ?").get(threadId).n, 1);
	// A second message of the same Gmail thread joins the conversation even without a References chain.
	const reply = await (await call(env, secret, "POST", "messages", { query: { ...query, sourceKey: "gmail:u1:m2", folderId: "", labels: "", status: "sent" }, body: RAW("m2"), contentType: "message/rfc822" })).json();
	assert.equal(reply.threadId, threadId);
	assert.equal(sqlite.prepare("select direction from messages where id = ?").get(reply.messageId).direction, "outbound");
	// Repeat: same id, no second row.
	const again = await call(env, secret, "POST", "messages", { query, body: RAW("m1"), contentType: "message/rfc822" });
	assert.equal(again.status, 200);
	assert.equal((await again.json()).messageId, messageId);
	assert.equal(sqlite.prepare("select count(*) n from messages").get().n, 2);
	// Distinct source messages with the same Message-ID are kept apart (no silent merge).
	const dup = await call(env, secret, "POST", "messages", { query: { ...query, sourceKey: "gmail:u1:m3", folderId: "", labels: "" }, body: RAW("m1"), contentType: "message/rfc822" });
	assert.equal(dup.status, 201);
	// No side effects.
	assert.deepEqual(queued, []);
	assert.equal(sqlite.prepare("select count(*) n from webhook_deliveries").get().n, 0);
	assert.equal(sqlite.prepare("select count(*) n from contacts").get().n, 0, "the import harvests no contacts");
	assert.equal(sqlite.prepare("select count(*) n from auto_reply_deliveries").get().n, 0);
	// Drafts belong to the mailbox owner and stay private.
	const draft = await (await call(env, secret, "POST", "messages", { query: { mailboxId: "mb-admin", sourceKey: "gmail:u1:d1", status: "draft" }, body: RAW("d1"), contentType: "message/rfc822" })).json();
	const d = sqlite.prepare("select user_id, private_draft from messages where id = ?").get(draft.messageId);
	assert.deepEqual([d.user_id, d.private_draft], ["admin", 1]);
});

test("mail: the delta changes only messages the API imported", async (t) => {
	const { env, sqlite } = await world(t);
	const { secret } = await credential(env, ["mail"]);
	const { messageId } = await (await call(env, secret, "POST", "messages", { query: { mailboxId: "mb-admin", sourceKey: "gmail:u1:m1", status: "received" }, body: RAW("m1") })).json();
	const res = await call(env, secret, "POST", "messages/state", { json: { sourceKey: "gmail:u1:m1", read: true, status: "trash" } });
	assert.equal(res.status, 200);
	assert.deepEqual(Object.values(sqlite.prepare("select read, status from messages where id = ?").get(messageId)), [1, "trash"]);
	assert.equal((await call(env, secret, "POST", "messages/state", { json: { sourceKey: "never-imported", read: true } })).status, 404);
});

test("targets are limited to the issuing admin's domains: another admin's mailbox is not found", async (t) => {
	const { env } = await world(t);
	const { secret } = await credential(env, ["mail"]);
	const res = await call(env, secret, "POST", "messages", { query: { mailboxId: "mb-outsider", sourceKey: "k", status: "received" }, body: RAW("x") });
	assert.equal(res.status, 404);
});

test("tenant isolation: a credential issued in one tenant's database is unknown in another's", async (t) => {
	const a = await world(t);
	const b = await world(t);
	const { secret } = await credential(a.env, ["mail"]);
	assert.equal((await call(a.env, secret, "GET", "whoami")).status, 200);
	assert.equal((await call(b.env, secret, "GET", "whoami")).status, 401);
});

test("accounts: created without a usable password through the shared account path, repeat-safe; aliases and shared inboxes", async (t) => {
	const { env, sqlite } = await world(t);
	const { secret } = await credential(env, ["accounts", "sharing"]);
	const res = await call(env, secret, "POST", "accounts", { json: { email: "Carol@example.com", name: "Carol C", sourceKey: "google:user:1" } });
	assert.equal(res.status, 201);
	const { userId, mailboxId } = await res.json();
	assert.equal(sqlite.prepare("select name from users where id = ?").get(userId).name, "Carol C");
	const again = await (await call(env, secret, "POST", "accounts", { json: { email: "carol@example.com", sourceKey: "google:user:1" } })).json();
	assert.deepEqual([again.userId, again.created], [userId, false]);
	const alias = await call(env, secret, "POST", "aliases", { json: { mailboxId, address: "c.c@example.com" } });
	assert.equal(alias.status, 201);
	assert.equal((await call(env, secret, "POST", "aliases", { json: { mailboxId, address: "admin@example.com" } })).status, 409, "an address in use is refused");
	const shared = await (await call(env, secret, "POST", "shared-mailboxes", { json: { address: "team@example.com", sourceKey: "google:group:1" } })).json();
	const grant = await call(env, secret, "POST", "mailbox-access", { json: { mailboxId: shared.mailboxId, userId, permission: "full_access" } });
	assert.equal(grant.status, 201);
	assert.equal(sqlite.prepare("select permission from mailbox_access where mailbox_id = ? and user_id = ?").get(shared.mailboxId, userId).permission, "full_access");
	// Another admin's domain is out of reach.
	assert.equal((await call(env, secret, "POST", "accounts", { json: { email: "z@other.org", sourceKey: "google:user:2" } })).status, 404);
});

test("calendar and contacts go through the DAV write paths: every alarm stays in the body, a contact without email is kept", async (t) => {
	const { env, sqlite } = await world(t);
	const { secret } = await credential(env, ["calendar", "contacts"]);
	const ics = ["BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//t//t", "BEGIN:VEVENT", "UID:e1@google.com", "DTSTAMP:20220101T000000Z", "DTSTART;TZID=America/Sao_Paulo:20220301T100000", "DTEND;TZID=America/Sao_Paulo:20220301T110000", "RRULE:FREQ=MONTHLY;BYDAY=2TU", "SUMMARY:Review", "ATTENDEE;PARTSTAT=ACCEPTED:mailto:alice@sender.test", "BEGIN:VALARM", "ACTION:DISPLAY", "TRIGGER:-PT10M", "DESCRIPTION:a", "END:VALARM", "BEGIN:VALARM", "ACTION:EMAIL", "TRIGGER:-PT1440M", "DESCRIPTION:b", "SUMMARY:b", "END:VALARM", "END:VEVENT", "END:VCALENDAR", ""].join("\r\n");
	const res = await call(env, secret, "PUT", "calendar", { query: { userId: "admin", name: "e1.ics", sourceKey: "gcal:admin:e1", reminderMinutes: 10 }, body: ics, contentType: "text/calendar" });
	assert.equal(res.status, 201, await res.clone().text());
	const ev = sqlite.prepare("select repeat, rrule, reminder_minutes from calendar_events where id = (select id from dav_calendar_objects where name = 'e1.ics')").get();
	assert.equal(ev.repeat, "custom");
	assert.match(ev.rrule, /BYDAY=2TU/);
	assert.equal(ev.reminder_minutes, 10);
	const body = sqlite.prepare("select body from dav_calendar_objects where name = 'e1.ics'").get().body;
	assert.equal(body.match(/BEGIN:VALARM/g).length, 2);
	// Repeat replaces, never duplicates.
	assert.equal((await call(env, secret, "PUT", "calendar", { query: { userId: "admin", name: "e1.ics", sourceKey: "gcal:admin:e1" }, body: ics, contentType: "text/calendar" })).status, 200);
	assert.equal(sqlite.prepare("select count(*) n from dav_calendar_objects").get().n, 1);
	const card = "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:p1\r\nFN:Only Phone\r\nN:Phone;Only;;;\r\nTEL;TYPE=CELL:+55 11 99999-0000\r\nEND:VCARD\r\n";
	const put = await call(env, secret, "PUT", "contacts", { query: { userId: "admin", name: "p1.vcf", sourceKey: "people:admin:p1" }, body: card, contentType: "text/vcard" });
	assert.equal(put.status, 201);
	assert.equal(sqlite.prepare("select count(*) n from dav_cards where emails = '[]'").get().n, 1);
});

test("drive: files stream in and keep their dates; a size mismatch is discarded; shares reach accounts only; links only on imported items", async (t) => {
	const { env, sqlite } = await world(t);
	const { secret } = await credential(env, ["drive", "sharing", "accounts", "reconcile"]);
	const folder = await (await call(env, secret, "POST", "drive/folders", { json: { ownerId: "admin", name: "Projetos", sourceKey: "drive:f1", createdAt: "2020-01-02T00:00:00Z" } })).json();
	const bytes = new Uint8Array(20 * 1024 * 1024).fill(7);
	const big = await call(env, secret, "PUT", "drive/files", { query: { ownerId: "admin", parentId: folder.itemId, name: "big.bin", size: bytes.byteLength, sourceKey: "drive:b1", modifiedAt: "2021-05-05T00:00:00Z" }, body: bytes });
	assert.equal(big.status, 201);
	const { itemId } = await big.json();
	assert.equal(env.BUCKET.multipart.length, 1, "over 16 MiB goes in parts");
	const row = sqlite.prepare("select size, parent_id, updated_at from drive_items where id = ?").get(itemId);
	assert.deepEqual([row.size, row.parent_id, row.updated_at], [bytes.byteLength, folder.itemId, Date.parse("2021-05-05T00:00:00Z") / 1000]);
	const bad = await call(env, secret, "PUT", "drive/files", { query: { ownerId: "admin", name: "x.txt", size: 10, sourceKey: "drive:x" }, body: "12345" });
	assert.equal(bad.status, 400);
	assert.equal(sqlite.prepare("select count(*) n from drive_items where name = 'x.txt'").get().n, 0);
	const user = await (await call(env, secret, "POST", "accounts", { json: { email: "dan@example.com", sourceKey: "google:user:d" } })).json();
	assert.equal((await call(env, secret, "POST", "drive/shares", { json: { itemId, userId: user.userId, role: "edit" } })).status, 201);
	assert.equal((await call(env, secret, "POST", "drive/shares", { json: { itemId, userId: "outsider", role: "view" } })).status, 404);
	const link = await (await call(env, secret, "POST", "drive/link", { json: { itemId } })).json();
	assert.match(link.url, /^https:\/\/mail\.example\.com\/d\/[A-Za-z0-9]{32}$/);
	sqlite.exec("insert into drive_items (id, owner_id, kind, name, size, content_type, created_at, updated_at) values ('own', 'admin', 'file', 'mine.txt', 1, 'text/plain', 1, 1)");
	assert.equal((await call(env, secret, "POST", "drive/link", { json: { itemId: "own" } })).status, 404, "the API cannot open up an item it did not import");
	// Reconcile: numbers only.
	const rec = await (await call(env, secret, "GET", "reconcile", { query: { userId: "admin" } })).json();
	assert.equal(rec.drive.byKind.file.count, 2);
	assert.equal(rec.drive.shares, 1);
	assert.ok(!JSON.stringify(rec).includes("big.bin"));
	// A newer version replaces the imported one: old goes to Trash and hands over its link (same URL) and shares.
	const v2 = await call(env, secret, "PUT", "drive/files", { query: { ownerId: "admin", parentId: folder.itemId, name: "big.bin", size: 3, sourceKey: "drive:b1@v2", replaces: itemId }, body: "abc" });
	assert.equal(v2.status, 201);
	const next = await v2.json();
	assert.equal(next.replaced, true);
	const token = link.url.split("/").pop();
	assert.equal(sqlite.prepare("select id from drive_items where link_token = ?").get(token).id, next.itemId);
	assert.ok(sqlite.prepare("select trashed_at from drive_items where id = ?").get(itemId).trashed_at);
	assert.equal(sqlite.prepare("select count(*) n from drive_shares where item_id = ?").get(next.itemId).n, 1);
	// It never trashes an item it did not import.
	const v3 = await (await call(env, secret, "PUT", "drive/files", { query: { ownerId: "admin", name: "x", size: 1, sourceKey: "drive:x2", replaces: "own" }, body: "z" })).json();
	assert.equal(v3.replaced, false);
	assert.equal(sqlite.prepare("select trashed_at from drive_items where id = 'own'").get().trashed_at, null);
});

test("every operation has a scope, except whoami", () => {
	for (const [path, op] of Object.entries(app.IMPORT_API_OPERATIONS)) {
		if (path === "whoami") assert.equal(op.scope, null);
		else assert.ok(op.scope, path);
	}
});

test("an account with a single sign-on subject is refused while SSO is off, not created unbound", async (t) => {
	const { env, sqlite } = await world(t);
	const { secret } = await credential(env, ["accounts"]);
	const res = await call(env, secret, "POST", "accounts", { json: { email: "eve@example.com", sourceKey: "google:user:e", oidcSubject: "sub-1" } });
	assert.equal(res.status, 422);
	assert.equal(sqlite.prepare("select count(*) n from users where email = 'eve@example.com'").get().n, 0);
});
