import { and, eq, inArray, sql } from "drizzle-orm";
import { getDb } from "@/db";
import { domains, mailboxAccess, mailboxAliases, mailboxes, users } from "@/db/schema";
import { createAccountResponse } from "@/app/api/accounts/create";
import { ensureEmailRoutingRuleToWorker } from "@/lib/cloudflare-api";
import { isReportAddressReserved } from "@/lib/deliverability/report-address";
import { addDomainForUser } from "@/lib/domains/service";
import { normalizeRecipientLocalPart } from "@/lib/email/recipient-address";
import { newId } from "@/lib/ids";
import { getLicenseEntitlements } from "@/lib/licenses/service";
import { ensureMailboxDomainRouting, findAllDomainsMailboxFor } from "@/lib/mailboxes/domain-addresses";
import { fail, ImportRequestError, json, ownerIds, readJson, str, targetMailbox, targetUser, type ImportContext } from "./context";
import { findImportItem, saveImportItem, validSourceKey } from "./items";
import { recordImportAudit } from "./credentials";
import { ACCOUNT_CREATED, applyPrelink, prelinkSubjectTaken, readPrelink, subjectTaken } from "./prelink";

/** A password nobody knows: 32 random bytes in hexadecimal. */
const randomPassword = () => Array.from(crypto.getRandomValues(new Uint8Array(32)), (byte) => byte.toString(16).padStart(2, "0")).join("");

/**
 * Fork (docs/import-api.md): the directory side of a migration. Accounts are created through the same
 * `createAccountResponse` the admin API, MCP and OIDC provisioning use (seats, licence, address conflicts, routing),
 * with a random password nobody is shown. The person signs in through SSO: the import pre-binds the account to their
 * provider identity when it sends `oidcSubject` (prelink.ts). Nothing here sends mail or notifies anyone.
 */

function splitAddress(value: unknown): { localPart: string; hostname: string } {
	const address = typeof value === "string" ? value.trim().toLowerCase() : "";
	const at = address.lastIndexOf("@");
	if (at <= 0 || at === address.length - 1 || address.length > 254) throw new ImportRequestError(400, "A valid email address is required");
	return { localPart: address.slice(0, at), hostname: address.slice(at + 1) };
}

async function ownedDomain(ctx: ImportContext, hostname: string) {
	const [domain] = await getDb(ctx.env).select().from(domains).where(and(eq(domains.hostname, hostname), inArray(domains.userId, ownerIds(ctx)))).limit(1);
	if (!domain) throw new ImportRequestError(404, `Domain not found: add ${hostname} first`);
	return domain;
}

/** GET /directory: accounts, mailboxes, aliases and domains this credential can write to. Names and addresses only. */
export async function directory(ctx: ImportContext): Promise<Response> {
	const db = getDb(ctx.env);
	const owned = await db.select({ id: domains.id, hostname: domains.hostname, status: domains.status }).from(domains).where(inArray(domains.userId, ownerIds(ctx)));
	const domainIds = owned.map((domain) => domain.id);
	const boxes = domainIds.length
		? await db
				.select({ id: mailboxes.id, userId: mailboxes.userId, localPart: mailboxes.localPart, domainId: mailboxes.domainId, type: mailboxes.type, useAllDomains: mailboxes.useAllDomains })
				.from(mailboxes)
				.where(inArray(mailboxes.domainId, domainIds))
		: [];
	const userIds = [...new Set(boxes.map((box) => box.userId))];
	const people = userIds.length ? await db.select({ id: users.id, email: users.email, name: users.name, role: users.role, disabled: users.disabled }).from(users).where(inArray(users.id, userIds)) : [];
	const aliases = boxes.length ? await db.select({ mailboxId: mailboxAliases.mailboxId, localPart: mailboxAliases.localPart, domainId: mailboxAliases.domainId }).from(mailboxAliases).where(inArray(mailboxAliases.mailboxId, boxes.map((box) => box.id))) : [];
	const host = new Map(owned.map((domain) => [domain.id, domain.hostname]));
	return json({
		domains: owned,
		users: people,
		mailboxes: boxes.map((box) => ({ ...box, address: `${box.localPart}@${host.get(box.domainId) ?? ""}` })),
		aliases: aliases.map((alias) => ({ mailboxId: alias.mailboxId, address: `${alias.localPart}@${host.get(alias.domainId) ?? ""}` })),
	});
}

/**
 * POST /domains `{ hostname }`: the domain, added without DNS changes (receiving and sending stay "none" until the admin
 * finishes the DNS step, which is the cut-over). An existing domain of this admin is returned as is.
 */
export async function ensureDomain(ctx: ImportContext): Promise<Response> {
	const body = await readJson(ctx.request);
	const hostname = str(body.hostname, 253)?.toLowerCase();
	if (!hostname || !/^[a-z0-9.-]+\.[a-z]{2,}$/.test(hostname)) return fail(400, "hostname is required");
	const db = getDb(ctx.env);
	const [existing] = await db.select({ id: domains.id, userId: domains.userId, status: domains.status }).from(domains).where(eq(domains.hostname, hostname)).limit(1);
	if (existing) {
		if (!ownerIds(ctx).includes(existing.userId ?? "")) return fail(409, "Domain is already registered");
		return json({ domainId: existing.id, status: existing.status, created: false });
	}
	try {
		const added = await addDomainForUser(ctx.env, ctx.auth.actor.id, hostname, { skipDns: true });
		ctx.audit.items = 1;
		const domain = (added as unknown as { domain?: { id: string; status?: string } }).domain;
		return json({ domainId: domain?.id, status: domain?.status ?? "pending", created: true }, 201);
	} catch (error) {
		return fail(409, error instanceof Error ? error.message : "Domain could not be added");
	}
}

/**
 * POST /accounts `{ email, name?, useAllDomains?, sourceKey, oidcSubject? }`: the account with its personal mailbox. No
 * usable password: sign-in is through SSO. An existing account with this address is returned (and recorded under
 * `sourceKey`). The mailbox answers on its own domain only unless `useAllDomains: true` is sent (rc2, B8): with one
 * admin holding several companies' domains, `joao@a` must not also receive and send as `joao@b`.
 * `oidcSubject` (prelink.ts) pre-binds the account to that provider identity, under the configured issuer; the answer
 * then carries `oidcBound: true`. A refusal is a 4xx with a `code`, and a new account is not created.
 */
export async function ensureAccount(ctx: ImportContext): Promise<Response> {
	const body = await readJson(ctx.request);
	const sourceKey = validSourceKey(body.sourceKey);
	if (!sourceKey) return fail(400, "sourceKey is required");
	const { localPart, hostname } = splitAddress(body.email);
	const email = `${localPart}@${hostname}`;
	const read = readPrelink(ctx.env, body);
	if ("refusal" in read) return read.refusal;
	const { prelink } = read;
	const bound = prelink ? { oidcBound: true } : {};
	const db = getDb(ctx.env);
	const name = str(body.name, 100);
	const existingUser = async () => {
		const [user] = await db.select({ id: users.id, email: users.email }).from(users).where(sql`lower(${users.email}) = ${email}`).limit(1);
		if (!user) return null;
		const [mailbox] = await db.select({ id: mailboxes.id }).from(mailboxes).where(and(eq(mailboxes.userId, user.id), eq(mailboxes.type, "personal"))).limit(1);
		return { userId: user.id, mailboxId: mailbox?.id ?? null };
	};
	const found = await existingUser();
	if (found) {
		await targetUser(ctx, found.userId);
		if (prelink) {
			const refusal = await applyPrelink(ctx, prelink, found.userId, false);
			if (refusal) return refusal;
		}
		await saveImportItem(ctx.env, { sourceKey, kind: "account", targetId: found.userId, userId: found.userId, credentialId: ctx.auth.credential.id });
		return json({ ...found, created: false, ...bound });
	}
	const domain = await ownedDomain(ctx, hostname);
	if (!(await getLicenseEntitlements(ctx.env)).canManageAccounts) return fail(403, "This install's licence does not allow managing accounts");
	if (!/^[a-zA-Z0-9._%-]{1,64}$/.test(localPart)) return fail(400, "The address cannot be used for an account (letters, digits, dot, dash, underscore, %)");
	if (prelink && (await prelinkSubjectTaken(ctx.env, prelink))) return subjectTaken();
	const actor = ctx.auth.actor;
	const response = await createAccountResponse(ctx.env, { id: actor.id, canManageMailboxes: actor.canManageMailboxes, createdByUserId: actor.createdByUserId }, {
		username: localPart,
		domainId: domain.id,
		password: randomPassword(),
		role: "user",
		useAllDomains: body.useAllDomains === true,
		aliases: [],
	});
	if (response.status !== 201) {
		const again = response.status === 409 ? await existingUser() : null;
		if (again) {
			if (prelink) {
				await targetUser(ctx, again.userId);
				const refusal = await applyPrelink(ctx, prelink, again.userId, false);
				if (refusal) return refusal;
			}
			return json({ ...again, created: false, ...bound });
		}
		const detail = (await response.json().catch(() => null)) as { error?: unknown } | null;
		return fail(response.status === 403 ? 403 : 409, typeof detail?.error === "string" ? detail.error : "Account could not be created");
	}
	const created = await existingUser();
	if (!created) return fail(500, "Account was created but cannot be read back");
	await recordImportAudit(ctx.env, { credentialId: ctx.auth.credential.id, action: ACCOUNT_CREATED, outcome: "201", targetUserId: created.userId, items: 1, ip: ctx.auth.ip });
	if (name) await db.update(users).set({ name }).where(eq(users.id, created.userId));
	await saveImportItem(ctx.env, { sourceKey, kind: "account", targetId: created.userId, userId: created.userId, credentialId: ctx.auth.credential.id });
	ctx.audit.targetUserId = created.userId;
	ctx.audit.items = 1;
	if (prelink) {
		// Only a race (another account took the identity since the check above) refuses here: the account exists unbound.
		const refusal = await applyPrelink(ctx, prelink, created.userId, true);
		if (refusal) return refusal;
	}
	return json({ ...created, created: true, ...bound }, 201);
}

/**
 * POST /aliases `{ mailboxId, address }`: an alias address that delivers to the mailbox. Unlike the dashboard, a domain
 * still waiting for DNS is accepted: mail reaches it only after the cut-over anyway, and the import is done before.
 */
export async function ensureAlias(ctx: ImportContext): Promise<Response> {
	const body = await readJson(ctx.request);
	const mailbox = await targetMailbox(ctx, body.mailboxId);
	const { localPart: rawLocal, hostname } = splitAddress(body.address);
	const domain = await ownedDomain(ctx, hostname);
	const localPart = normalizeRecipientLocalPart(rawLocal);
	if (!localPart) return fail(400, "Invalid alias address");
	const db = getDb(ctx.env);
	const [mine] = await db.select({ id: mailboxAliases.id }).from(mailboxAliases).where(and(eq(mailboxAliases.mailboxId, mailbox.id), eq(mailboxAliases.domainId, domain.id), eq(mailboxAliases.localPart, localPart))).limit(1);
	if (mine) return json({ aliasId: mine.id, created: false });
	if (mailbox.domainId === domain.id && normalizeRecipientLocalPart(mailbox.localPart) === localPart) return json({ aliasId: null, created: false, primary: true });
	if (await isReportAddressReserved(ctx.env, domain.id, localPart)) return fail(409, "This address is reserved for DMARC reports");
	const [boxes, aliases] = await Promise.all([
		db.select({ localPart: mailboxes.localPart }).from(mailboxes).where(eq(mailboxes.domainId, domain.id)),
		db.select({ localPart: mailboxAliases.localPart }).from(mailboxAliases).where(eq(mailboxAliases.domainId, domain.id)),
	]);
	if ([...boxes, ...aliases].some((row) => normalizeRecipientLocalPart(row.localPart) === localPart)) return fail(409, "The address is already used by another mailbox or alias");
	if (await findAllDomainsMailboxFor(db, mailbox.id, `${localPart}@${domain.hostname}`)) return fail(409, "The address is already used by another mailbox");
	const id = newId("als");
	await db.insert(mailboxAliases).values({ id, mailboxId: mailbox.id, domainId: domain.id, localPart });
	if (domain.receivingProvider === "cloudflare" && domain.zoneId) {
		try {
			await ensureEmailRoutingRuleToWorker(ctx.env, domain.zoneId, `${localPart}@${domain.hostname}`);
		} catch (error) {
			await db.delete(mailboxAliases).where(eq(mailboxAliases.id, id));
			return fail(502, error instanceof Error ? error.message : "Routing rule could not be created");
		}
	}
	ctx.audit.items = 1;
	return json({ aliasId: id, created: true }, 201);
}

/**
 * POST /shared-mailboxes `{ address, displayName?, useAllDomains?, sourceKey }`: a shared inbox owned by the issuing admin
 * (Team licence), for a group or list. Like an account, on its own domain only unless `useAllDomains: true` is sent.
 */
export async function ensureSharedMailbox(ctx: ImportContext): Promise<Response> {
	const body = await readJson(ctx.request);
	const sourceKey = validSourceKey(body.sourceKey);
	if (!sourceKey) return fail(400, "sourceKey is required");
	const known = await findImportItem(ctx.env, { userId: ctx.auth.actor.id, kind: "shared_mailbox", sourceKey });
	if (known) return json({ mailboxId: known.targetId, created: false });
	const { localPart: rawLocal, hostname } = splitAddress(body.address);
	const domain = await ownedDomain(ctx, hostname);
	if (!(await getLicenseEntitlements(ctx.env)).canShareMailboxes) return fail(403, "A Team licence is required for shared inboxes");
	const db = getDb(ctx.env);
	const localPart = rawLocal.toLowerCase();
	const normalized = normalizeRecipientLocalPart(localPart);
	const [boxes, aliases] = await Promise.all([
		db.select({ id: mailboxes.id, localPart: mailboxes.localPart, type: mailboxes.type, userId: mailboxes.userId }).from(mailboxes).where(eq(mailboxes.domainId, domain.id)),
		db.select({ localPart: mailboxAliases.localPart }).from(mailboxAliases).where(eq(mailboxAliases.domainId, domain.id)),
	]);
	const same = boxes.find((row) => normalizeRecipientLocalPart(row.localPart) === normalized);
	if (same?.type === "shared") {
		// Recorded under the owner the key was looked up by above (rc2 F2), or the next call would not find it.
		await saveImportItem(ctx.env, { sourceKey, kind: "shared_mailbox", targetId: same.id, userId: ctx.auth.actor.id, credentialId: ctx.auth.credential.id });
		return json({ mailboxId: same.id, created: false });
	}
	if (same || aliases.some((row) => normalizeRecipientLocalPart(row.localPart) === normalized)) return fail(409, "The address is already used by a mailbox or alias");
	if (await isReportAddressReserved(ctx.env, domain.id, localPart)) return fail(409, "This address is reserved for DMARC reports");
	const id = newId("mbx");
	const useAllDomains = body.useAllDomains === true;
	await db.insert(mailboxes).values({ id, userId: ctx.auth.actor.id, domainId: domain.id, localPart, displayName: str(body.displayName, 100) ?? localPart, type: "shared", useAllDomains });
	try {
		await ensureMailboxDomainRouting(ctx.env, db, { id, domainId: domain.id, localPart, useAllDomains });
	} catch (error) {
		await db.delete(mailboxes).where(eq(mailboxes.id, id));
		return fail(502, error instanceof Error ? error.message : "Routing rule could not be created");
	}
	await saveImportItem(ctx.env, { sourceKey, kind: "shared_mailbox", targetId: id, userId: ctx.auth.actor.id, credentialId: ctx.auth.credential.id });
	ctx.audit.items = 1;
	return json({ mailboxId: id, created: true }, 201);
}

const PERMISSIONS = new Set(["read_only", "send_on_behalf", "send_as", "full_access"]);

/**
 * POST /mailbox-access `{ mailboxId, userId, permission }`: another account's access to a shared inbox (a group's
 * members). Never lowers an existing grant. Personal mailboxes cannot be shared in Mailflare (422).
 */
export async function grantMailboxAccess(ctx: ImportContext): Promise<Response> {
	const body = await readJson(ctx.request);
	const mailbox = await targetMailbox(ctx, body.mailboxId);
	const grantee = await targetUser(ctx, body.userId);
	ctx.audit.targetUserId = mailbox.userId;
	const permission = typeof body.permission === "string" && PERMISSIONS.has(body.permission) ? (body.permission as "read_only" | "send_on_behalf" | "send_as" | "full_access") : null;
	if (!permission) return fail(400, "permission must be read_only, send_on_behalf, send_as or full_access");
	if (grantee.id === mailbox.userId) return json({ granted: false, owner: true });
	// Mailflare shares only shared inboxes (src/lib/mailboxes/access.ts): a grant on a personal mailbox would be a row
	// nothing reads, so it is refused and the caller reports the delegation instead.
	if (mailbox.type !== "shared") return fail(422, "Only shared inboxes can be shared in Mailflare");
	if (!(await getLicenseEntitlements(ctx.env)).canShareMailboxes) return fail(403, "A Team licence is required to share mailboxes");
	const db = getDb(ctx.env);
	const rank = ["read_only", "send_on_behalf", "send_as", "full_access"];
	const [existing] = await db.select().from(mailboxAccess).where(and(eq(mailboxAccess.mailboxId, mailbox.id), eq(mailboxAccess.userId, grantee.id))).limit(1);
	if (existing) {
		if (rank.indexOf(existing.permission) >= rank.indexOf(permission)) return json({ granted: false, permission: existing.permission });
		await db.update(mailboxAccess).set({ permission }).where(eq(mailboxAccess.id, existing.id));
		return json({ granted: true, permission });
	}
	await db.insert(mailboxAccess).values({ id: newId("mba"), mailboxId: mailbox.id, userId: grantee.id, permission, createdByUserId: ctx.auth.actor.id, createdAt: new Date() }).onConflictDoNothing();
	ctx.audit.items = 1;
	return json({ granted: true, permission }, 201);
}
