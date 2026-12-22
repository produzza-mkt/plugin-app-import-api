import { and, eq, inArray } from "drizzle-orm";
import { getDb } from "@/db";
import { domains, mailboxAliases, mailboxes, routingRules, users } from "@/db/schema";
import { resolveRuleTarget } from "@/app/api/routing-rules/utils";
import { bumpSecurityVersion } from "@/lib/auth/webauthn/grants";
import { getEmailAddress } from "@/lib/email/address";
import { normalizeRecipientLocalPart } from "@/lib/email/recipient-address";
import { newId } from "@/lib/ids";
import { getLicenseEntitlements } from "@/lib/licenses/service";
import { createAuditLog } from "@/lib/mailboxes/audit";
import { routingRuleSchema } from "@/lib/validators";
import { fail, json, ownerIds, readJson, targetMailbox, targetUser, type ImportContext } from "./context";
import { findImportItem, saveImportItem, validSourceKey } from "./items";

/**
 * Fork (docs/import-api.md): mailbox settings carried over from the source: signature, vacation responder, account
 * forwarding and filters. They take effect for mail that arrives after the cut-over; imported messages never pass
 * through them.
 *
 * rc2 (A3): forwarding, of the account or by a filter, only to a mailbox or alias that exists on a domain of the issuing
 * admin. Owning the domain is not enough: `POST domains` registers any unclaimed hostname to the issuer without DNS,
 * and an unclaimed address on a real domain may be routed anywhere (see src/lib/routing/forward-proof.ts). Anything
 * else is refused with `code: "external_forwarding_refused"`, and the migrator lists it for the admin to turn on in
 * the app, where it needs step-up. Every write here also goes to the main audit log.
 */

export const EXTERNAL_FORWARDING_REFUSED = "external_forwarding_refused";

/** True when the address is a mailbox or an alias that exists on a domain the issuing admin owns. */
async function onOwnDomain(ctx: ImportContext, address: string): Promise<boolean> {
	const email = getEmailAddress(address).trim().toLowerCase();
	const at = email.lastIndexOf("@");
	if (at < 1 || at === email.length - 1) return false;
	const localPart = normalizeRecipientLocalPart(email.slice(0, at));
	if (!localPart) return false;
	const db = getDb(ctx.env);
	const [domain] = await db.select({ id: domains.id }).from(domains).where(and(eq(domains.hostname, email.slice(at + 1)), inArray(domains.userId, ownerIds(ctx)))).limit(1);
	if (!domain) return false;
	const [boxes, aliases] = await Promise.all([
		db.select({ localPart: mailboxes.localPart }).from(mailboxes).where(eq(mailboxes.domainId, domain.id)),
		db.select({ localPart: mailboxAliases.localPart }).from(mailboxAliases).where(eq(mailboxAliases.domainId, domain.id)),
	]);
	return [...boxes, ...aliases].some((row) => normalizeRecipientLocalPart(row.localPart) === localPart);
}

const refuseExternal = () => fail(422, "Forwarding outside this install's domains is not imported: turn it on in the app", EXTERNAL_FORWARDING_REFUSED);

const audit = (ctx: ImportContext, action: string, target: { userId: string; mailboxId?: string }, metadata: Record<string, unknown>) =>
	createAuditLog(ctx.env, { actorUserId: ctx.auth.actor.id, targetUserId: target.userId, mailboxId: target.mailboxId ?? null, action, metadata: { credentialId: ctx.auth.credential.id, ...metadata } });

const iso = (value: unknown): Date | null => {
	if (typeof value !== "string" || !value) return null;
	const date = new Date(value);
	return Number.isNaN(date.getTime()) ? null : date;
};

/** POST /mailbox-settings `{ mailboxId, signature?, autoReply?: { enabled, subject, body, startAt, endAt } }`. */
export async function mailboxSettings(ctx: ImportContext): Promise<Response> {
	const body = await readJson(ctx.request);
	const mailbox = await targetMailbox(ctx, body.mailboxId);
	const set: Partial<typeof mailboxes.$inferInsert> = {};
	if (typeof body.signature === "string") set.signature = body.signature.slice(0, 10_000);
	if (body.signature === null) set.signature = null;
	const reply = body.autoReply;
	if (reply && typeof reply === "object" && !Array.isArray(reply)) {
		const value = reply as Record<string, unknown>;
		const enabled = value.enabled === true;
		set.autoReplyEnabled = enabled;
		if (typeof value.subject === "string") set.autoReplySubject = value.subject.slice(0, 200) || "Out of office";
		if (typeof value.body === "string") set.autoReplyBody = value.body.slice(0, 10_000);
		set.autoReplyStartAt = iso(value.startAt);
		set.autoReplyEndAt = iso(value.endAt);
		set.autoReplyActivatedAt = enabled ? new Date() : null;
	}
	if (!Object.keys(set).length) return fail(400, "Nothing to change");
	await getDb(ctx.env).update(mailboxes).set(set).where(eq(mailboxes.id, mailbox.id));
	await audit(ctx, "import.mailbox_settings_changed", { userId: mailbox.userId, mailboxId: mailbox.id }, { fields: Object.keys(set) });
	ctx.audit.items = 1;
	return json({ mailboxId: mailbox.id, updated: Object.keys(set) });
}

/**
 * POST /forwarding `{ userId, address }` (null address turns it off): the account-level forwarding of the source, to an
 * address on the issuing admin's domains only (else 422 `external_forwarding_refused`). A change raises the account's
 * security version, as the same change in the app does.
 */
export async function accountForwarding(ctx: ImportContext): Promise<Response> {
	const body = await readJson(ctx.request);
	const user = await targetUser(ctx, body.userId);
	const address = typeof body.address === "string" && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(body.address.trim()) ? body.address.trim().toLowerCase() : null;
	if (body.address !== null && !address) return fail(400, "address must be an email address or null");
	if (address && !(await onOwnDomain(ctx, address))) return refuseExternal();
	if (address && !(await getLicenseEntitlements(ctx.env)).canForwardEmail) return fail(403, "This install's licence does not allow forwarding");
	const db = getDb(ctx.env);
	await db.update(users).set({ forwardingEmail: address }).where(eq(users.id, user.id));
	if (address !== (user.forwardingEmail ?? null)) await bumpSecurityVersion(db, user.id);
	await audit(ctx, "import.forwarding_changed", { userId: user.id }, { forwardingEmail: address });
	ctx.audit.items = 1;
	return json({ userId: user.id, forwardingEmail: address });
}

/**
 * POST /filters `{ mailboxId, sourceKey, matchField, matchOperator, matchValue, destination, forwardTo?, keepCopy? }`:
 * one mailbox rule, validated exactly like the dashboard's (`routingRuleSchema`, `resolveRuleTarget`). A forward goes
 * only to an address on the issuing admin's domains (else 422 `external_forwarding_refused`).
 */
export async function createFilter(ctx: ImportContext): Promise<Response> {
	const body = await readJson(ctx.request);
	const sourceKey = validSourceKey(body.sourceKey);
	if (!sourceKey) return fail(400, "sourceKey is required");
	const mailbox = await targetMailbox(ctx, body.mailboxId);
	const known = await findImportItem(ctx.env, { userId: mailbox.userId, kind: "filter", sourceKey });
	if (known) return json({ ruleId: known.targetId, created: false });
	const parsed = routingRuleSchema.safeParse({ ...body, mailboxId: mailbox.id });
	if (!parsed.success) return fail(400, "Rule is invalid for Mailflare");
	const db = getDb(ctx.env);
	const target = await resolveRuleTarget(db, mailbox.id, parsed.data);
	if ("error" in target) return fail(target.status, target.error);
	if (target.action === "forward" && !(await onOwnDomain(ctx, target.forwardTo ?? ""))) return refuseExternal();
	const id = newId("rule");
	// rc2 F2: a rule that forwards is a forwarding change like the account's, so it raises the security version too.
	const forwards = target.action === "forward";
	await db.insert(routingRules).values({
		id,
		userId: mailbox.userId,
		domainId: mailbox.domainId,
		scope: "mailbox",
		pattern: parsed.data.matchValue.trim(),
		matchField: parsed.data.matchField,
		matchOperator: parsed.data.matchOperator,
		matchValue: parsed.data.matchValue.trim(),
		action: target.action,
		mailboxId: mailbox.id,
		folderId: target.folderId,
		forwardTo: target.forwardTo,
		keepCopy: target.keepCopy,
		priority: parsed.data.priority,
	});
	if (forwards) await bumpSecurityVersion(db, mailbox.userId);
	await saveImportItem(ctx.env, { sourceKey, kind: "filter", targetId: id, userId: mailbox.userId, credentialId: ctx.auth.credential.id });
	await audit(ctx, "import.filter_created", { userId: mailbox.userId, mailboxId: mailbox.id }, { ruleId: id, action: target.action, forwardTo: target.forwardTo });
	ctx.audit.items = 1;
	return json({ ruleId: id, created: true }, 201);
}
