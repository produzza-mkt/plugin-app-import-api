import { and, eq, isNotNull, isNull, or } from "drizzle-orm";
import { getDb } from "@/db";
import { apiKeys, auditLogs, userIdentities, users } from "@/db/schema";
import { getOidcConfig } from "@/lib/auth/oidc/config";
import { findIdentity, linkIdentity } from "@/lib/auth/oidc/identities";
import { createAuditLog } from "@/lib/mailboxes/audit";
import { importAudit } from "../schema";
import { fail, type ImportContext } from "./context";

/**
 * Pre-binding an account to its single sign-on identity (`oidcSubject`). The base links an identity only from a
 * signed-in account or a setup link, and an imported account has a password nobody knows, so the import links it:
 * `oidcSubject` is the `sub` the provider gives that person; the issuer is always the configured one, never the
 * caller's.
 *
 * An import credential is a bearer token, so it links only an account that is nobody's yet, or an identity would open an
 * account someone else can sign in to: an account it creates in this call, or one an import credential created before
 * (`import_audit`, `ACCOUNT_CREATED`), that is not an admin, whose password nobody set (a reset, by mail or by an admin,
 * raises `securityVersion`) and that nobody has signed in to: no web sign-in, no passkey, no used API key or app password, no device key (it only exists after a mobile sign-in; its
 * sign-in in the audit log counts after the key is gone). Any other account gets a setup link from an admin.
 */

export type Prelink = { issuer: string; subject: string };

const MAX_SUBJECT = 191;

/**
 * Not a bcrypt hash, so `hasPasswordHash` reads "no password": the person can set one in Settings, Security after
 * confirming through SSO, instead of being asked for a current password nobody knows. The core's own marker
 * (`!passkey-only`) cannot be written by an update to an account without a passkey (trigger `users_last_password_update`).
 */
export const SSO_ONLY_PASSWORD_HASH = "!sso-only";

/** Audit action written when an import creates an account, whatever the request answers in the end. */
export const ACCOUNT_CREATED = "account created";

/** `oidcSubject` of a request body: null when absent, else the link to make or the refusal to answer. */
export function readPrelink(env: CloudflareEnv, body: Record<string, unknown>): { prelink: Prelink | null } | { refusal: Response } {
	if (body.oidcSubject === undefined) return { prelink: null };
	const subject = typeof body.oidcSubject === "string" ? body.oidcSubject.trim() : "";
	if (!subject || subject.length > MAX_SUBJECT || /[\u0000-\u001f\u007f]/.test(subject)) {
		return { refusal: fail(400, `oidcSubject must be a non-empty string of at most ${MAX_SUBJECT} characters`, "oidc_subject_invalid") };
	}
	const config = getOidcConfig(env);
	if (!config) return { refusal: fail(422, "Single sign-on is not configured: an account cannot be pre-bound to a provider identity", "oidc_not_configured") };
	return { prelink: { issuer: config.issuer, subject } };
}

export const subjectTaken = () => fail(409, "This provider identity is bound to another account", "oidc_subject_taken");
const accountBound = () => fail(409, "The account is bound to another provider identity", "oidc_account_bound");
const refused = () => fail(409, "This account cannot be pre-bound by the import: an admin sends it a setup link", "oidc_prelink_refused");

/** Whether an account holds this identity (checked before an account is created, so a refusal creates nothing). */
export async function prelinkSubjectTaken(env: CloudflareEnv, prelink: Prelink): Promise<boolean> {
	return !!(await findIdentity(env, prelink.issuer, prelink.subject));
}

async function linkedSubject(env: CloudflareEnv, userId: string, issuer: string): Promise<string | null> {
	const [row] = await getDb(env).select({ subject: userIdentities.subject }).from(userIdentities).where(and(eq(userIdentities.userId, userId), eq(userIdentities.issuer, issuer))).limit(1);
	return row?.subject ?? null;
}

/**
 * Links `userId` to the identity. Null when it is linked to it now (this call or before: a repeat changes nothing and
 * writes no audit row), else the refusal. `created`: the account was created by this very call.
 */
export async function applyPrelink(ctx: ImportContext, prelink: Prelink, userId: string, created: boolean): Promise<Response | null> {
	const { env } = ctx;
	const current = await linkedSubject(env, userId, prelink.issuer);
	if (current !== null) return current === prelink.subject ? null : accountBound();
	if (await prelinkSubjectTaken(env, prelink)) return subjectTaken();
	if (!(await mayPrelink(ctx, userId, created))) return refused();
	// The password goes first, and only if nothing happened since the check: a failure later leaves an account a repeat
	// can still link, never a linked one with a password.
	const locked = await getDb(env)
		.update(users)
		.set({ passwordHash: SSO_ONLY_PASSWORD_HASH })
		.where(and(eq(users.id, userId), isNull(users.lastSignInAt), eq(users.securityVersion, 0)))
		.returning({ id: users.id });
	if (!locked.length) return refused();
	if ((await linkIdentity(env, { userId, ...prelink })) === "conflict") {
		// Linked in the meantime: fine if it is this very link.
		const now = await linkedSubject(env, userId, prelink.issuer);
		if (now !== null) return now === prelink.subject ? null : accountBound();
		return subjectTaken();
	}
	await createAuditLog(env, {
		actorUserId: ctx.auth.actor.id,
		targetUserId: userId,
		action: "auth.oidc_bound",
		metadata: { issuer: prelink.issuer, subject: prelink.subject, by: "import", source: "import", credentialId: ctx.auth.credential.id },
	});
	return null;
}

async function mayPrelink(ctx: ImportContext, userId: string, created: boolean): Promise<boolean> {
	// Read the primary: a replica could miss a sign-in or a role change made a moment ago.
	const db = getDb({ DB: ctx.env.DB_PRIMARY ?? ctx.env.DB });
	const [user] = await db
		.select({ id: users.id, role: users.role, isPrimaryAdmin: users.isPrimaryAdmin, lastSignInAt: users.lastSignInAt, passkeyCount: users.passkeyCount, securityVersion: users.securityVersion, deletedAt: users.deletedAt })
		.from(users)
		.where(eq(users.id, userId))
		.limit(1);
	if (!user || user.deletedAt || user.role === "admin" || user.isPrimaryAdmin || user.id === ctx.auth.actor.id || user.lastSignInAt || user.passkeyCount > 0 || user.securityVersion !== 0) return false;
	const [used] = await db
		.select({ id: apiKeys.id })
		.from(apiKeys)
		.where(and(eq(apiKeys.userId, userId), or(isNotNull(apiKeys.lastUsedAt), eq(apiKeys.kind, "device"))))
		.limit(1);
	if (used) return false;
	const [signedIn] = await db.select({ id: auditLogs.id }).from(auditLogs).where(and(eq(auditLogs.targetUserId, userId), eq(auditLogs.action, "auth.device_login"))).limit(1);
	if (signedIn) return false;
	if (created) return true;
	const [made] = await db
		.select({ id: importAudit.id })
		.from(importAudit)
		.where(and(eq(importAudit.action, ACCOUNT_CREATED), eq(importAudit.targetUserId, userId)))
		.limit(1);
	return !!made;
}
