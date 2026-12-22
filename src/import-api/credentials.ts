import { and, desc, eq, isNull, lt, or } from "drizzle-orm";
import { getDb } from "@/db";
import { users } from "@/db/schema";
import { importAudit, importCredentials } from "../schema";
import { hashApiKey, timingSafeEqualText } from "@/lib/api-keys";
import { getClientIp } from "@/lib/auth/client-ip";
import { newId } from "@/lib/ids";
import { DEFAULT_IMPORT_CREDENTIAL_HOURS, IMPORT_CREDENTIAL_PREFIX, MAX_IMPORT_CREDENTIAL_HOURS, normalizeAllowedIps, normalizeImportScopes, normalizeIp, type ImportScope } from "./scopes";

/**
 * Fork (docs/import-api.md): credentials of the operator import API. A credential belongs to the tenant database it
 * was issued in (there is no other copy), names the admin who issued it, expires in hours (24 by default, 72 at
 * most), may be tied to a list of client IP addresses, can be revoked, and is rate limited per minute. Only the import API accepts it: it lives in its own table, and every other
 * authentication path reads `api_keys`.
 */

export type ImportCredentialRow = typeof importCredentials.$inferSelect;
export type ImportActor = { id: string; email: string; role: string; createdByUserId: string | null; canManageMailboxes: boolean };
export type ImportAuth = { credential: ImportCredentialRow; actor: ImportActor; scopes: ImportScope[]; ip: string | null };
export type ImportAuthFailure = { status: 401 | 403 | 429; error: string; credentialId?: string };

const LAST_USED_WRITE_INTERVAL_MS = 60_000;

function randomSecret(): string {
	const bytes = new Uint8Array(32);
	crypto.getRandomValues(bytes);
	let text = "";
	for (const byte of bytes) text += byte.toString(16).padStart(2, "0");
	return `${IMPORT_CREDENTIAL_PREFIX}${text}`;
}

export async function issueImportCredential(env: CloudflareEnv, input: { name: string; scopes: string[]; hours?: number; allowedIps?: string[] | null; ratePerMinute?: number; createdByUserId: string }) {
	const scopes = normalizeImportScopes(input.scopes);
	if (!scopes.length) throw new Error("Choose at least one import scope");
	const requested = Number.isFinite(input.hours) ? Math.floor(input.hours as number) : DEFAULT_IMPORT_CREDENTIAL_HOURS;
	const hours = Math.min(Math.max(1, requested), MAX_IMPORT_CREDENTIAL_HOURS);
	const allowedIps = normalizeAllowedIps(input.allowedIps);
	const secret = randomSecret();
	const now = new Date();
	const row = {
		id: newId("imc"),
		name: input.name.trim().slice(0, 100) || "Import",
		prefix: secret.slice(0, IMPORT_CREDENTIAL_PREFIX.length + 6),
		keySha256: await hashApiKey(secret),
		scopes: JSON.stringify(scopes),
		createdByUserId: input.createdByUserId,
		createdAt: now,
		expiresAt: new Date(now.getTime() + hours * 3_600_000),
		revokedAt: null,
		lastUsedAt: null,
		ratePerMinute: Math.min(Math.max(60, Math.floor(input.ratePerMinute ?? 1200)), 6000),
		allowedIps: allowedIps ? JSON.stringify(allowedIps) : null,
	};
	await getDb(env).insert(importCredentials).values(row);
	return { credential: describeCredential(row), secret };
}

export function describeCredential(row: ImportCredentialRow) {
	return {
		id: row.id,
		name: row.name,
		prefix: row.prefix,
		scopes: parseImportScopes(row.scopes),
		createdByUserId: row.createdByUserId,
		createdAt: row.createdAt.toISOString(),
		expiresAt: row.expiresAt.toISOString(),
		revokedAt: row.revokedAt?.toISOString() ?? null,
		lastUsedAt: row.lastUsedAt?.toISOString() ?? null,
		ratePerMinute: row.ratePerMinute,
		allowedIps: parseAllowedIps(row.allowedIps),
		active: !row.revokedAt && row.expiresAt.getTime() > Date.now(),
	};
}

export function parseImportScopes(value: string): ImportScope[] {
	try {
		const parsed: unknown = JSON.parse(value);
		return Array.isArray(parsed) ? normalizeImportScopes(parsed.filter((item): item is string => typeof item === "string")) : [];
	} catch {
		return [];
	}
}

/** The stored address list; null (any address) when unset. A list that cannot be read allows nothing. */
export function parseAllowedIps(value: string | null): string[] | null {
	if (!value) return null;
	try {
		const parsed: unknown = JSON.parse(value);
		return Array.isArray(parsed) ? parsed.filter((item): item is string => typeof item === "string") : [];
	} catch {
		return [];
	}
}

export async function listImportCredentials(env: CloudflareEnv) {
	const rows = await getDb(env).select().from(importCredentials).orderBy(desc(importCredentials.createdAt)).limit(200);
	return rows.map(describeCredential);
}

export async function revokeImportCredential(env: CloudflareEnv, id: string): Promise<boolean> {
	const rows = await getDb(env).update(importCredentials).set({ revokedAt: new Date() }).where(and(eq(importCredentials.id, id), isNull(importCredentials.revokedAt))).returning({ id: importCredentials.id });
	return rows.length > 0;
}

/** Per credential, per minute: a fixed window in this tenant's process (one Node process per install). */
const windows = new Map<string, { start: number; count: number }>();

function allowRequest(credentialId: string, perMinute: number, now = Date.now()): boolean {
	const minute = Math.floor(now / 60_000);
	const current = windows.get(credentialId);
	if (!current || current.start !== minute) {
		windows.set(credentialId, { start: minute, count: 1 });
		if (windows.size > 1000) for (const [key, value] of windows) if (value.start !== minute) windows.delete(key);
		return true;
	}
	if (current.count >= perMinute) return false;
	current.count += 1;
	return true;
}

/**
 * Resolves `Authorization: Bearer mfi_...` to its credential and issuing admin. Refused: no or malformed key, unknown,
 * revoked or expired key (401), a client address outside the credential's list, or none known while it has one (403),
 * an issuing admin that is no longer an active admin (403), over the rate (429).
 */
export async function authenticateImportRequest(env: CloudflareEnv, request: Request): Promise<ImportAuth | ImportAuthFailure> {
	const header = request.headers.get("Authorization") ?? "";
	const secret = header.startsWith("Bearer ") ? header.slice(7).trim() : "";
	if (!secret.startsWith(IMPORT_CREDENTIAL_PREFIX) || secret.length !== IMPORT_CREDENTIAL_PREFIX.length + 64) return { status: 401, error: "Unauthorized" };
	// Read the primary: a lagging replica could still honour a credential that was just revoked.
	const db = getDb({ DB: env.DB_PRIMARY ?? env.DB } as CloudflareEnv);
	const digest = await hashApiKey(secret);
	const [credential] = await db.select().from(importCredentials).where(eq(importCredentials.keySha256, digest)).limit(1);
	if (!credential || !timingSafeEqualText(credential.keySha256, digest)) return { status: 401, error: "Unauthorized" };
	if (credential.revokedAt || credential.expiresAt.getTime() <= Date.now()) return { status: 401, error: "Credential revoked or expired", credentialId: credential.id };
	const ip = getClientIp(request);
	const allowedIps = parseAllowedIps(credential.allowedIps);
	if (allowedIps) {
		const client = ip ? normalizeIp(ip) : null;
		if (!client || !allowedIps.includes(client)) return { status: 403, error: "This credential is not allowed from this address", credentialId: credential.id };
	}
	const [actor] = await db.select().from(users).where(eq(users.id, credential.createdByUserId)).limit(1);
	if (!actor || actor.role !== "admin" || actor.disabled || actor.deletedAt) return { status: 403, error: "The admin who issued this credential is no longer an active admin", credentialId: credential.id };
	if (!allowRequest(credential.id, credential.ratePerMinute)) return { status: 429, error: "Too many requests", credentialId: credential.id };
	const stale = new Date(Date.now() - LAST_USED_WRITE_INTERVAL_MS);
	await db.update(importCredentials).set({ lastUsedAt: new Date() }).where(and(eq(importCredentials.id, credential.id), or(isNull(importCredentials.lastUsedAt), lt(importCredentials.lastUsedAt, stale))));
	return {
		credential,
		actor: { id: actor.id, email: actor.email, role: actor.role, createdByUserId: actor.createdByUserId ?? null, canManageMailboxes: actor.canManageMailboxes ?? false },
		scopes: parseImportScopes(credential.scopes),
		ip,
	};
}

export async function recordImportAudit(env: CloudflareEnv, input: { credentialId: string; action: string; outcome: string; targetUserId?: string | null; items?: number; bytes?: number; detail?: string | null; ip?: string | null }) {
	await getDb(env).insert(importAudit).values({
		id: newId("ima"),
		credentialId: input.credentialId,
		action: input.action.slice(0, 64),
		targetUserId: input.targetUserId ?? null,
		outcome: input.outcome.slice(0, 32),
		items: input.items ?? 0,
		bytes: input.bytes ?? 0,
		detail: input.detail ? input.detail.slice(0, 500) : null,
		ip: input.ip ?? null,
		createdAt: new Date(),
	}).catch((error) => console.error("Import audit write failed", error instanceof Error ? error.message : error));
}

export async function listImportAudit(env: CloudflareEnv, credentialId: string, limit = 200) {
	return getDb(env).select().from(importAudit).where(eq(importAudit.credentialId, credentialId)).orderBy(desc(importAudit.createdAt)).limit(Math.min(limit, 1000));
}
