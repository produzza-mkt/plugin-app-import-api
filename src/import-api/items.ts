import { and, eq, sql } from "drizzle-orm";
import { getDb } from "@/db";
import { importItems } from "../schema";

/**
 * Fork (docs/import-api.md): the map from the caller's source id (`sourceKey`, e.g. `gmail:<user>:<message id>`) to
 * what the import API created. Every create checks it first, so a retry after a lost answer, or a second run, returns
 * the existing item instead of creating another. Keyed by owner (the account the item belongs to), kind and source id
 * (rc2, B8): a source id another account or another kind already used never resolves to that item.
 */

export type ImportItemKind = "account" | "domain" | "alias" | "shared_mailbox" | "mailbox_access" | "folder" | "message" | "filter" | "event" | "card" | "drive_folder" | "drive_file" | "drive_share" | "drive_link";

export const MAX_SOURCE_KEY = 191;

export function validSourceKey(value: unknown): string | null {
	if (typeof value !== "string") return null;
	const key = value.trim();
	return key && key.length <= MAX_SOURCE_KEY && !/[\u0000-\u001f\u007f]/.test(key) ? key : null;
}

export type ImportItemKey = { userId: string; kind: ImportItemKind; sourceKey: string };

const byKey = (key: ImportItemKey) => and(eq(importItems.userId, key.userId), eq(importItems.kind, key.kind), eq(importItems.sourceKey, key.sourceKey));

export async function findImportItem(env: CloudflareEnv, key: ImportItemKey) {
	const [row] = await getDb(env).select().from(importItems).where(byKey(key)).limit(1);
	return row ?? null;
}

/** Every owner's item of this kind under this source id, for the calls that name only the source id (message deltas). No limit (rc2 F2): a reachable owner must not be cut off behind others. */
export async function findImportItemsBySource(env: CloudflareEnv, kind: ImportItemKind, sourceKey: string) {
	return getDb(env).select().from(importItems).where(and(eq(importItems.kind, kind), eq(importItems.sourceKey, sourceKey)));
}

/** Records a created item. A concurrent insert of the same key keeps the first row; the caller re-reads it. */
export async function saveImportItem(env: CloudflareEnv, input: ImportItemKey & { targetId: string; bytes?: number; credentialId: string }) {
	const now = new Date();
	await getDb(env)
		.insert(importItems)
		.values({ sourceKey: input.sourceKey, kind: input.kind, targetId: input.targetId, userId: input.userId, bytes: input.bytes ?? 0, credentialId: input.credentialId, createdAt: now, updatedAt: now })
		.onConflictDoNothing();
	return findImportItem(env, input);
}

export async function touchImportItem(env: CloudflareEnv, key: ImportItemKey) {
	await getDb(env).update(importItems).set({ updatedAt: new Date() }).where(byKey(key));
}

/** Forgets an item whose target is gone, so the next write records the new one. */
export async function deleteImportItem(env: CloudflareEnv, key: ImportItemKey) {
	await getDb(env).delete(importItems).where(byKey(key));
}

/** Counts and bytes of imported items per kind for one user (reconciliation). */
export async function importItemTotals(env: CloudflareEnv, userId: string) {
	return getDb(env)
		.select({ kind: importItems.kind, count: sql<number>`count(*)`, bytes: sql<number>`coalesce(sum(${importItems.bytes}), 0)` })
		.from(importItems)
		.where(and(eq(importItems.userId, userId)))
		.groupBy(importItems.kind);
}
