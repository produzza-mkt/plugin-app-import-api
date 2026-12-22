import { and, eq } from "drizzle-orm";
import { getDb } from "@/db";
import { driveItems, driveShares } from "@/db/schema";
import { importItems } from "../schema";
import { getDriveStorageLimit, getDriveStorageUsed } from "@/lib/drive/storage";
import { DRIVE_MAX_FILE_BYTES, driveObjectKey, normalizeDriveName } from "@/lib/drive/utils";
import { newId } from "@/lib/ids";
import { fail, ImportRequestError, json, readJson, targetUser, type ImportContext } from "./context";
import { findImportItem, saveImportItem, validSourceKey } from "./items";

/**
 * Fork (docs/import-api.md): Drive. Folders and files are created in the owner's Drive with the source's names and
 * dates. A file body is streamed into object storage in 16 MiB parts, so a large file never sits whole in memory.
 * Sharing has what Drive has: view or edit for accounts of this install, and a read-only "anyone with the link" URL.
 * There is no guest access for outside addresses, so the caller reports those shares instead (docs/import-api.md).
 */

const PART_BYTES = 16 * 1024 * 1024;
const SMALL_FILE_BYTES = PART_BYTES;

async function parentFolder(ctx: ImportContext, ownerId: string, parentId: unknown) {
	if (parentId === null || parentId === undefined || parentId === "") return null;
	if (typeof parentId !== "string") throw new ImportRequestError(400, "parentId must be a folder id");
	const [parent] = await getDb(ctx.env).select().from(driveItems).where(eq(driveItems.id, parentId)).limit(1);
	if (!parent || parent.kind !== "folder" || parent.ownerId !== ownerId || parent.trashedAt) throw new ImportRequestError(404, "Folder not found");
	return parent.id;
}

const dateOf = (value: unknown, fallback: Date) => {
	if (typeof value !== "string" || !value) return fallback;
	const date = new Date(value);
	return Number.isNaN(date.getTime()) ? fallback : date;
};

/** POST /drive/folders `{ ownerId, parentId?, name, sourceKey, createdAt?, modifiedAt? }`. */
export async function ensureDriveFolder(ctx: ImportContext): Promise<Response> {
	const body = await readJson(ctx.request);
	const sourceKey = validSourceKey(body.sourceKey);
	if (!sourceKey) return fail(400, "sourceKey is required");
	const owner = await targetUser(ctx, body.ownerId);
	const known = await findImportItem(ctx.env, { userId: owner.id, kind: "drive_folder", sourceKey });
	if (known) return json({ itemId: known.targetId, created: false });
	const name = normalizeDriveName(body.name);
	if (!name) return fail(400, "name is required");
	const parentId = await parentFolder(ctx, owner.id, body.parentId);
	const now = new Date();
	const id = newId("drv");
	await getDb(ctx.env).insert(driveItems).values({ id, ownerId: owner.id, parentId, kind: "folder", name, r2Key: null, size: 0, contentType: "application/x-directory", uploadId: null, uploadPartSize: null, uploadFingerprint: null, linkToken: null, trashedAt: null, createdAt: dateOf(body.createdAt, now), updatedAt: dateOf(body.modifiedAt, now) });
	const saved = await saveImportItem(ctx.env, { sourceKey, kind: "drive_folder", targetId: id, userId: owner.id, credentialId: ctx.auth.credential.id });
	if (saved && saved.targetId !== id) {
		await getDb(ctx.env).delete(driveItems).where(eq(driveItems.id, id));
		return json({ itemId: saved.targetId, created: false });
	}
	ctx.audit.items = 1;
	return json({ itemId: id, created: true }, 201);
}

/**
 * PUT /drive/files?ownerId=&parentId=&name=&contentType=&size=&sourceKey=&createdAt=&modifiedAt= with the file as the body.
 * `size` must match the bytes sent (else the upload is discarded). Answers the stored size.
 * `replaces=<itemId>`: a newer version of a file this API imported. Once the new file is stored, the old one moves to
 * Trash and hands over its public link (same URL) and its shares, so a re-import never leaves two copies.
 */
export async function uploadDriveFile(ctx: ImportContext): Promise<Response> {
	const params = ctx.url.searchParams;
	const sourceKey = validSourceKey(params.get("sourceKey"));
	if (!sourceKey) return fail(400, "sourceKey is required");
	const owner = await targetUser(ctx, params.get("ownerId"));
	const known = await findImportItem(ctx.env, { userId: owner.id, kind: "drive_file", sourceKey });
	if (known) {
		await ctx.request.body?.cancel().catch(() => undefined);
		return json({ itemId: known.targetId, size: known.bytes, created: false });
	}
	const name = normalizeDriveName(params.get("name")) ?? "Untitled";
	const size = Number(params.get("size"));
	if (!Number.isSafeInteger(size) || size < 0) return fail(400, "size is required");
	if (size > DRIVE_MAX_FILE_BYTES) return fail(413, "File is too large");
	const parentId = await parentFolder(ctx, owner.id, params.get("parentId"));
	const limit = await getDriveStorageLimit(ctx.env);
	const db = getDb(ctx.env);
	if (limit !== null && (await getDriveStorageUsed(db, owner.id)) + size > limit) return fail(507, "Drive storage is full");
	const id = newId("drv");
	const key = driveObjectKey(owner.id, id);
	const contentType = (params.get("contentType") || "application/octet-stream").slice(0, 255);
	const now = new Date();
	const received = await storeBody(ctx, key, contentType, size);
	if (received !== size) {
		await ctx.env.BUCKET.delete(key).catch(() => undefined);
		return fail(400, `Received ${received} bytes, expected ${size}`);
	}
	try {
		await db.insert(driveItems).values({ id, ownerId: owner.id, parentId, kind: "file", name, r2Key: key, size, contentType, uploadId: null, uploadPartSize: null, uploadFingerprint: null, linkToken: null, trashedAt: null, createdAt: dateOf(params.get("createdAt"), now), updatedAt: dateOf(params.get("modifiedAt"), now) });
	} catch (error) {
		await ctx.env.BUCKET.delete(key).catch(() => undefined);
		throw error;
	}
	const saved = await saveImportItem(ctx.env, { sourceKey, kind: "drive_file", targetId: id, userId: owner.id, bytes: size, credentialId: ctx.auth.credential.id });
	if (saved && saved.targetId !== id) {
		await db.delete(driveItems).where(eq(driveItems.id, id));
		await ctx.env.BUCKET.delete(key).catch(() => undefined);
		return json({ itemId: saved.targetId, size: saved.bytes, created: false });
	}
	const replaced = await replaceImportedFile(ctx, params.get("replaces"), owner.id, id);
	ctx.audit.items = 1;
	ctx.audit.bytes = size;
	return json({ itemId: id, size, created: true, replaced }, 201);
}

/** Moves an older imported version to Trash, handing its link token and shares to the new item. */
async function replaceImportedFile(ctx: ImportContext, oldId: string | null, ownerId: string, newItemId: string): Promise<boolean> {
	if (!oldId || oldId === newItemId) return false;
	const db = getDb(ctx.env);
	const [old] = await db.select().from(driveItems).where(eq(driveItems.id, oldId)).limit(1);
	if (!old || old.kind !== "file" || old.ownerId !== ownerId || old.trashedAt) return false;
	const [mine] = await db.select({ key: importItems.sourceKey }).from(importItems).where(eq(importItems.targetId, old.id)).limit(1);
	if (!mine) return false;
	await db.update(driveItems).set({ linkToken: null, trashedAt: new Date() }).where(eq(driveItems.id, old.id));
	if (old.linkToken) await db.update(driveItems).set({ linkToken: old.linkToken }).where(eq(driveItems.id, newItemId));
	for (const share of await db.select().from(driveShares).where(eq(driveShares.itemId, old.id))) {
		await db.insert(driveShares).values({ id: newId("dsh"), itemId: newItemId, userId: share.userId, role: share.role, createdAt: new Date() }).onConflictDoNothing();
	}
	return true;
}

/** Streams the request body to `key`: one put for a small file, 16 MiB multipart parts otherwise. Returns the bytes read. */
async function storeBody(ctx: ImportContext, key: string, contentType: string, size: number): Promise<number> {
	const body = ctx.request.body;
	if (!body || size === 0) {
		await ctx.env.BUCKET.put(key, new Uint8Array(0), { httpMetadata: { contentType } });
		return 0;
	}
	const reader = body.getReader();
	let buffered: Uint8Array[] = [];
	let bufferedBytes = 0;
	let total = 0;
	const take = (): Uint8Array => {
		const out = new Uint8Array(bufferedBytes);
		let offset = 0;
		for (const chunk of buffered) {
			out.set(chunk, offset);
			offset += chunk.byteLength;
		}
		buffered = [];
		bufferedBytes = 0;
		return out;
	};
	if (size <= SMALL_FILE_BYTES) {
		for (;;) {
			const { done, value } = await reader.read();
			if (done) break;
			total += value.byteLength;
			if (total > size) {
				await reader.cancel().catch(() => undefined);
				return total;
			}
			buffered.push(value);
			bufferedBytes += value.byteLength;
		}
		await ctx.env.BUCKET.put(key, take(), { httpMetadata: { contentType } });
		return total;
	}
	const upload = await ctx.env.BUCKET.createMultipartUpload(key, { httpMetadata: { contentType } });
	const parts: { partNumber: number; etag: string }[] = [];
	try {
		for (;;) {
			const { done, value } = await reader.read();
			if (value) {
				total += value.byteLength;
				if (total > size) {
					await reader.cancel().catch(() => undefined);
					await upload.abort().catch(() => undefined);
					return total;
				}
				buffered.push(value);
				bufferedBytes += value.byteLength;
			}
			while (bufferedBytes >= PART_BYTES || (done && bufferedBytes > 0)) {
				const all = take();
				const chunk = all.subarray(0, Math.min(PART_BYTES, all.byteLength));
				const rest = all.subarray(chunk.byteLength);
				if (rest.byteLength) {
					buffered = [rest];
					bufferedBytes = rest.byteLength;
				}
				const part = await upload.uploadPart(parts.length + 1, chunk);
				parts.push({ partNumber: part.partNumber, etag: part.etag });
			}
			if (done) break;
		}
		if (total !== size) {
			await upload.abort().catch(() => undefined);
			return total;
		}
		await upload.complete(parts);
		return total;
	} catch (error) {
		await upload.abort().catch(() => undefined);
		throw error;
	}
}

/** POST /drive/shares `{ itemId, userId, role }`: view or edit for another account of this install. Never lowers a share. */
export async function shareDriveItem(ctx: ImportContext): Promise<Response> {
	const body = await readJson(ctx.request);
	const item = await importedDriveItem(ctx, body.itemId);
	const grantee = await targetUser(ctx, body.userId);
	ctx.audit.targetUserId = item.ownerId;
	const role = body.role === "edit" ? "edit" : body.role === "view" ? "view" : null;
	if (!role) return fail(400, "role must be view or edit");
	if (grantee.id === item.ownerId) return json({ shared: false, owner: true });
	const db = getDb(ctx.env);
	const [existing] = await db.select().from(driveShares).where(and(eq(driveShares.itemId, item.id), eq(driveShares.userId, grantee.id))).limit(1);
	if (existing) {
		if (existing.role === "edit" || existing.role === role) return json({ shared: false, role: existing.role });
		await db.update(driveShares).set({ role }).where(eq(driveShares.id, existing.id));
		return json({ shared: true, role });
	}
	await db.insert(driveShares).values({ id: newId("dsh"), itemId: item.id, userId: grantee.id, role, createdAt: new Date() }).onConflictDoNothing();
	ctx.audit.items = 1;
	return json({ shared: true, role }, 201);
}

/** POST /drive/link `{ itemId }`: the read-only "anyone with the link" URL of an item this API imported. */
export async function linkDriveItem(ctx: ImportContext): Promise<Response> {
	const body = await readJson(ctx.request);
	const item = await importedDriveItem(ctx, body.itemId);
	ctx.audit.targetUserId = item.ownerId;
	const token = item.linkToken ?? `${newId()}${newId()}`.replace(/[^A-Za-z0-9]/g, "").slice(0, 32);
	if (!item.linkToken) await getDb(ctx.env).update(driveItems).set({ linkToken: token }).where(eq(driveItems.id, item.id));
	ctx.audit.items = 1;
	return json({ itemId: item.id, url: `${ctx.url.origin}/d/${token}`, created: !item.linkToken });
}

/** Sharing is limited to items the import created: the API cannot open up anything an account made itself. */
async function importedDriveItem(ctx: ImportContext, itemId: unknown) {
	if (typeof itemId !== "string" || !itemId) throw new ImportRequestError(400, "itemId is required");
	const db = getDb(ctx.env);
	const [item] = await db.select().from(driveItems).where(eq(driveItems.id, itemId)).limit(1);
	if (!item || item.trashedAt) throw new ImportRequestError(404, "Item not found");
	await targetUser(ctx, item.ownerId);
	const [mine] = await db.select({ key: importItems.sourceKey }).from(importItems).where(eq(importItems.targetId, item.id)).limit(1);
	if (!mine) throw new ImportRequestError(404, "Item not found");
	return item;
}
