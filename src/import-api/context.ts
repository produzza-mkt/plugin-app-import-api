import { and, eq, inArray } from "drizzle-orm";
import { getDb } from "@/db";
import { domains, mailboxes, users } from "@/db/schema";
import type { ImportAuth } from "./credentials";

/** What every import operation receives. */
export type ImportContext = {
	env: CloudflareEnv;
	request: Request;
	url: URL;
	auth: ImportAuth;
	/** Set by the operation for the audit row. */
	audit: { targetUserId?: string | null; items?: number; bytes?: number; detail?: string | null };
};

export const json = (data: unknown, status = 200) => Response.json(data, { status, headers: { "Cache-Control": "no-store" } });
/** `code` is a stable, machine-readable reason for refusals a client handles on its own (e.g. `external_forwarding_refused`). */
export const fail = (status: number, error: string, code?: string) => json(code ? { error, code } : { error }, status);

export class ImportRequestError extends Error {
	constructor(readonly status: number, message: string) {
		super(message);
	}
}

/** The domain owners whose data this credential may write: the issuing admin (and its own creator for a mailbox manager), like the admin API. */
export function ownerIds(ctx: ImportContext): string[] {
	const actor = ctx.auth.actor;
	return actor.canManageMailboxes && actor.createdByUserId ? [actor.id, actor.createdByUserId] : [actor.id];
}

/** A mailbox on a domain the issuing admin owns, with its owner. Anything else is "not found", never "forbidden". */
export async function targetMailbox(ctx: ImportContext, mailboxId: unknown) {
	if (typeof mailboxId !== "string" || !mailboxId) throw new ImportRequestError(400, "mailboxId is required");
	const db = getDb(ctx.env);
	const [row] = await db
		.select({ id: mailboxes.id, userId: mailboxes.userId, type: mailboxes.type, localPart: mailboxes.localPart, domainId: mailboxes.domainId, hostname: domains.hostname })
		.from(mailboxes)
		.innerJoin(domains, eq(domains.id, mailboxes.domainId))
		.where(and(eq(mailboxes.id, mailboxId), inArray(domains.userId, ownerIds(ctx))))
		.limit(1);
	if (!row) throw new ImportRequestError(404, "Mailbox not found");
	ctx.audit.targetUserId = row.userId;
	return row;
}

/** A user whose personal mailbox is on a domain the issuing admin owns (or the admin itself). */
export async function targetUser(ctx: ImportContext, userId: unknown) {
	if (typeof userId !== "string" || !userId) throw new ImportRequestError(400, "userId is required");
	const db = getDb(ctx.env);
	const [user] = await db.select().from(users).where(eq(users.id, userId)).limit(1);
	if (!user || user.deletedAt) throw new ImportRequestError(404, "User not found");
	if (user.id !== ctx.auth.actor.id) {
		const [owned] = await db
			.select({ id: mailboxes.id })
			.from(mailboxes)
			.innerJoin(domains, eq(domains.id, mailboxes.domainId))
			.where(and(eq(mailboxes.userId, user.id), inArray(domains.userId, ownerIds(ctx))))
			.limit(1);
		if (!owned) throw new ImportRequestError(404, "User not found");
	}
	ctx.audit.targetUserId = user.id;
	return user;
}

export async function readJson(request: Request, max = 1_048_576): Promise<Record<string, unknown>> {
	const length = Number(request.headers.get("Content-Length") ?? "0");
	if (length > max) throw new ImportRequestError(413, "Request too large");
	const text = await request.text();
	if (text.length > max) throw new ImportRequestError(413, "Request too large");
	try {
		const value: unknown = JSON.parse(text || "{}");
		if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("not an object");
		return value as Record<string, unknown>;
	} catch {
		throw new ImportRequestError(400, "Body must be a JSON object");
	}
}

/** Reads a raw body up to `max` bytes, counting while reading (Content-Length is not trusted). */
export async function readBytes(request: Request, max: number): Promise<Uint8Array> {
	const declared = Number(request.headers.get("Content-Length") ?? "0");
	if (declared > max) throw new ImportRequestError(413, "Body too large");
	if (!request.body) return new Uint8Array(0);
	const reader = request.body.getReader();
	const chunks: Uint8Array[] = [];
	let total = 0;
	for (;;) {
		const { done, value } = await reader.read();
		if (done) break;
		total += value.byteLength;
		if (total > max) {
			await reader.cancel().catch(() => undefined);
			throw new ImportRequestError(413, "Body too large");
		}
		chunks.push(value);
	}
	const out = new Uint8Array(total);
	let offset = 0;
	for (const chunk of chunks) {
		out.set(chunk, offset);
		offset += chunk.byteLength;
	}
	return out;
}

export const bool = (value: string | null | undefined) => value === "1" || value === "true";
export const str = (value: unknown, max: number): string | null => (typeof value === "string" && value.trim() ? value.trim().slice(0, max) : null);
