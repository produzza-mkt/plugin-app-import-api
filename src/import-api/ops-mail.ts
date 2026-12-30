import { and, eq, inArray, sql } from "drizzle-orm";
import { getDb } from "@/db";
import { conversationLabels, folders, messages } from "@/db/schema";
import { getEmailAddress } from "@/lib/email/address";
import { storeMessageAttachments } from "@/lib/email/attachments";
import { deleteMessageWithObjects } from "@/lib/email/message-cleanup";
import { buildSnippet, parseRawMime } from "@/lib/email/parse";
import { resolveThreadId } from "@/lib/email/threading";
import { extractUnsubscribeLinkFromBody, extractUnsubscribeUrlFromRaw } from "@/lib/email/unsubscribe";
import { newId } from "@/lib/ids";
import { applyFolderLabel } from "@/lib/labels/service";
import { bool, fail, ImportRequestError, json, readBytes, readJson, str, targetMailbox, targetUser, type ImportContext } from "./context";
import { imapFlags } from "./imap-flags";
import { findImportItem, findImportItemsBySource, saveImportItem, validSourceKey } from "./items";

/**
 * Fork (docs/import-api.md): mail. A message is stored the way the existing mail import stores one (raw MIME under
 * `imports/`, so the authentication panel reports it as not verifiable instead of as freshly received), but with the
 * placement, flags, date and conversation the source had, and in the mailbox owner's name. Nothing here goes through
 * the inbound pipeline: no routing or forwarding rule, auto-reply, spam analysis, webhook, notification or contact
 * harvesting runs, and nothing is sent.
 */

export const MAX_IMPORT_MESSAGE_BYTES = 64 * 1024 * 1024;
const STATUSES = new Set(["received", "sent", "draft", "spam", "trash", "archived"]);
const IMPORTANT = "$Important";
const DEFAULT_COLOR = "#2563eb";

async function folderIdsOf(ctx: ImportContext, mailboxId: string, value: unknown): Promise<string[]> {
	const ids = (Array.isArray(value) ? value : typeof value === "string" && value ? value.split(",") : []).filter((id): id is string => typeof id === "string" && !!id.trim()).map((id) => id.trim());
	if (!ids.length) return [];
	if (ids.length > 50) throw new ImportRequestError(400, "At most 50 labels per message");
	const rows = await getDb(ctx.env).select({ id: folders.id }).from(folders).where(and(eq(folders.mailboxId, mailboxId), inArray(folders.id, ids)));
	if (rows.length !== new Set(ids).size) throw new ImportRequestError(404, "Label not found in this mailbox");
	return [...new Set(ids)];
}

/** POST /folders `{ mailboxId, name, sourceKey? }`: the label with this name (any case), created when missing. */
export async function ensureFolder(ctx: ImportContext): Promise<Response> {
	const body = await readJson(ctx.request);
	const mailbox = await targetMailbox(ctx, body.mailboxId);
	const name = str(body.name, 80);
	if (!name) return fail(400, "name is required (at most 80 characters)");
	const db = getDb(ctx.env);
	const [existing] = await db.select({ id: folders.id }).from(folders).where(and(eq(folders.mailboxId, mailbox.id), sql`lower(${folders.name}) = ${name.toLowerCase()}`)).limit(1);
	if (existing) return json({ folderId: existing.id, created: false });
	const id = newId("fld");
	await db.insert(folders).values({ id, userId: mailbox.userId, mailboxId: mailbox.id, name, color: DEFAULT_COLOR, createdAt: new Date() }).onConflictDoNothing();
	const [row] = await db.select({ id: folders.id }).from(folders).where(and(eq(folders.mailboxId, mailbox.id), sql`lower(${folders.name}) = ${name.toLowerCase()}`)).limit(1);
	ctx.audit.items = 1;
	return json({ folderId: row?.id ?? id, created: row?.id === id }, row?.id === id ? 201 : 200);
}

/**
 * POST /messages?mailboxId=&sourceKey=&status=&folderId=&labels=a,b&read=&starred=&important=&promotions=&receivedAt=&threadKey=
 * with the raw RFC 5322 message as the body.
 * - `status`: received (Inbox, or the folder in `folderId`), sent, draft, spam, trash, archived.
 * - `labels`: label ids put on the conversation (several allowed; the label view shows the conversation).
 * - `threadKey`: the source's conversation id; messages with the same key form one conversation even when the
 *   source's headers do not chain. Later replies still join it through In-Reply-To/References.
 * - `receivedAt`: the date the source received or sent it (Gmail internalDate), else the Date header.
 * Idempotent by `sourceKey` within the mailbox owner's account: a repeat answers 200 with the existing id and changes
 * nothing. The same key under another account is that account's own message (rc2, B8).
 */
export async function importMessage(ctx: ImportContext): Promise<Response> {
	const params = ctx.url.searchParams;
	const sourceKey = validSourceKey(params.get("sourceKey"));
	if (!sourceKey) return fail(400, "sourceKey is required (at most 191 characters)");
	const mailbox = await targetMailbox(ctx, params.get("mailboxId"));
	const known = await findImportItem(ctx.env, { userId: mailbox.userId, kind: "message", sourceKey });
	if (known) {
		// Drain the body so the connection can be reused.
		await ctx.request.body?.cancel().catch(() => undefined);
		return json({ messageId: known.targetId, created: false });
	}
	const status = params.get("status") ?? "received";
	if (!STATUSES.has(status)) return fail(400, "status must be received, sent, draft, spam, trash or archived");
	const db = getDb(ctx.env);
	const folderId = params.get("folderId") || null;
	if (folderId) {
		if (status !== "received") return fail(400, "folderId needs status received");
		await folderIdsOf(ctx, mailbox.id, [folderId]);
	}
	const labels = await folderIdsOf(ctx, mailbox.id, params.get("labels"));
	const receivedAtParam = params.get("receivedAt");
	const receivedAt = receivedAtParam ? new Date(receivedAtParam) : null;
	if (receivedAt && Number.isNaN(receivedAt.getTime())) return fail(400, "receivedAt must be an ISO date");
	const threadKey = str(params.get("threadKey"), 150);

	const bytes = await readBytes(ctx.request, MAX_IMPORT_MESSAGE_BYTES);
	if (!bytes.byteLength) return fail(400, "The body must be the raw message");
	const raw = bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
	const parsed = await parseRawMime(raw);
	const id = newId("msg");
	const rawR2Key = `imports/${id}.eml`;
	const fromAddr = parsed.fromAddr ?? "unknown";
	const outbound = status === "sent" || status === "draft" || bool(params.get("outbound"));
	const threadId = threadKey
		? `thr_imp_${threadKey.replace(/[^A-Za-z0-9_-]/g, "")}`
		: await resolveThreadId(db, { mailboxId: mailbox.id, messageId: parsed.messageId, inReplyTo: parsed.inReplyTo, references: parsed.references });
	const sender = getEmailAddress(fromAddr).toLowerCase();

	await db.insert(messages).values({
		id,
		// Always the mailbox owner: drafts and sent mail are theirs, not the operator's.
		userId: mailbox.userId,
		mailboxId: mailbox.id,
		folderId,
		direction: outbound ? "outbound" : "inbound",
		providerMessageId: parsed.messageId ?? `import:${sourceKey}`,
		fromAddr,
		toAddr: parsed.toAddr ?? "",
		ccAddr: parsed.ccAddr,
		bccAddr: outbound ? parsed.bccAddr : null,
		replyTo: parsed.replyTo,
		subject: parsed.subject,
		snippet: buildSnippet(parsed.text, parsed.html),
		textBody: parsed.text,
		htmlBody: parsed.html,
		rawR2Key,
		status,
		privateDraft: status === "draft",
		read: bool(params.get("read")),
		starred: bool(params.get("starred")),
		threadId,
		inReplyTo: parsed.inReplyTo,
		references: parsed.references.length ? parsed.references.join(" ") : null,
		hasUnsubscribe: !!extractUnsubscribeUrlFromRaw(raw) || !!extractUnsubscribeLinkFromBody(parsed.html, parsed.text),
		category: bool(params.get("promotions")) ? "promotions" : null,
		senderAddress: sender && sender.length <= 191 ? sender : null,
		createdAt: receivedAt ?? parsed.date ?? new Date(),
	});
	try {
		await ctx.env.BUCKET.put(rawR2Key, raw, { httpMetadata: { contentType: "message/rfc822" } });
		await storeMessageAttachments(ctx.env, id, parsed.attachments, {
			validate: false,
			// The attachments are read out of the stored original (Mailflare fork). A draft is edited, so it keeps its own files.
			original: status === "draft" ? undefined : { key: rawR2Key, bytes: raw },
		});
		if (bool(params.get("important"))) await (await imapFlags(ctx.env))?.setKeyword(ctx.env, id, IMPORTANT, true);
		for (const label of labels) await applyFolderLabel(db, mailbox.id, threadId, label);
		const saved = await saveImportItem(ctx.env, { sourceKey, kind: "message", targetId: id, userId: mailbox.userId, bytes: bytes.byteLength, credentialId: ctx.auth.credential.id });
		if (saved && saved.targetId !== id) {
			// A concurrent call with the same key won; keep its message only.
			await deleteMessageWithObjects(ctx.env, db, id, rawR2Key);
			return json({ messageId: saved.targetId, created: false });
		}
	} catch (error) {
		await deleteMessageWithObjects(ctx.env, db, id, rawR2Key);
		throw error;
	}
	ctx.audit.items = 1;
	ctx.audit.bytes = bytes.byteLength;
	return json({ messageId: id, threadId, created: true, attachments: parsed.attachments.length }, 201);
}

/**
 * The imported message a delta names by `sourceKey` alone. Keys are per account (rc2, B8), so when the same key exists
 * under several accounts only the ones this credential reaches count, and more than one is ambiguous (409).
 */
async function importedMessage(ctx: ImportContext, sourceKey: string) {
	const rows = await findImportItemsBySource(ctx.env, "message", sourceKey);
	if (rows.length <= 1) return rows[0] ?? null;
	const reachable: typeof rows = [];
	for (const row of rows) {
		try {
			await targetUser(ctx, row.userId);
			reachable.push(row);
		} catch (error) {
			if (!(error instanceof ImportRequestError)) throw error;
		}
	}
	if (reachable.length > 1) throw new ImportRequestError(409, "sourceKey names messages of several accounts");
	return reachable[0] ?? null;
}

/**
 * POST /messages/state `{ sourceKey, status?, folderId?, addLabels?, removeLabels?, read?, starred?, important? }`:
 * the delta run's change to a message this API imported (a later read, star, move or relabel at the source).
 * Only messages created through `sourceKey` can be changed; nothing else in the mailbox is reachable.
 */
export async function updateMessageState(ctx: ImportContext): Promise<Response> {
	const body = await readJson(ctx.request);
	const sourceKey = validSourceKey(body.sourceKey);
	if (!sourceKey) return fail(400, "sourceKey is required");
	const item = await importedMessage(ctx, sourceKey);
	if (!item) return fail(404, "Message not imported");
	const db = getDb(ctx.env);
	const [message] = await db.select({ id: messages.id, mailboxId: messages.mailboxId, threadId: messages.threadId, status: messages.status }).from(messages).where(eq(messages.id, item.targetId)).limit(1);
	if (!message?.mailboxId) return fail(404, "Message no longer exists");
	const mailbox = await targetMailbox(ctx, message.mailboxId);
	const set: Partial<typeof messages.$inferInsert> = {};
	if (typeof body.read === "boolean") set.read = body.read;
	if (typeof body.starred === "boolean") set.starred = body.starred;
	if (typeof body.status === "string") {
		if (!STATUSES.has(body.status)) return fail(400, "status is invalid");
		if (body.status !== message.status && (body.status === "draft" || message.status === "draft")) return fail(400, "status cannot change to or from draft");
		set.status = body.status;
		set.folderId = null;
	}
	if (typeof body.folderId === "string" && body.folderId) {
		await folderIdsOf(ctx, mailbox.id, [body.folderId]);
		set.status = "received";
		set.folderId = body.folderId;
	}
	if (Object.keys(set).length) await db.update(messages).set(set).where(eq(messages.id, message.id));
	const threadKey = message.threadId ?? message.id;
	for (const label of await folderIdsOf(ctx, mailbox.id, body.addLabels)) await applyFolderLabel(db, mailbox.id, threadKey, label);
	const remove = await folderIdsOf(ctx, mailbox.id, body.removeLabels);
	if (remove.length) await db.delete(conversationLabels).where(and(eq(conversationLabels.mailboxId, mailbox.id), eq(conversationLabels.threadKey, threadKey), inArray(conversationLabels.folderId, remove)));
	if (typeof body.important === "boolean") await (await imapFlags(ctx.env))?.setKeyword(ctx.env, message.id, IMPORTANT, body.important);
	ctx.audit.items = 1;
	return json({ messageId: message.id, updated: true });
}

/** POST /messages/delete `{ sourceKey }`: a message deleted for good at the source. Moves it to Trash (never purges). */
export async function trashImportedMessage(ctx: ImportContext): Promise<Response> {
	const body = await readJson(ctx.request);
	const sourceKey = validSourceKey(body.sourceKey);
	if (!sourceKey) return fail(400, "sourceKey is required");
	const item = await importedMessage(ctx, sourceKey);
	if (!item) return fail(404, "Message not imported");
	const db = getDb(ctx.env);
	const [message] = await db.select({ id: messages.id, mailboxId: messages.mailboxId }).from(messages).where(eq(messages.id, item.targetId)).limit(1);
	if (!message?.mailboxId) return json({ messageId: item.targetId, trashed: false });
	await targetMailbox(ctx, message.mailboxId);
	await db.update(messages).set({ status: "trash", folderId: null }).where(eq(messages.id, message.id));
	ctx.audit.items = 1;
	return json({ messageId: message.id, trashed: true });
}
