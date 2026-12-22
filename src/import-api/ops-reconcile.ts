import { and, eq, inArray, isNotNull, isNull, sql } from "drizzle-orm";
import { getDb } from "@/db";
import { calendarEvents, contacts, conversationLabels, davCards, driveItems, driveShares, folders, mailboxes, messages } from "@/db/schema";
import { imapFlags } from "./imap-flags";
import { json, targetUser, type ImportContext } from "./context";
import { importItemTotals } from "./items";

/**
 * Fork (docs/import-api.md): GET /reconcile?userId= — counts and sizes for one account, so the operator can compare
 * them with the source. Numbers only: no subject, name, address or content leaves the install through this call.
 */
export async function reconcile(ctx: ImportContext): Promise<Response> {
	const user = await targetUser(ctx, ctx.url.searchParams.get("userId"));
	const db = getDb(ctx.env);
	const boxes = await db.select({ id: mailboxes.id, type: mailboxes.type }).from(mailboxes).where(eq(mailboxes.userId, user.id));
	const ids = boxes.map((box) => box.id);
	const mail = ids.length
		? await db
				.select({
					mailboxId: messages.mailboxId,
					status: messages.status,
					inFolder: sql<number>`sum(case when ${messages.folderId} is null then 0 else 1 end)`,
					count: sql<number>`count(*)`,
					unread: sql<number>`sum(case when ${messages.read} then 0 else 1 end)`,
					starred: sql<number>`sum(case when ${messages.starred} then 1 else 0 end)`,
					promotions: sql<number>`sum(case when ${messages.category} = 'promotions' then 1 else 0 end)`,
					threads: sql<number>`count(distinct coalesce(${messages.threadId}, ${messages.id}))`,
				})
				.from(messages)
				.where(inArray(messages.mailboxId, ids))
				.groupBy(messages.mailboxId, messages.status)
		: [];
	const important = ids.length ? ((await (await imapFlags(ctx.env))?.countKeyword(ctx.env, ids, "$Important")) ?? 0) : 0;
	const labelRows = ids.length
		? await db
				.select({ folderId: folders.id, mailboxId: folders.mailboxId, conversations: sql<number>`count(${conversationLabels.id})` })
				.from(folders)
				.leftJoin(conversationLabels, eq(conversationLabels.folderId, folders.id))
				.where(inArray(folders.mailboxId, ids))
				.groupBy(folders.id, folders.mailboxId)
		: [];
	const filed = ids.length
		? await db.select({ folderId: messages.folderId, count: sql<number>`count(*)` }).from(messages).where(and(inArray(messages.mailboxId, ids), isNotNull(messages.folderId))).groupBy(messages.folderId)
		: [];
	const filedBy = new Map(filed.map((row) => [row.folderId, Number(row.count)]));
	const [events] = await db
		.select({ masters: sql<number>`sum(case when ${calendarEvents.recurrenceId} is null then 1 else 0 end)`, overrides: sql<number>`sum(case when ${calendarEvents.recurrenceId} is null then 0 else 1 end)`, repeating: sql<number>`sum(case when ${calendarEvents.recurrenceId} is null and ${calendarEvents.repeat} <> 'none' then 1 else 0 end)`, withReminder: sql<number>`sum(case when ${calendarEvents.reminderMinutes} is null then 0 else 1 end)` })
		.from(calendarEvents)
		.where(eq(calendarEvents.userId, user.id));
	const [cards] = await db.select({ count: sql<number>`count(*)`, withoutEmail: sql<number>`sum(case when ${davCards.emails} = '[]' then 1 else 0 end)` }).from(davCards).where(eq(davCards.userId, user.id));
	const contactRows = await db.select({ source: contacts.source, count: sql<number>`count(*)` }).from(contacts).where(eq(contacts.userId, user.id)).groupBy(contacts.source);
	const drive = await db
		.select({ kind: driveItems.kind, count: sql<number>`count(*)`, bytes: sql<number>`coalesce(sum(${driveItems.size}), 0)`, links: sql<number>`sum(case when ${driveItems.linkToken} is null then 0 else 1 end)` })
		.from(driveItems)
		.where(and(eq(driveItems.ownerId, user.id), isNull(driveItems.trashedAt), isNull(driveItems.uploadId)))
		.groupBy(driveItems.kind);
	const [shares] = await db.select({ count: sql<number>`count(*)` }).from(driveShares).innerJoin(driveItems, eq(driveItems.id, driveShares.itemId)).where(eq(driveItems.ownerId, user.id));
	const n = (value: unknown) => Number(value ?? 0);
	return json({
		userId: user.id,
		mailboxes: boxes.map((box) => ({
			id: box.id,
			type: box.type,
			byStatus: Object.fromEntries(mail.filter((row) => row.mailboxId === box.id).map((row) => [row.status, { count: n(row.count), inFolder: n(row.inFolder), unread: n(row.unread), starred: n(row.starred), promotions: n(row.promotions), threads: n(row.threads) }])),
			labels: labelRows.filter((row) => row.mailboxId === box.id).map((row) => ({ folderId: row.folderId, conversations: n(row.conversations), filedMessages: filedBy.get(row.folderId) ?? 0 })),
		})),
		important: n(important),
		calendar: { events: n(events?.masters), exceptions: n(events?.overrides), repeating: n(events?.repeating), withWebReminder: n(events?.withReminder) },
		contacts: { cards: n(cards?.count), cardsWithoutEmail: n(cards?.withoutEmail), bySource: Object.fromEntries(contactRows.map((row) => [row.source, n(row.count)])) },
		drive: { byKind: Object.fromEntries(drive.map((row) => [row.kind, { count: n(row.count), bytes: n(row.bytes), links: n(row.links) }])), shares: n(shares?.count) },
		imported: Object.fromEntries((await importItemTotals(ctx.env, user.id)).map((row) => [row.kind, { count: n(row.count), bytes: n(row.bytes) }])),
	});
}
