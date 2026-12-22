import { and, eq, ne } from "drizzle-orm";
import { getDb } from "@/db";
import { calendarEvents, davCalendarObjects } from "@/db/schema";
import { loadDavArea } from "@/lib/dav/area";
import type { DavContext } from "@/lib/dav/collections";
import { MAX_PUT_BODY } from "@/lib/dav/writes";
import { listOwnAddresses } from "./own-addresses";
import { rowsHash } from "./rows-hash";
import { fail, json, readBytes, targetUser, type ImportContext } from "./context";
import { deleteImportItem, findImportItem, saveImportItem, touchImportItem, validSourceKey } from "./items";

/**
 * Fork (docs/import-api.md): calendar events and contacts go through the CalDAV and CardDAV write paths, so they are
 * stored exactly as a phone's PUT would store them: the whole iCalendar or vCard body is kept (every reminder,
 * attendee answer, attachment link, custom repeat rule; every phone, address and note, and contacts without an email
 * address), and the columns the web app reads are derived from it. No invitation or reply is sent.
 */

const RESOURCE_NAME = /^[A-Za-z0-9._-]{1,200}\.(ics|vcf)$/;

function davContext(ctx: ImportContext, user: { id: string; email: string; name: string; timeZone?: string | null }): DavContext {
	return { env: ctx.env, userId: user.id, email: user.email, name: user.name, timeZone: user.timeZone ?? null, origin: ctx.url.origin };
}

async function bodyRequest(ctx: ImportContext, contentType: string, previous: boolean): Promise<{ request: Request; bytes: number }> {
	const bytes = await readBytes(ctx.request, MAX_PUT_BODY);
	// A first write must not overwrite a resource someone else created under the same name; a repeat may replace its own.
	const headers: Record<string, string> = { "Content-Type": contentType };
	if (!previous) headers["If-None-Match"] = "*";
	return { request: new Request(ctx.url, { method: "PUT", headers, body: new TextDecoder().decode(bytes) }), bytes: bytes.byteLength };
}

/**
 * PUT /calendar?userId=&name=&sourceKey=&reminderMinutes= with a text/calendar body (one series with its exceptions).
 * `reminderMinutes` is the reminder the web app pushes (one per event); every VALARM stays in the body for devices.
 * A repeat with the same `sourceKey` replaces the resource (a delta run's changed event). The key is the account's own
 * (rc2, B8): another account's key, or the same key with another name, never replaces an existing resource (409).
 */
export async function putEvent(ctx: ImportContext): Promise<Response> {
	const params = ctx.url.searchParams;
	const sourceKey = validSourceKey(params.get("sourceKey"));
	const name = params.get("name") ?? "";
	if (!sourceKey) return fail(400, "sourceKey is required");
	if (!RESOURCE_NAME.test(name) || !name.endsWith(".ics")) return fail(400, "name must be a resource name ending in .ics");
	const user = await targetUser(ctx, params.get("userId"));
	const itemKey = { userId: user.id, kind: "event" as const, sourceKey };
	let known: Awaited<ReturnType<typeof findImportItem>> | null = await findImportItem(ctx.env, itemKey);
	if (known) {
		const [recorded] = await getDb(ctx.env).select({ name: davCalendarObjects.name }).from(davCalendarObjects).where(and(eq(davCalendarObjects.id, known.targetId), eq(davCalendarObjects.userId, user.id))).limit(1);
		if (recorded && recorded.name !== name) return refuseOtherResource(ctx, "event");
		if (!recorded) {
			// Its event is gone (deleted in the app): this write starts afresh and must not replace anything.
			await deleteImportItem(ctx.env, itemKey);
			known = null;
		}
	}
	const calendars = await loadDavArea(ctx.env, "calendars");
	if (!calendars) return fail(409, "The Calendar app is off", "app_off");
	const { request, bytes } = await bodyRequest(ctx, "text/calendar", !!known);
	const dav = davContext(ctx, user);
	const response = await calendars.put(dav, name, request, { addresses: () => listOwnAddresses(ctx.env, user.id, user.email) });
	if (response.status !== 201 && response.status !== 204) {
		const detail = await response.text().catch(() => "");
		return json({ error: "Event refused", status: response.status, detail: detail.slice(0, 300) }, response.status === 507 ? 507 : response.status === 412 ? 409 : 422);
	}
	const [resource] = await getDb(ctx.env).select({ id: davCalendarObjects.id }).from(davCalendarObjects).where(and(eq(davCalendarObjects.userId, user.id), eq(davCalendarObjects.name, name))).limit(1);
	if (!resource) return fail(500, "Event stored but not found");
	const minutes = params.get("reminderMinutes");
	const reminder = minutes !== null && /^\d{1,5}$/.test(minutes) && Number(minutes) <= 10080 ? Number(minutes) : null;
	if (reminder !== null) await setReminder(ctx, user.id, resource.id, reminder);
	if (known) await touchImportItem(ctx.env, itemKey);
	else await saveImportItem(ctx.env, { ...itemKey, targetId: resource.id, bytes, credentialId: ctx.auth.credential.id });
	ctx.audit.items = 1;
	ctx.audit.bytes = bytes;
	return json({ eventId: resource.id, created: response.status === 201 }, response.status === 201 ? 201 : 200);
}

/** The source id already names another resource of this account: refused, so nothing the person made is replaced. */
async function refuseOtherResource(ctx: ImportContext, what: "event" | "contact"): Promise<Response> {
	await ctx.request.body?.cancel().catch(() => undefined);
	return fail(409, `sourceKey already names another ${what} of this account`);
}

/**
 * Sets the web reminder of the master row and refreshes the stored body's row hash, so the body (with all its
 * alarms) is still served byte for byte instead of being merged from the rows.
 */
async function setReminder(ctx: ImportContext, userId: string, eventId: string, minutes: number) {
	const db = getDb(ctx.env);
	await db.update(calendarEvents).set({ reminderMinutes: minutes }).where(and(eq(calendarEvents.id, eventId), eq(calendarEvents.userId, userId)));
	const [master] = await db.select().from(calendarEvents).where(eq(calendarEvents.id, eventId)).limit(1);
	if (!master) return;
	const overrides = await db.select().from(calendarEvents).where(and(eq(calendarEvents.userId, userId), eq(calendarEvents.davObjectId, eventId), ne(calendarEvents.id, eventId)));
	const hash = await rowsHash(master, overrides.map((row) => ({ ...row, reminderMinutes: null })));
	await db.update(davCalendarObjects).set({ rowsHash: hash }).where(eq(davCalendarObjects.id, eventId));
}

/** PUT /contacts?userId=&name=&sourceKey= with a text/vcard body: one contact or one contact group (KIND:group). */
export async function putContact(ctx: ImportContext): Promise<Response> {
	const params = ctx.url.searchParams;
	const sourceKey = validSourceKey(params.get("sourceKey"));
	const name = params.get("name") ?? "";
	if (!sourceKey) return fail(400, "sourceKey is required");
	if (!RESOURCE_NAME.test(name) || !name.endsWith(".vcf")) return fail(400, "name must be a resource name ending in .vcf");
	const user = await targetUser(ctx, params.get("userId"));
	const itemKey = { userId: user.id, kind: "card" as const, sourceKey };
	const known = await findImportItem(ctx.env, itemKey);
	if (known && known.targetId !== name) return refuseOtherResource(ctx, "contact");
	const addressbooks = await loadDavArea(ctx.env, "addressbooks");
	if (!addressbooks) return fail(409, "The Contacts app is off", "app_off");
	const { request, bytes } = await bodyRequest(ctx, "text/vcard", !!known);
	const response = await addressbooks.put(davContext(ctx, user), name, request, { addresses: async () => [user.email] });
	if (response.status !== 201 && response.status !== 204) {
		const detail = await response.text().catch(() => "");
		return json({ error: "Contact refused", status: response.status, detail: detail.slice(0, 300) }, response.status === 507 ? 507 : response.status === 412 ? 409 : 422);
	}
	if (known) await touchImportItem(ctx.env, itemKey);
	else await saveImportItem(ctx.env, { ...itemKey, targetId: name, bytes, credentialId: ctx.auth.credential.id });
	ctx.audit.items = 1;
	ctx.audit.bytes = bytes;
	return json({ name, created: response.status === 201 }, response.status === 201 ? 201 : 200);
}
