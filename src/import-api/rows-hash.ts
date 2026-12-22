import type { calendarEvents } from "@/db/schema";

type EventRow = typeof calendarEvents.$inferSelect;
const seconds = (date: Date | null) => (date ? Math.floor(date.getTime() / 1000) : null);
const project = (row: EventRow) => [row.title, row.description, row.location, row.attendees, row.attendeeResponses ?? "", row.repeat, row.rrule ?? "", row.repeatDays, row.repeatAnchorDay, seconds(row.repeatUntil), row.excludedOccurrences, row.timeZone ?? "", seconds(row.startsAt), seconds(row.endsAt), row.allDay, row.reminderMinutes ?? null, row.responseStatus ?? "", seconds(row.recurrenceId)];

/**
 * Copy of the Calendar app's `rowsHash` (src/dav/calendar-merge.ts), which it does not offer as a service. If the two
 * ever differ nothing breaks: Calendar merges the rows into the stored body on the next read instead of serving it as is.
 */
export async function rowsHash(master: EventRow, overrides: EventRow[]): Promise<string> {
	const ordered = [...overrides].sort((a, b) => (seconds(a.recurrenceId) ?? 0) - (seconds(b.recurrenceId) ?? 0));
	const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(JSON.stringify([project(master), ...ordered.map(project)])));
	return [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}
