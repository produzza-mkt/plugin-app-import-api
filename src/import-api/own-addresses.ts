import { eq } from "drizzle-orm";
import { getDb } from "@/db";
import { domains, mailboxAliases, mailboxes } from "@/db/schema";

/** Every address the person answers at: the Calendar app reads the person's own answer to an invitation from them. */
export async function listOwnAddresses(env: CloudflareEnv, userId: string, loginEmail: string): Promise<string[]> {
	const db = getDb(env);
	const own = await db.select({ localPart: mailboxes.localPart, hostname: domains.hostname }).from(mailboxes)
		.innerJoin(domains, eq(domains.id, mailboxes.domainId)).where(eq(mailboxes.userId, userId)).limit(500);
	const aliases = await db.select({ localPart: mailboxAliases.localPart, hostname: domains.hostname }).from(mailboxAliases)
		.innerJoin(mailboxes, eq(mailboxes.id, mailboxAliases.mailboxId))
		.innerJoin(domains, eq(domains.id, mailboxAliases.domainId)).where(eq(mailboxes.userId, userId)).limit(500);
	return [...new Set([loginEmail, ...[...own, ...aliases].map((row) => `${row.localPart}@${row.hostname}`)].map((address) => address.toLowerCase()))];
}
