import { activePlugins } from "@/lib/apps/registers";

const SERVICE = "imap.flags.v1";
export type ImapFlagsService = {
	setKeyword(env: CloudflareEnv, messageId: string, keyword: string, on: boolean): Promise<void>;
	countKeyword(env: CloudflareEnv, mailboxIds: string[], keyword: string): Promise<number>;
};

/** What the IMAP app offers for message keywords ($Important), or null when it is off: the mark is then dropped. */
export async function imapFlags(env: CloudflareEnv): Promise<ImapFlagsService | null> {
	const [plugin] = await activePlugins(env, (item) => !!item.registers?.services?.[SERVICE]);
	return (plugin?.registers?.services?.[SERVICE] as ImapFlagsService | undefined) ?? null;
}
