/**
 * Fork (docs/import-api.md): what an import credential may do. Every scope only creates or updates data; no scope
 * returns message bodies, event or contact contents, or file contents. `reconcile` returns counts and sizes only.
 * Kept free of server-only imports so tests and an admin form can import it.
 */
export const IMPORT_SCOPES = ["accounts", "mail", "settings", "calendar", "contacts", "drive", "sharing", "reconcile"] as const;
export type ImportScope = (typeof IMPORT_SCOPES)[number];

export const IMPORT_CREDENTIAL_PREFIX = "mfi_";
/** rc2: a credential lasts hours, not days. A real Google import takes about 3.5 hours. */
export const DEFAULT_IMPORT_CREDENTIAL_HOURS = 24;
export const MAX_IMPORT_CREDENTIAL_HOURS = 72;
export const MAX_IMPORT_CREDENTIAL_IPS = 20;

export function normalizeImportScopes(values: string[]): ImportScope[] {
	const allowed = new Set<string>(IMPORT_SCOPES);
	return [...new Set(values.map((value) => value.trim()).filter((value) => allowed.has(value)))] as ImportScope[];
}

const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
const IPV6 = /^[0-9a-f]{0,4}(:[0-9a-f]{0,4}){2,7}$/;

/** One client address as the credential stores and compares it: lower case, an IPv4-mapped IPv6 address as plain IPv4. Null if it is not an IP address. */
export function normalizeIp(value: string): string | null {
	const text = value.trim().toLowerCase().replace(/^::ffff:(?=\d+\.\d+\.\d+\.\d+$)/, "");
	if (IPV4.test(text)) return text;
	if (!IPV6.test(text)) return null;
	const compressed = text.split("::").length - 1;
	const groups = text.split(":").filter(Boolean).length;
	return (compressed === 1 && groups <= 7) || (compressed === 0 && groups === 8 && !text.split(":").includes("")) ? text : null;
}

/** The optional address list of a credential. Throws on an entry that is not an IP address (no ranges). */
export function normalizeAllowedIps(values: readonly string[] | null | undefined): string[] | null {
	if (!values?.length) return null;
	const out = new Set<string>();
	for (const value of values) {
		const ip = normalizeIp(value);
		if (!ip) throw new Error(`Not an IP address: ${String(value).slice(0, 60)}`);
		out.add(ip);
	}
	if (out.size > MAX_IMPORT_CREDENTIAL_IPS) throw new Error(`At most ${MAX_IMPORT_CREDENTIAL_IPS} IP addresses per credential`);
	return [...out];
}

/** The switch is read from the process: the base's runtime env is a fixed list that a plugin cannot extend. */
export const isImportApiEnabled = (env: { MAILFLARE_IMPORT_API?: string }) => /^(1|true|yes|on)$/i.test(String(env.MAILFLARE_IMPORT_API ?? process.env.MAILFLARE_IMPORT_API ?? "").trim());
