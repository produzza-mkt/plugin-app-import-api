import { authenticateImportRequest, recordImportAudit } from "./credentials";
import { fail, ImportRequestError, json, type ImportContext } from "./context";
import { directory, ensureAccount, ensureAlias, ensureDomain, ensureSharedMailbox, grantMailboxAccess } from "./ops-accounts";
import { putContact, putEvent } from "./ops-dav";
import { ensureDriveFolder, linkDriveItem, shareDriveItem, uploadDriveFile } from "./ops-drive";
import { ensureFolder, importMessage, trashImportedMessage, updateMessageState } from "./ops-mail";
import { reconcile } from "./ops-reconcile";
import { accountForwarding, createFilter, mailboxSettings } from "./ops-settings";
import { isImportApiEnabled, type ImportScope } from "./scopes";

/**
 * Fork (docs/import-api.md): the operator import API under `/api/migration/v1/`. Framework-free, like the JMAP handler.
 * Off unless the install (or tenant) sets MAILFLARE_IMPORT_API=1: then every path answers 404, as if it did not exist.
 * Each call needs an import credential with the operation's scope, and is written to `import_audit` with its outcome.
 */

type Operation = { method: string; scope: ImportScope | null; run: (ctx: ImportContext) => Promise<Response> };

const OPERATIONS: Record<string, Operation> = {
	whoami: { method: "GET", scope: null, run: async (ctx) => json({ credentialId: ctx.auth.credential.id, name: ctx.auth.credential.name, scopes: ctx.auth.scopes, expiresAt: ctx.auth.credential.expiresAt.toISOString(), ratePerMinute: ctx.auth.credential.ratePerMinute }) },
	directory: { method: "GET", scope: "accounts", run: directory },
	domains: { method: "POST", scope: "accounts", run: ensureDomain },
	accounts: { method: "POST", scope: "accounts", run: ensureAccount },
	aliases: { method: "POST", scope: "accounts", run: ensureAlias },
	"shared-mailboxes": { method: "POST", scope: "accounts", run: ensureSharedMailbox },
	"mailbox-access": { method: "POST", scope: "sharing", run: grantMailboxAccess },
	folders: { method: "POST", scope: "mail", run: ensureFolder },
	messages: { method: "POST", scope: "mail", run: importMessage },
	"messages/state": { method: "POST", scope: "mail", run: updateMessageState },
	"messages/delete": { method: "POST", scope: "mail", run: trashImportedMessage },
	"mailbox-settings": { method: "POST", scope: "settings", run: mailboxSettings },
	forwarding: { method: "POST", scope: "settings", run: accountForwarding },
	filters: { method: "POST", scope: "settings", run: createFilter },
	calendar: { method: "PUT", scope: "calendar", run: putEvent },
	contacts: { method: "PUT", scope: "contacts", run: putContact },
	"drive/folders": { method: "POST", scope: "drive", run: ensureDriveFolder },
	"drive/files": { method: "PUT", scope: "drive", run: uploadDriveFile },
	"drive/shares": { method: "POST", scope: "sharing", run: shareDriveItem },
	"drive/link": { method: "POST", scope: "sharing", run: linkDriveItem },
	reconcile: { method: "GET", scope: "reconcile", run: reconcile },
};

export const IMPORT_API_OPERATIONS = Object.fromEntries(Object.entries(OPERATIONS).map(([path, op]) => [path, { method: op.method, scope: op.scope }]));

export async function handleImportApiRequest(env: CloudflareEnv, request: Request, segments: string[]): Promise<Response> {
	if (!isImportApiEnabled(env as unknown as { MAILFLARE_IMPORT_API?: string })) return new Response("Not found", { status: 404 });
	const path = segments.join("/");
	const operation = OPERATIONS[path];
	if (!operation) return fail(404, "Unknown import operation");
	const auth = await authenticateImportRequest(env, request);
	if ("error" in auth) {
		if (auth.credentialId) await recordImportAudit(env, { credentialId: auth.credentialId, action: path, outcome: `refused_${auth.status}` });
		return json({ error: auth.error }, auth.status);
	}
	if (request.method !== operation.method) return fail(405, `Use ${operation.method}`);
	if (operation.scope && !auth.scopes.includes(operation.scope)) {
		await recordImportAudit(env, { credentialId: auth.credential.id, action: path, outcome: "refused_scope", ip: auth.ip });
		return fail(403, `This credential lacks the ${operation.scope} scope`);
	}
	const ctx: ImportContext = { env, request, url: new URL(request.url), auth, audit: {} };
	let response: Response;
	try {
		response = await operation.run(ctx);
	} catch (error) {
		if (error instanceof ImportRequestError) response = fail(error.status, error.message);
		else {
			console.error("Import API operation failed", path, error instanceof Error ? error.message : error);
			response = fail(500, "Import operation failed");
		}
	}
	// Reads of the directory and counts are audited too; only `whoami` is not, so a health check does not fill the log.
	if (path !== "whoami") {
		await recordImportAudit(env, {
			credentialId: auth.credential.id,
			action: `${operation.method} ${path}`,
			outcome: String(response.status),
			targetUserId: ctx.audit.targetUserId ?? null,
			items: ctx.audit.items ?? 0,
			bytes: ctx.audit.bytes ?? 0,
			ip: auth.ip,
		});
	}
	return response;
}
