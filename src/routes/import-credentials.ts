import { NextResponse } from "next/server";
import { z } from "zod";
import { requireSessionUser } from "@/lib/api/auth";
import { isPrimaryAdmin } from "@/lib/auth/admin";
import { hasValidSessionMutationOrigin } from "@/lib/auth/origin";
import { getEnv } from "@/lib/cloudflare";
import { getSessionTokenFromRequestHeaders } from "@/lib/auth/session";
import { consumeStepUpGrant } from "@/lib/auth/webauthn/grants";
import { authError } from "@/lib/http/auth-error";
import { readJsonBody } from "@/lib/http/request";
import { issueImportCredential, listImportAudit, listImportCredentials, revokeImportCredential } from "../import-api/credentials";
import { DEFAULT_IMPORT_CREDENTIAL_HOURS, IMPORT_SCOPES, isImportApiEnabled, MAX_IMPORT_CREDENTIAL_HOURS, MAX_IMPORT_CREDENTIAL_IPS, normalizeAllowedIps } from "../import-api/scopes";
import { createAuditLog } from "@/lib/mailboxes/audit";

/**
 * Fork (docs/import-api.md): the primary admin issues, lists and revokes the credentials of the operator import API.
 * The secret is shown once, in the POST answer. `GET ?audit=<id>` lists that credential's audit trail.
 *
 * A credential with the `accounts` scope creates accounts and pre-binds them to provider identities (rc2 P6), so issuing
 * one needs a step-up of the primary admin (`stepUpToken` for `admin.import_credential`, rc2 F1), like the other
 * sensitive admin actions. The grant is spent only once the request is otherwise valid.
 */

const NO_STORE = { "Cache-Control": "no-store" };
const issueSchema = z.object({
	name: z.string().trim().min(1).max(100),
	scopes: z.array(z.enum(IMPORT_SCOPES)).min(1),
	hours: z.number().int().min(1).max(MAX_IMPORT_CREDENTIAL_HOURS).default(DEFAULT_IMPORT_CREDENTIAL_HOURS),
	allowedIps: z.array(z.string().trim().min(2).max(64)).max(MAX_IMPORT_CREDENTIAL_IPS).optional(),
	ratePerMinute: z.number().int().min(60).max(6000).optional(),
	stepUpToken: z.string().min(8).max(200).optional(),
});
const revokeSchema = z.object({ id: z.string().min(1).max(191) });

async function primaryAdmin(request: Request) {
	const env = getEnv();
	const auth = await requireSessionUser(env, request);
	if (auth.error) return { env, error: auth.error } as const;
	if (!isPrimaryAdmin(auth.user)) return { env, error: NextResponse.json({ error: "Forbidden" }, { status: 403 }) } as const;
	return { env, user: auth.user, error: null } as const;
}

export async function GET(request: Request) {
	const { env, error } = await primaryAdmin(request);
	if (error) return error;
	const auditFor = new URL(request.url).searchParams.get("audit");
	if (auditFor) return NextResponse.json({ audit: await listImportAudit(env, auditFor) }, { headers: NO_STORE });
	return NextResponse.json({ enabled: isImportApiEnabled(env as unknown as { MAILFLARE_IMPORT_API?: string }), credentials: await listImportCredentials(env) }, { headers: NO_STORE });
}

export async function POST(request: Request) {
	const { env, user, error } = await primaryAdmin(request);
	if (error) return error;
	if (!hasValidSessionMutationOrigin(request)) return NextResponse.json({ error: "Forbidden" }, { status: 403 });
	const parsed = issueSchema.safeParse(await readJsonBody(request, 16_384).catch(() => null));
	if (!parsed.success) return NextResponse.json({ error: "Invalid credential request" }, { status: 400 });
	try {
		normalizeAllowedIps(parsed.data.allowedIps);
	} catch (ipError) {
		return NextResponse.json({ error: ipError instanceof Error ? ipError.message : "Invalid credential request" }, { status: 400 });
	}
	const { stepUpToken, ...input } = parsed.data;
	if (input.scopes.includes("accounts")) {
		const sessionToken = getSessionTokenFromRequestHeaders(request);
		if (!stepUpToken || !sessionToken || !(await consumeStepUpGrant(env, { token: stepUpToken, userId: user.id, sessionToken, action: "admin.import_credential" }))) {
			return authError("verification_failed", 401);
		}
	}
	const issued = await issueImportCredential(env, { ...input, createdByUserId: user.id });
	await createAuditLog(env, { actorUserId: user.id, action: "import.credential_issued", metadata: { credentialId: issued.credential.id, scopes: issued.credential.scopes, expiresAt: issued.credential.expiresAt, allowedIps: issued.credential.allowedIps } });
	return NextResponse.json(issued, { status: 201, headers: NO_STORE });
}

export async function DELETE(request: Request) {
	const { env, user, error } = await primaryAdmin(request);
	if (error) return error;
	if (!hasValidSessionMutationOrigin(request)) return NextResponse.json({ error: "Forbidden" }, { status: 403 });
	const parsed = revokeSchema.safeParse({ id: new URL(request.url).searchParams.get("id") });
	if (!parsed.success) return NextResponse.json({ error: "id is required" }, { status: 400 });
	const revoked = await revokeImportCredential(env, parsed.data.id);
	if (revoked) await createAuditLog(env, { actorUserId: user.id, action: "import.credential_revoked", metadata: { credentialId: parsed.data.id } });
	return NextResponse.json({ revoked }, { headers: NO_STORE });
}
