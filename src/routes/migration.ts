import { getEnv } from "@/lib/cloudflare";
import { handleImportApiRequest } from "../import-api/handler";

/** Fork (docs/import-api.md): the operator import API. All logic is in `handleImportApiRequest`. */
async function handle(request: Request, { params }: { params: Promise<{ op: string[] }> }) {
	const { op } = await params;
	return handleImportApiRequest(getEnv(), request, op ?? []);
}

export const GET = handle;
export const POST = handle;
export const PUT = handle;
