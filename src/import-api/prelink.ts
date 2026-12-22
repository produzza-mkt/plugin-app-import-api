import { fail } from "./context";

/**
 * Pre-binding an account to its single sign-on identity (`oidcSubject`). The base's OIDC has no way to bind an identity
 * before the first sign-in, so the field is refused instead of ignored: an account that could never sign in must not be
 * created in silence.
 */
export function refuseOidcSubject(body: Record<string, unknown>): Response | null {
	return body.oidcSubject === undefined ? null : fail(422, "An account cannot be pre-bound to a provider identity in this version", "oidc_not_configured");
}
