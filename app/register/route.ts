import {
  MAX_REDIRECT_URI_LENGTH,
  OAuthConfigError,
  isAllowedRedirectUri,
  jsonResponse,
  nowSeconds,
  oauthConfig,
  oauthError,
  sign,
} from "../../lib/oauth";

// RFC 7591 dynamic client registration. Stateless: the client_id is a signed
// record of the allowed redirect URIs. Any https or loopback callback can
// register, so /authorize shows the person who would receive access before
// anything is sent to YNAB.

const MAX_REDIRECT_URIS = 10;
/** Longest value copied into a refusal log line. */
const MAX_LOGGED_LENGTH = 200;

/** A request value cut down for the log. It is the caller's text, so never trust or print it whole. */
function forLog(value: unknown): unknown {
  if (typeof value === "string") return value.slice(0, MAX_LOGGED_LENGTH);
  if (Array.isArray(value)) return value.slice(0, MAX_REDIRECT_URIS).map(forLog);
  return value === undefined ? undefined : typeof value;
}

/** Refuses a registration and logs what was asked for, so an unsupported client can be diagnosed. */
function refuse(body: Record<string, unknown>, error: string, description: string): Response {
  // JSON.stringify escapes newlines, so the caller's text stays on one log line.
  const asked = JSON.stringify({
    redirect_uris: forLog(body.redirect_uris),
    token_endpoint_auth_method: forLog(body.token_endpoint_auth_method),
    client_name: forLog(body.client_name),
  });
  console.warn(`OAuth client registration refused (${error}): ${asked}`);
  return oauthError(error, description);
}

export async function POST(req: Request) {
  let cfg;
  try {
    cfg = oauthConfig();
  } catch (error) {
    if (error instanceof OAuthConfigError) return oauthError("temporarily_unavailable", "OAuth is not configured", 503);
    throw error;
  }

  let body: Record<string, unknown>;
  try {
    const parsed: unknown = await req.json();
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      return oauthError("invalid_client_metadata", "Body must be a JSON object");
    }
    body = parsed as Record<string, unknown>;
  } catch {
    return oauthError("invalid_client_metadata", "Body must be JSON");
  }

  const redirectUris = body.redirect_uris;
  if (
    !Array.isArray(redirectUris) ||
    redirectUris.length === 0 ||
    redirectUris.length > MAX_REDIRECT_URIS ||
    !redirectUris.every((u) => typeof u === "string" && isAllowedRedirectUri(u))
  ) {
    return refuse(
      body,
      "invalid_redirect_uri",
      `Register 1 to ${MAX_REDIRECT_URIS} redirect URIs, each https or http on localhost, at most ${MAX_REDIRECT_URI_LENGTH} characters, with no credentials or fragment`,
    );
  }

  const authMethod = body.token_endpoint_auth_method ?? "none";
  if (authMethod !== "none") {
    return refuse(body, "invalid_client_metadata", "Only public clients (token_endpoint_auth_method=none) are supported");
  }

  const clientName = typeof body.client_name === "string" ? body.client_name.slice(0, 100) : undefined;
  const issuedAt = nowSeconds();
  const clientId = sign(
    "client",
    { redirect_uris: redirectUris as string[], client_name: clientName, iat: issuedAt },
    cfg.signingSecret,
  );

  return jsonResponse(
    {
      client_id: clientId,
      client_id_issued_at: issuedAt,
      client_name: clientName,
      redirect_uris: redirectUris,
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      token_endpoint_auth_method: "none",
    },
    201,
  );
}
