import {
  CONSENT_TTL,
  OAuthConfigError,
  YNAB_LOGIN_TTL,
  isLoopbackRedirectUri,
  nowSeconds,
  oauthConfig,
  randomId,
  redirectUriMatches,
  safeEqual,
  sha256Base64Url,
  sign,
  verify,
  type OAuthConfig,
} from "../../lib/oauth";
import {
  CONSENT_COOKIE,
  CONSENT_COOKIE_PATH,
  LOGIN_COOKIE,
  LOGIN_COOKIE_PATH,
  consentPage,
  errorPage,
  readCookie,
} from "../../lib/pages";
import { ynabAuthorizeUrl } from "../../lib/ynab-oauth";

// Authorization endpoint, in two steps. GET checks the client's request and
// shows a page naming who would receive access. POST, sent by that page, sends
// the browser to sign in with YNAB; the answer comes back to /ynab/callback.
// Any site can register as a client, so nothing reaches YNAB without the page.

export const dynamic = "force-dynamic";

/** Longest parameter we accept. Values are never cut short, since a changed state would fail the client's own check. */
const MAX_PARAM_LENGTH = 2048;
/** verify() refuses signed values longer than this, so the callback would refuse a longer state. */
const MAX_SIGNED_LENGTH = 8192;

const PARAMS = [
  "response_type",
  "client_id",
  "redirect_uri",
  "code_challenge",
  "code_challenge_method",
  "state",
  "scope",
  "resource",
] as const;
type Params = Partial<Record<(typeof PARAMS)[number], string>>;

const CLEAR_CONSENT_COOKIE = `${CONSENT_COOKIE}=; Path=${CONSENT_COOKIE_PATH}; Max-Age=0; HttpOnly; Secure; SameSite=Strict`;
const TOO_LONG = "This sign-in request is too long.";

interface Approved {
  clientId: string;
  clientName?: string;
  redirectUri: string;
  codeChallenge: string;
  state?: string;
}

type Validated = ({ ok: true } & Approved) | { ok: false; response: Response };

function configOrPage(): OAuthConfig | Response {
  try {
    return oauthConfig();
  } catch (error) {
    if (error instanceof OAuthConfigError) return errorPage("OAuth sign-in isn't set up on this server.", 503);
    throw error;
  }
}

/** Reads the authorization parameters from a query string or a form. */
function readParams(get: (name: string) => unknown): Params | Response {
  const p: Params = {};
  for (const k of PARAMS) {
    const v = get(k);
    if (typeof v !== "string") continue;
    if (v.length > MAX_PARAM_LENGTH) return errorPage(TOO_LONG);
    p[k] = v;
  }
  return p;
}

/** Sends an OAuth error back to a redirect URI that has already been checked. */
function bounce(cfg: OAuthConfig, redirectUri: string, state: string | undefined, error: string, description: string) {
  const url = new URL(redirectUri);
  url.searchParams.set("error", error);
  url.searchParams.set("error_description", description);
  if (state) url.searchParams.set("state", state);
  url.searchParams.set("iss", cfg.issuer);
  // 303 so the browser follows with GET, whichever step it came from.
  return new Response(null, { status: 303, headers: { Location: url.toString(), "Cache-Control": "no-store" } });
}

/**
 * Errors about the client or redirect URI are shown on the page (never
 * redirected), per OAuth 2.1, so a bad request can't bounce the browser to an
 * unverified URL.
 */
function validate(p: Params, cfg: OAuthConfig): Validated {
  const client = verify("client", p.client_id, cfg.signingSecret);
  if (!client || !p.client_id) return { ok: false, response: errorPage("Unknown client.") };
  const redirectUri = p.redirect_uri;
  if (!redirectUri || !client.redirect_uris.some((r) => redirectUriMatches(r, redirectUri))) {
    return { ok: false, response: errorPage("This redirect address isn't registered for this client.") };
  }
  const refuse = (error: string, description: string): Validated => ({
    ok: false,
    response: bounce(cfg, redirectUri, p.state, error, description),
  });

  if (p.response_type !== "code") return refuse("unsupported_response_type", "Only response_type=code is supported");
  if (p.code_challenge_method !== "S256" || !p.code_challenge || !/^[A-Za-z0-9_-]{43}$/.test(p.code_challenge)) {
    return refuse("invalid_request", "PKCE with S256 is required");
  }
  if (p.resource && p.resource.replace(/\/+$/, "") !== cfg.resource) {
    return refuse("invalid_target", "Unknown resource");
  }
  return {
    ok: true,
    clientId: p.client_id,
    clientName: client.client_name,
    redirectUri,
    codeChallenge: p.code_challenge,
    state: p.state,
  };
}

/** One value for the whole request, so an approval can't be reused for a different one. */
function paramsHash(p: Params): string {
  return sha256Base64Url(JSON.stringify(PARAMS.map((k) => p[k] ?? null)));
}

/** Who gets the sign-in, in words: the site's host, or an app on this computer. */
function describeDestination(redirectUri: string): string {
  const host = new URL(redirectUri).host;
  return isLoopbackRedirectUri(redirectUri) ? `an app on this computer (${host})` : host;
}

/** Step 1: show who is asking. Nothing is sent to YNAB yet. */
export function GET(req: Request) {
  const cfg = configOrPage();
  if (cfg instanceof Response) return cfg;

  const search = new URL(req.url).searchParams;
  const p = readParams((name) => search.get(name));
  if (p instanceof Response) return p;
  const v = validate(p, cfg);
  if (!v.ok) return v.response;

  const csrf = randomId();
  const cookie = sign("consent", { n: csrf, h: paramsHash(p), exp: nowSeconds() + CONSENT_TTL }, cfg.signingSecret);
  return consentPage(
    { clientName: v.clientName, destination: describeDestination(v.redirectUri), fields: { ...p, csrf } },
    {
      "Set-Cookie": `${CONSENT_COOKIE}=${cookie}; Path=${CONSENT_COOKIE_PATH}; Max-Age=${CONSENT_TTL}; HttpOnly; Secure; SameSite=Strict`,
    },
  );
}

/**
 * Whether a POST clearly came from another site. Sec-Fetch-Site is set by the
 * browser and can't be forged by a page, so it decides when present. Origin is
 * the fallback for browsers without it; "null" is not treated as foreign,
 * because a browser sends that with a same-origin form under a no-referrer
 * policy. The csrf value, not this check, is what an attacker cannot get past.
 */
function isFromAnotherSite(req: Request, cfg: OAuthConfig): boolean {
  const site = req.headers.get("sec-fetch-site");
  if (site !== null) return site !== "same-origin";
  const origin = req.headers.get("origin");
  return origin !== null && origin !== "null" && origin !== new URL(cfg.baseUrl).origin;
}

/** Step 2: the consent page's answer. */
export async function POST(req: Request) {
  const cfg = configOrPage();
  if (cfg instanceof Response) return cfg;

  // Another site's form is refused here, and again below, because it cannot
  // know the csrf value.
  if (isFromAnotherSite(req, cfg)) {
    return errorPage("This approval didn't come from this server's own page.", 403);
  }

  let form: FormData;
  try {
    form = await req.formData();
  } catch {
    return errorPage("This approval couldn't be read. Start again from the app.");
  }
  const p = readParams((name) => form.get(name));
  if (p instanceof Response) return p;
  const v = validate(p, cfg);
  if (!v.ok) return v.response;

  const consent = verify("consent", readCookie(req, CONSENT_COOKIE), cfg.signingSecret);
  const csrf = form.get("csrf");
  if (!consent || typeof csrf !== "string" || !safeEqual(consent.n, csrf) || !safeEqual(consent.h, paramsHash(p))) {
    return errorPage(
      "This approval is invalid or has expired, or it was started in another browser. Start again from the app.",
      400,
      { "Set-Cookie": CLEAR_CONSENT_COOKIE },
    );
  }

  if (form.get("decision") !== "approve") {
    const denied = bounce(cfg, v.redirectUri, v.state, "access_denied", "The request was cancelled");
    denied.headers.append("Set-Cookie", CLEAR_CONSENT_COOKIE);
    return denied;
  }
  return sendToYnab(cfg, v);
}

function sendToYnab(cfg: OAuthConfig, v: Approved): Response {
  // The state carries the client's request through YNAB; the cookie carries
  // the PKCE verifier. Both hold the same nonce, so a state only works in the
  // browser that started the sign-in.
  const nonce = randomId();
  const exp = nowSeconds() + YNAB_LOGIN_TTL;
  const verifier = randomBytesVerifier();
  const state = sign(
    "ystate",
    { n: nonce, client_id: v.clientId, redirect_uri: v.redirectUri, code_challenge: v.codeChallenge, state: v.state, exp },
    cfg.signingSecret,
  );
  if (state.length > MAX_SIGNED_LENGTH) return errorPage(TOO_LONG, 400, { "Set-Cookie": CLEAR_CONSENT_COOKIE });
  const cookie = sign("ycookie", { n: nonce, v: verifier, exp }, cfg.signingSecret);

  const headers = new Headers({
    Location: ynabAuthorizeUrl(cfg, state, sha256Base64Url(verifier)),
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
  });
  headers.append(
    "Set-Cookie",
    `${LOGIN_COOKIE}=${cookie}; Path=${LOGIN_COOKIE_PATH}; Max-Age=${YNAB_LOGIN_TTL}; HttpOnly; Secure; SameSite=Lax`,
  );
  headers.append("Set-Cookie", CLEAR_CONSENT_COOKIE);
  // 303 so the browser follows the POST with a GET.
  return new Response(null, { status: 303, headers });
}

/** 43+ characters from the PKCE alphabet. */
function randomBytesVerifier(): string {
  return randomId() + randomId() + randomId();
}
