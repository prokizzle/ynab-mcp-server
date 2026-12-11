// Drives /authorize the way a browser does (not a test file itself).
import { createHash, randomBytes } from 'node:crypto';
import { oauthConfig, sign } from '../../../lib/oauth';
import { GET as authorize, POST as approveRoute } from '../../../app/authorize/route';

export const BASE = 'https://example.test';
export const CLAUDE_CALLBACK = 'https://claude.ai/api/mcp/auth_callback';
export const b64url = (b: Buffer) => b.toString('base64url');

export interface Pkce {
  verifier: string;
  challenge: string;
}

export function pkce(): Pkce {
  const verifier = b64url(randomBytes(32));
  return { verifier, challenge: b64url(createHash('sha256').update(verifier).digest()) };
}

export function registeredClient(redirectUris: string[] = [CLAUDE_CALLBACK], clientName?: string): string {
  return sign('client', { redirect_uris: redirectUris, client_name: clientName, iat: 0 }, oauthConfig().signingSecret);
}

export interface AuthorizeOptions {
  pkce?: Pkce;
  state?: string;
  redirectUri?: string;
}

export function authorizeParams(clientId: string, options: AuthorizeOptions = {}): URLSearchParams {
  return new URLSearchParams({
    response_type: 'code',
    client_id: clientId,
    redirect_uri: options.redirectUri ?? CLAUDE_CALLBACK,
    code_challenge: (options.pkce ?? pkce()).challenge,
    code_challenge_method: 'S256',
    state: options.state ?? 'claude-state',
  });
}

export interface ConsentStep {
  res: Response;
  html: string;
  /** The consent cookie as the browser would send it back: `name=value`. */
  cookie: string;
  setCookie: string;
  /** Every hidden field of the approval form, including the csrf value. */
  fields: URLSearchParams;
}

/** GET /authorize: the page that asks the person to approve the client. */
export async function openConsent(params: URLSearchParams): Promise<ConsentStep> {
  const res = authorize(new Request(`${BASE}/authorize?${params}`));
  const html = await res.clone().text();
  const fields = new URLSearchParams();
  for (const m of html.matchAll(/<input type="hidden" name="([^"]+)" value="([^"]*)">/g)) {
    fields.set(m[1], unescapeHtml(m[2]));
  }
  const setCookie = res.headers.get('set-cookie') ?? '';
  return { res, html, cookie: setCookie.split(';')[0], setCookie, fields };
}

function unescapeHtml(value: string): string {
  return value
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&amp;/g, '&');
}

export interface SubmitOptions {
  cookie?: string;
  origin?: string | null;
  /** The browser's Sec-Fetch-Site header; left out unless given. */
  fetchSite?: string;
  decision?: string;
}

/** POST /authorize: what pressing a button on the consent page sends. */
export function submitConsent(fields: URLSearchParams, options: SubmitOptions = {}): Promise<Response> {
  const body = new URLSearchParams(fields);
  body.set('decision', options.decision ?? 'approve');
  const headers: Record<string, string> = { 'content-type': 'application/x-www-form-urlencoded' };
  if (options.cookie) headers.cookie = options.cookie;
  if (options.origin !== null) headers.origin = options.origin ?? BASE;
  if (options.fetchSite) headers['sec-fetch-site'] = options.fetchSite;
  return approveRoute(new Request(`${BASE}/authorize`, { method: 'POST', headers, body: body.toString() }));
}

/** The `name=value` of one cookie among a response's Set-Cookie headers. */
export function cookieFrom(res: Response, name: string): { pair: string; attributes: string } {
  const header = res.headers.getSetCookie().find((c) => c.startsWith(`${name}=`)) ?? '';
  return { pair: header.split(';')[0], attributes: header };
}

export const LOGIN_COOKIE_NAME = '__Secure-ynab_mcp_login';

/**
 * Opens the consent page, approves it, and returns what the browser would
 * carry to the YNAB callback. If the consent page is refused, `res` is that
 * refusal and nothing was approved.
 */
export async function startSignIn(clientId: string, claudePkce = pkce(), state = 'claude-state') {
  const consent = await openConsent(authorizeParams(clientId, { pkce: claudePkce, state }));
  const res = consent.res.status === 200 ? await submitConsent(consent.fields, { cookie: consent.cookie }) : consent.res;
  const location = new URL(res.headers.get('location') ?? 'about:blank');
  const login = cookieFrom(res, LOGIN_COOKIE_NAME);
  return {
    res,
    location,
    setCookie: login.attributes,
    cookie: login.pair,
    ynabState: location.searchParams.get('state') ?? '',
    claudePkce,
  };
}
