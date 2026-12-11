// Small HTML pages for sign-in: errors and the consent page. Locked down: no
// scripts, no framing.

export const PAGE_HEADERS = {
  "Content-Type": "text/html; charset=utf-8",
  "Cache-Control": "no-store",
  "X-Frame-Options": "DENY",
  "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
  "Referrer-Policy": "no-referrer",
};

export function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c] as string,
  );
}

export function errorPage(message: string, status = 400, extraHeaders: Record<string, string> = {}) {
  return new Response(
    `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Sign-in error</title><body style="font-family:system-ui;max-width:480px;margin:3rem auto;padding:0 1rem;line-height:1.5"><h1 style="font-size:1.4rem">Can't sign in</h1><p>${escapeHtml(message)}</p></body>`,
    { status, headers: { ...PAGE_HEADERS, ...extraHeaders } },
  );
}

const PAGE_STYLE = "font-family:system-ui;max-width:480px;margin:3rem auto;padding:0 1rem;line-height:1.5";
const BUTTON_STYLE = "font:inherit;padding:.6rem 1rem;border-radius:.4rem;border:1px solid #888;cursor:pointer";

export interface ConsentPageInput {
  /** The name the client gave itself at registration. Unverified. */
  clientName?: string;
  /** Where the sign-in will be sent, already worded for the reader. */
  destination: string;
  /** Hidden form fields: the authorization request and the csrf value. */
  fields: Record<string, string>;
}

/**
 * Asks the person to approve a client before anything is sent to YNAB. Any
 * site may register as a client, so this page is what tells them who would
 * receive access to their YNAB account.
 */
export function consentPage(input: ConsentPageInput, extraHeaders: Record<string, string> = {}): Response {
  const hidden = Object.entries(input.fields)
    .map(([name, value]) => `<input type="hidden" name="${escapeHtml(name)}" value="${escapeHtml(value)}">`)
    .join("");
  const who = input.clientName
    ? `An app calling itself <strong>${escapeHtml(input.clientName)}</strong>`
    : "An app";
  return new Response(
    `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Connect to YNAB?</title><body style="${PAGE_STYLE}"><h1 style="font-size:1.4rem">Connect to your YNAB account?</h1><p>${who} is asking to use your YNAB account through this server.</p><p>If you continue and sign in with YNAB, access will be sent to:</p><p style="font-size:1.15rem;word-break:break-all"><strong>${escapeHtml(input.destination)}</strong></p><p>Only continue if you started this yourself and you recognise that address. If you got here from a link someone sent you, cancel.</p><form method="post" action="/authorize">${hidden}<button name="decision" value="approve" style="${BUTTON_STYLE};background:#1a56db;color:#fff;border-color:#1a56db">Continue to YNAB</button> <button name="decision" value="deny" style="${BUTTON_STYLE};background:#fff;color:#111">Cancel</button></form></body>`,
    // Under no-referrer a browser sends "Origin: null" with this page's own
    // form, which the approval step would refuse. same-origin keeps the real
    // Origin for that POST and still sends nothing to other sites.
    { status: 200, headers: { ...PAGE_HEADERS, "Referrer-Policy": "same-origin", ...extraHeaders } },
  );
}

export function readCookie(req: Request, name: string): string | undefined {
  const header = req.headers.get("cookie");
  if (!header) return undefined;
  for (const part of header.split(";")) {
    const i = part.indexOf("=");
    if (i > 0 && part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
  }
  return undefined;
}

/** The login cookie: holds the YNAB PKCE verifier, only sent back to the callback. */
export const LOGIN_COOKIE = "__Secure-ynab_mcp_login";
export const LOGIN_COOKIE_PATH = "/ynab/callback";

/** The consent cookie: ties an approval to the browser that saw the consent page. */
export const CONSENT_COOKIE = "__Secure-ynab_mcp_consent";
export const CONSENT_COOKIE_PATH = "/authorize";
