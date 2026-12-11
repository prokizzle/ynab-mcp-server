import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { restoreEnv, saveAndClearEnv, setOAuthEnv } from './oauthTestUtils';
import {
  BASE,
  LOGIN_COOKIE_NAME,
  authorizeParams,
  cookieFrom,
  openConsent,
  registeredClient,
  submitConsent,
} from './signInFlow';

const OTHER_APP_CALLBACK = 'https://app.example.com/oauth/callback';
const ATTACKER_CALLBACK = 'https://evil.example/steal';
const CONSENT_COOKIE_NAME = '__Secure-ynab_mcp_consent';

describe('consent page on /authorize', () => {
  let saved: Record<string, string | undefined>;

  beforeEach(() => {
    saved = saveAndClearEnv();
    setOAuthEnv();
  });

  afterEach(() => restoreEnv(saved));

  it('GET never sends the browser to YNAB: it shows a page and sets only the consent cookie', async () => {
    const consent = await openConsent(authorizeParams(registeredClient()));
    expect(consent.res.status).toBe(200);
    expect(consent.res.headers.get('location')).toBeNull();
    expect(consent.res.headers.get('x-frame-options')).toBe('DENY');
    // no-referrer would make the browser send "Origin: null" with the form.
    expect(consent.res.headers.get('referrer-policy')).toBe('same-origin');
    expect(consent.setCookie).toMatch(new RegExp(`^${CONSENT_COOKIE_NAME}=`));
    expect(consent.setCookie).toMatch(/HttpOnly/);
    expect(consent.setCookie).toMatch(/Secure/);
    expect(consent.setCookie).toMatch(/SameSite=Strict/);
    expect(consent.setCookie).toMatch(/Path=\/authorize/);
    expect(consent.fields.get('csrf') ?? '').not.toBe('');
  });

  it('names the site that will receive access, and the name the client gave itself', async () => {
    const clientId = registeredClient([OTHER_APP_CALLBACK], 'Budget Buddy');
    const consent = await openConsent(authorizeParams(clientId, { redirectUri: OTHER_APP_CALLBACK }));
    expect(consent.html).toContain('app.example.com');
    expect(consent.html).toContain('Budget Buddy');
  });

  it('describes a loopback callback as an app on this computer', async () => {
    const callback = 'http://127.0.0.1:53124/oauth/callback';
    const consent = await openConsent(authorizeParams(registeredClient([callback]), { redirectUri: callback }));
    expect(consent.res.status).toBe(200);
    expect(consent.html).toContain('this computer');
    expect(consent.html).toContain('127.0.0.1:53124');
  });

  it('escapes a hostile client name instead of rendering it', async () => {
    const clientId = registeredClient([ATTACKER_CALLBACK], '<script>alert(1)</script>');
    const consent = await openConsent(authorizeParams(clientId, { redirectUri: ATTACKER_CALLBACK }));
    expect(consent.html).not.toContain('<script>');
    expect(consent.html).toContain('&lt;script&gt;');
  });

  it('approving sends the browser to YNAB and clears the consent cookie', async () => {
    const consent = await openConsent(authorizeParams(registeredClient()));
    const res = await submitConsent(consent.fields, { cookie: consent.cookie });
    expect(res.status).toBe(303);
    expect(new URL(res.headers.get('location') ?? '').origin).toBe('https://app.ynab.com');
    expect(cookieFrom(res, LOGIN_COOKIE_NAME).pair).not.toBe('');
    expect(cookieFrom(res, CONSENT_COOKIE_NAME).attributes).toMatch(/Max-Age=0/);
  });

  it('cancelling returns access_denied to the client, with its state, and never reaches YNAB', async () => {
    const consent = await openConsent(authorizeParams(registeredClient(), { state: 'their-state' }));
    const res = await submitConsent(consent.fields, { cookie: consent.cookie, decision: 'deny' });
    const back = new URL(res.headers.get('location') ?? '');
    expect(back.origin).toBe('https://claude.ai');
    expect(back.searchParams.get('error')).toBe('access_denied');
    expect(back.searchParams.get('state')).toBe('their-state');
    expect(cookieFrom(res, LOGIN_COOKIE_NAME).pair).toBe('');
  });

  it('refuses an approval with no consent cookie (a form posted from another site)', async () => {
    const consent = await openConsent(authorizeParams(registeredClient()));
    const res = await submitConsent(consent.fields);
    expect(res.status).toBe(400);
    expect(res.headers.get('location')).toBeNull();
  });

  it('refuses an approval whose csrf value belongs to a different page load', async () => {
    const mine = await openConsent(authorizeParams(registeredClient()));
    const theirs = await openConsent(authorizeParams(registeredClient()));
    const res = await submitConsent(theirs.fields, { cookie: mine.cookie });
    expect(res.status).toBe(400);
    expect(res.headers.get('location')).toBeNull();
  });

  it('refuses an approval reused for a different redirect address', async () => {
    const clientId = registeredClient([OTHER_APP_CALLBACK, ATTACKER_CALLBACK]);
    const consent = await openConsent(authorizeParams(clientId, { redirectUri: OTHER_APP_CALLBACK }));
    const swapped = new URLSearchParams(consent.fields);
    swapped.set('redirect_uri', ATTACKER_CALLBACK);
    const res = await submitConsent(swapped, { cookie: consent.cookie });
    expect(res.status).toBe(400);
    expect(res.headers.get('location')).toBeNull();
  });

  it('refuses an approval posted from another origin', async () => {
    const consent = await openConsent(authorizeParams(registeredClient()));
    const res = await submitConsent(consent.fields, { cookie: consent.cookie, origin: 'https://evil.example' });
    expect(res.status).toBe(403);
    expect(res.headers.get('location')).toBeNull();
  });

  it('accepts "Origin: null" and no Origin at all, which a browser can send with the page\'s own form', async () => {
    const opaque = await openConsent(authorizeParams(registeredClient()));
    expect((await submitConsent(opaque.fields, { cookie: opaque.cookie, origin: 'null' })).status).toBe(303);

    const none = await openConsent(authorizeParams(registeredClient()));
    expect((await submitConsent(none.fields, { cookie: none.cookie, origin: null })).status).toBe(303);
  });

  it('lets Sec-Fetch-Site decide when the browser sends it', async () => {
    const same = await openConsent(authorizeParams(registeredClient()));
    const ok = await submitConsent(same.fields, { cookie: same.cookie, origin: 'null', fetchSite: 'same-origin' });
    expect(ok.status).toBe(303);

    for (const fetchSite of ['cross-site', 'same-site', 'none']) {
      const consent = await openConsent(authorizeParams(registeredClient()));
      const res = await submitConsent(consent.fields, { cookie: consent.cookie, fetchSite });
      expect(res.status).toBe(403);
      expect(res.headers.get('location')).toBeNull();
    }
  });

  it('refuses a redirect address the client did not register, on the page, at both steps', async () => {
    const params = authorizeParams(registeredClient(), { redirectUri: ATTACKER_CALLBACK });
    const consent = await openConsent(params);
    expect(consent.res.status).toBe(400);
    expect(consent.res.headers.get('location')).toBeNull();

    const approved = await openConsent(authorizeParams(registeredClient()));
    const swapped = new URLSearchParams(approved.fields);
    swapped.set('redirect_uri', ATTACKER_CALLBACK);
    const res = await submitConsent(swapped, { cookie: approved.cookie });
    expect(res.status).toBe(400);
    expect(res.headers.get('location')).toBeNull();
    expect(BASE).toBe('https://example.test');
  });
});
