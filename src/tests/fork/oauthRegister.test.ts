import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { isAllowedRedirectUri, redirectUriMatches } from '../../../lib/oauth';
import { POST as register } from '../../../app/register/route';
import { restoreEnv, saveAndClearEnv, setOAuthEnv } from './oauthTestUtils';

function registerRequest(body: unknown): Promise<Response> {
  return register(new Request('https://example.test/register', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  }));
}

describe('redirect addresses a client may register', () => {
  it.each([
    'https://claude.ai/api/mcp/auth_callback',
    'https://app.example.com/oauth/callback',
    'https://app.example.com:8443/cb?tenant=1',
    'http://localhost:53682/callback',
    'http://127.0.0.1:9000/oauth/callback',
    'http://[::1]:9000/cb',
    'http://localhost/callback',
  ])('accepts %s', (uri) => {
    expect(isAllowedRedirectUri(uri)).toBe(true);
  });

  it.each([
    ['plain http to a real host', 'http://app.example.com/callback'],
    ['a loopback lookalike host', 'http://localhost.evil.example/callback'],
    ['a javascript: address', 'javascript:alert(1)'],
    ['a data: address', 'data:text/html,hi'],
    ['a custom scheme', 'myapp://callback'],
    ['credentials in the address', 'https://user:pass@app.example.com/cb'],
    ['a fragment', 'https://app.example.com/cb#frag'],
    ['a port above 65535', 'http://localhost:70000/callback'],
    ['not an address at all', 'not a url'],
    ['an empty string', ''],
    ['an address that is too long', `https://app.example.com/${'a'.repeat(300)}`],
  ])('refuses %s', (_label, uri) => {
    expect(isAllowedRedirectUri(uri)).toBe(false);
  });

  it('matches a hosted address only exactly', () => {
    expect(redirectUriMatches('https://app.example.com/cb', 'https://app.example.com/cb')).toBe(true);
    expect(redirectUriMatches('https://app.example.com/cb', 'https://app.example.com/cb/')).toBe(false);
    expect(redirectUriMatches('https://app.example.com/cb', 'https://app.example.com:444/cb')).toBe(false);
    expect(redirectUriMatches('https://app.example.com/cb', 'https://evil.example/cb')).toBe(false);
  });

  it('matches a loopback address on any port, but not another host or path', () => {
    expect(redirectUriMatches('http://127.0.0.1:1/cb', 'http://127.0.0.1:53124/cb')).toBe(true);
    expect(redirectUriMatches('http://127.0.0.1:1/cb', 'http://localhost:53124/cb')).toBe(false);
    expect(redirectUriMatches('http://127.0.0.1:1/cb', 'http://127.0.0.1:53124/other')).toBe(false);
  });
});

describe('POST /register', () => {
  let saved: Record<string, string | undefined>;
  let warn: ReturnType<typeof vi.spyOn>;

  beforeEach(() => {
    saved = saveAndClearEnv();
    setOAuthEnv();
    warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
  });

  afterEach(() => {
    warn.mockRestore();
    restoreEnv(saved);
  });

  it('registers a client with any https callback', async () => {
    const res = await registerRequest({ redirect_uris: ['https://app.example.com/oauth/callback'], client_name: 'Budget Buddy' });
    expect(res.status).toBe(201);
    const body = await res.json();
    expect(body.client_id).toEqual(expect.any(String));
    expect(body.redirect_uris).toEqual(['https://app.example.com/oauth/callback']);
    expect(warn).not.toHaveBeenCalled();
  });

  it('refuses a callback that is neither https nor loopback, and logs what was asked for', async () => {
    const res = await registerRequest({ redirect_uris: ['myapp://callback'], client_name: 'Odd App' });
    expect(res.status).toBe(400);
    expect((await res.json()).error).toBe('invalid_redirect_uri');
    expect(warn).toHaveBeenCalledOnce();
    const line = String(warn.mock.calls[0][0]);
    expect(line).toContain('invalid_redirect_uri');
    expect(line).toContain('myapp://callback');
    expect(line).toContain('Odd App');
  });

  it('refuses a confidential client and logs the auth method it asked for', async () => {
    const res = await registerRequest({
      redirect_uris: ['https://app.example.com/cb'],
      token_endpoint_auth_method: 'client_secret_post',
    });
    expect(res.status).toBe(400);
    expect((await res.json()).error).toBe('invalid_client_metadata');
    expect(String(warn.mock.calls[0][0])).toContain('client_secret_post');
  });

  it('keeps a refusal log to one bounded line, whatever the client sends', async () => {
    const res = await registerRequest({
      redirect_uris: Array.from({ length: 50 }, (_, i) => `ftp://h${i}.example/${'x'.repeat(5000)}\nforged log line`),
      client_name: 'n'.repeat(5000),
    });
    expect(res.status).toBe(400);
    const line = String(warn.mock.calls[0][0]);
    expect(line).not.toContain('\n');
    expect(line.length).toBeLessThan(4000);
  });
});
