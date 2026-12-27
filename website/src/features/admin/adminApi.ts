// Client for the admin panel API. The panel is served by the backend itself,
// so every call is same-origin and authenticated by an HttpOnly cookie.

export interface Session {
  username: string;
  // The client address as the server sees it, for checking IP allowlists.
  client_ip: string;
}

export interface AccountInput {
  name: string;
  permissions: string[];
  disabled: boolean;
  max_expiration: number;
  max_bytes: number;
  force_one_time: boolean;
  monthly_quota: number;
}

export interface Account extends AccountInput {
  id: string;
  created_at: number;
  used_this_month: number;
  active_tokens: number;
}

export interface TokenInput {
  name: string;
  permissions: string[];
  allowed_ips: string[];
  rate_limit: number;
  expires_at: number;
}

export interface Token extends TokenInput {
  id: string;
  prefix: string;
  created_at: number;
  revoked_at: number;
  last_used_at: number;
  last_used_ip: string;
}

export interface Link {
  id: string;
  token_id: string;
  kind: 'secret' | 'file';
  status: 'active' | 'viewed' | 'expired' | 'revoked';
  created_at: number;
  expires_at: number;
}

export interface AccountDetails {
  account: Account;
  tokens: Token[];
  links: Link[];
}

export interface AuditEntry {
  id: number;
  at: number;
  actor: string;
  ip: string;
  action: string;
  target: string;
  detail: string;
}

export const PERMISSIONS = [
  { id: 'secrets:create', label: 'Create secrets' },
  { id: 'files:create', label: 'Upload files' },
  { id: 'links:list', label: 'List own links' },
  { id: 'links:read', label: 'Check link status' },
  { id: 'links:revoke', label: 'Revoke own links' },
];

export const ACCESS_PRESETS = [
  { label: 'Full access', permissions: PERMISSIONS.map(p => p.id) },
  {
    label: 'Create-only',
    permissions: ['secrets:create', 'files:create'],
  },
  { label: 'Read-only', permissions: ['links:list', 'links:read'] },
];

// Fired when the server no longer accepts the session, so the panel can
// return to the sign-in form from wherever it is.
export const SIGNED_OUT_EVENT = 'urlx-admin-signed-out';

async function call<T>(
  method: string,
  path: string,
  body?: unknown,
): Promise<T> {
  const response = await fetch(`/admin/api${path}`, {
    method,
    headers: body ? { 'Content-Type': 'application/json' } : undefined,
    body: body ? JSON.stringify(body) : undefined,
  });
  if (response.status === 204) return undefined as T;
  if (response.headers.get('Content-Type')?.startsWith('text/markdown')) {
    return (await response.text()) as T;
  }
  const data = await response.json().catch(() => null);
  if (!response.ok || data === null) {
    if (response.status === 401 && path !== '/login') {
      window.dispatchEvent(new Event(SIGNED_OUT_EVENT));
    }
    throw new Error(data?.message ?? `Request failed (${response.status})`);
  }
  return data as T;
}

export function login(username: string, password: string, code: string) {
  return call<Session>('POST', '/login', { username, password, code });
}
export function logout() {
  return call<void>('POST', '/logout');
}
export function getSession() {
  return call<Session>('GET', '/session');
}

export async function listAccounts() {
  return (await call<{ accounts: Account[] }>('GET', '/accounts')).accounts;
}
export function getAccount(id: string) {
  return call<AccountDetails>('GET', `/accounts/${id}`);
}
export function createAccount(input: AccountInput) {
  return call<{ id: string }>('POST', '/accounts', input);
}
export function updateAccount(id: string, input: AccountInput) {
  return call<void>('PUT', `/accounts/${id}`, input);
}

export function createToken(accountId: string, input: TokenInput) {
  return call<{ token: string }>(
    'POST',
    `/accounts/${accountId}/tokens`,
    input,
  );
}
export function updateToken(id: string, input: TokenInput) {
  return call<void>('PUT', `/tokens/${id}`, input);
}
export function revokeToken(id: string) {
  return call<void>('POST', `/tokens/${id}/revoke`);
}
export function rotateToken(id: string, graceHours: number) {
  return call<{ token: string }>('POST', `/tokens/${id}/rotate`, {
    grace_hours: graceHours,
  });
}

export function getAudit(before: number) {
  return call<{ entries: AuditEntry[]; more: boolean }>(
    'GET',
    `/audit?before=${before}`,
  );
}

// The API reference as Markdown, filled in with this server's settings.
export function getDocs() {
  return call<string>('GET', '/docs');
}
