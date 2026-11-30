import { render, screen, within } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import { ThemeProvider } from '@mui/material/styles';
import { m3Theme } from '../src/theme/m3Theme';
import { AdminAccountsSection } from '../src/screens/AdminAccountsSection';

afterEach(() => vi.unstubAllGlobals());

const body = (accounts: unknown[]) => ({
  device_id: 'dev-1', hostname: 'FW-TANGO-04', vendor: 'fortinet', device_kind: 'Firewall',
  collected_at: accounts.length ? '2026-11-30T08:00:00Z' : null, accounts,
});
const account = (over: Record<string, unknown> = {}) => ({
  account_name: 'USR-0123456789', role: 'super_admin', auth_source: 'LOCAL', two_factor: 'UNKNOWN', public_key: 'UNKNOWN',
  password_set: 'YES', detail: 'trusthosts=2', source: 'FORTIOS_SYSTEM_ADMIN', collected_at: '2026-11-30T08:00:00Z', ...over,
});

function stub(reply: (url: string) => Response) {
  const urls: string[] = [];
  vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => {
    const url = String(input);
    urls.push(url);
    if (url === '/session/status') return new Response(JSON.stringify({ csrf_token: 'synthetic-token' }));
    return reply(url);
  }));
  return urls;
}

const renderSection = () => render(<ThemeProvider theme={m3Theme}><AdminAccountsSection deviceId="dev-1" /></ThemeProvider>);

it('lists the stored accounts with their flags, UNKNOWN stays UNKNOWN and no secret column exists', async () => {
  const urls = stub(() => new Response(JSON.stringify(body([
    account(),
    account({ account_name: 'USR-AAAAAAAAAA', auth_source: 'REMOTE', two_factor: 'YES', password_set: 'UNKNOWN', detail: 'remote_group=GRP-MIKE-01' }),
    account({ account_name: 'USR-BBBBBBBBBB', auth_source: 'TACACS_PLUS', two_factor: 'NO', public_key: 'YES', detail: '' }),
  ]))));
  renderSection();
  const table = await screen.findByRole('table', { name: 'Administrator accounts table' });
  expect(urls).toContain('/devices/dev-1/configuration/admin-accounts');
  const rows = within(table).getAllByRole('row');
  expect(rows).toHaveLength(4);
  expect(within(rows[1]).getByText('USR-0123456789')).toBeInTheDocument();
  expect(within(rows[1]).getAllByText('UNKNOWN').length).toBeGreaterThanOrEqual(2); // second factor and public key: not stated
  expect(within(rows[2]).getByText('Remote')).toBeInTheDocument();
  expect(within(rows[3]).getByText('TACACS+')).toBeInTheDocument();
  expect(within(rows[3]).getByText('NO')).toBeInTheDocument();
  const headers = within(table).getAllByRole('columnheader').map((h) => h.textContent);
  expect(headers).toEqual(['Account', 'Role or profile', 'Authentication', 'Second factor', 'Public key', 'Password', 'Detail']);
  expect(screen.getByText(/never a password, hash, key or real name/)).toBeInTheDocument();
});

it('says plainly that nothing is stored yet, without calling it zero accounts', async () => {
  stub(() => new Response(JSON.stringify(body([]))));
  renderSection();
  expect(await screen.findByText(/No administrator account is stored for this device yet/)).toBeInTheDocument();
  expect(screen.queryByRole('table')).toBeNull();
});

it('shows a refusal as its reason with a retry, not as an empty list', async () => {
  stub(() => new Response(JSON.stringify({ error: 'FORBIDDEN', code: 'ROLE_REQUIRED', reason: 'no' }), { status: 403 }));
  renderSection();
  expect(await screen.findByText(/Administrator accounts unavailable/)).toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Retry' })).toBeInTheDocument();
  expect(screen.queryByText(/No administrator account is stored/)).toBeNull();
});
