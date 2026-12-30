import { render, screen, within } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import { ThemeProvider } from '@mui/material/styles';
import { m3Theme } from '../src/theme/m3Theme';
import { AdminAccountsSection } from '../src/product-modules/inventory/AdminAccountsSection';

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
  const urls = stub((url) => url.endsWith('/configuration/admin-accounts') ? new Response(JSON.stringify(body([
    account(),
    account({ account_name: 'USR-AAAAAAAAAA', auth_source: 'REMOTE', two_factor: 'YES', password_set: 'UNKNOWN', detail: 'remote_group=GRP-MIKE-01', enabled: 'NO' }),
    account({ account_name: 'USR-BBBBBBBBBB', auth_source: 'TACACS_PLUS', two_factor: 'NO', public_key: 'YES', detail: '' }),
  ]))) : new Response(JSON.stringify(configBody())));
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
  expect(headers).toEqual(['Account', 'Role or profile', 'Authentication', 'Second factor', 'Public key', 'Password', 'Detail', 'Enabled']);
  expect(within(rows[1]).getAllByRole('cell')[7]).toHaveTextContent('UNKNOWN'); // no value served: never "enabled"
  expect(within(rows[2]).getAllByRole('cell')[7]).toHaveTextContent('NO');
  expect(screen.getByText(/never a password, hash, key or real name/)).toBeInTheDocument();
});

const configBody = (over: Record<string, unknown> = {}) => ({
  device_id: 'dev-1', collected_at: '2026-11-30T08:00:00Z', vendor: 'fortinet', read_kind: 'FULL', canonical_hash: 'synthetic-hash',
  change_state: 'first_run', withheld_line_count: 0, sanitized_text_available: true, text_readable: true, index: [], overrides: [],
  supplementary_runs: [], ...over,
});

function stubEmpty(configuration: Record<string, unknown>) {
  stub((url) => url.endsWith('/configuration/admin-accounts')
    ? new Response(JSON.stringify(body([])))
    : new Response(JSON.stringify(configuration)));
}

const UNKNOWN_NOT_COLLECTED = 'Administrator accounts UNKNOWN: no configuration has been collected for this device yet.';
const UNKNOWN_NOT_READABLE = 'Administrator accounts UNKNOWN: the stored configuration is not readable in this session.';
const UNKNOWN_NO_ROW = 'Administrator accounts UNKNOWN: the stored configuration yielded no account row this build reads for its vendor.';

it('reads UNKNOWN, not zero, when no configuration was ever collected', async () => {
  stubEmpty(configBody({ collected_at: null, read_kind: null, canonical_hash: null, change_state: null, sanitized_text_available: false, index: undefined }));
  renderSection();
  expect(await screen.findByText(UNKNOWN_NOT_COLLECTED)).toBeInTheDocument();
  expect(screen.queryByText(/No administrator account is stored/)).toBeNull();
  expect(screen.queryByRole('table')).toBeNull();
});

it('reads UNKNOWN when the stored configuration is withheld from this session', async () => {
  stubEmpty(configBody({ text_readable: false, sanitized_text_available: false }));
  renderSection();
  expect(await screen.findByText(UNKNOWN_NOT_READABLE)).toBeInTheDocument();
  expect(screen.queryByText(/No administrator account is stored/)).toBeNull();
  expect(screen.queryByRole('table')).toBeNull();
});

it('reads UNKNOWN when the collected, readable configuration yielded no account row', async () => {
  stubEmpty(configBody());
  renderSection();
  expect(await screen.findByText(UNKNOWN_NO_ROW)).toBeInTheDocument();
  expect(screen.queryByText(/No administrator account is stored/)).toBeNull();
  expect(screen.queryByRole('table')).toBeNull();
});

it('shows a refusal as its reason with a retry, not as an empty list', async () => {
  stub(() => new Response(JSON.stringify({ error: 'FORBIDDEN', code: 'ROLE_REQUIRED', reason: 'no' }), { status: 403 }));
  renderSection();
  expect(await screen.findByText(/Administrator accounts unavailable/)).toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Retry' })).toBeInTheDocument();
  expect(screen.queryByText(/No administrator account is stored/)).toBeNull();
});

const CONFIG_UNAVAILABLE = 'could not be read just now';

it('keeps the loaded account table when the configuration read fails, with an UNKNOWN configuration caption', async () => {
  stub((url) => url.endsWith('/configuration/admin-accounts')
    ? new Response(JSON.stringify(body([account()])))
    : new Response(JSON.stringify({ error: 'SERVER_ERROR' }), { status: 500 }));
  renderSection();
  const table = await screen.findByRole('table', { name: 'Administrator accounts table' });
  expect(within(table).getByText('USR-0123456789')).toBeInTheDocument();
  expect(screen.getByText(new RegExp(`Stored configuration state UNKNOWN: it ${CONFIG_UNAVAILABLE}`))).toBeInTheDocument();
  expect(screen.queryByText(/not collected|not readable/)).toBeNull();
  expect(screen.queryByText(/Administrator accounts unavailable/)).toBeNull();
});

it('reads UNKNOWN, never zero, when the account list is empty and the configuration read fails', async () => {
  stub((url) => url.endsWith('/configuration/admin-accounts')
    ? new Response(JSON.stringify(body([])))
    : new Response(JSON.stringify({ error: 'SERVER_ERROR' }), { status: 500 }));
  renderSection();
  expect(await screen.findByText(new RegExp(`Administrator accounts UNKNOWN: the stored configuration ${CONFIG_UNAVAILABLE}`))).toBeInTheDocument();
  expect(screen.getByText('UNKNOWN')).toBeInTheDocument();
  expect(screen.queryByText(/No administrator account is stored/)).toBeNull();
  expect(screen.queryByRole('table')).toBeNull();
});
