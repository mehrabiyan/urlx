import { useState } from 'react';
import type { Account, Token, TokenInput } from './adminApi';
import { Dialog, DialogForm, Field, PermissionPicker } from './parts';

const DEFAULT_LIFETIME_DAYS = 90;

// Local calendar date (YYYY-MM-DD) as used by <input type="date">.
function toDateInput(date: Date): string {
  function pad(n: number) {
    return String(n).padStart(2, '0');
  }
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`;
}

function daysFromNow(days: number): string {
  const date = new Date();
  date.setDate(date.getDate() + days);
  return toDateInput(date);
}

export default function TokenForm({
  account,
  token,
  clientIp,
  onSave,
  onClose,
}: {
  account: Account;
  token?: Token;
  clientIp: string;
  onSave: (input: TokenInput) => Promise<void>;
  onClose: () => void;
}) {
  const originalDate = token?.expires_at
    ? toDateInput(new Date(token.expires_at * 1000))
    : '';
  const [name, setName] = useState(token?.name ?? '');
  const [permissions, setPermissions] = useState(
    (token?.permissions ?? account.permissions).filter(p =>
      account.permissions.includes(p),
    ),
  );
  const [ips, setIps] = useState(token?.allowed_ips.join('\n') ?? '');
  const [rate, setRate] = useState(
    token ? String(token.rate_limit || '') : '60',
  );
  const [never, setNever] = useState(token ? token.expires_at === 0 : false);
  const [date, setDate] = useState(
    () => originalDate || daysFromNow(DEFAULT_LIFETIME_DAYS),
  );
  const [minDate] = useState(() => daysFromNow(0));

  function expiresAt(): number {
    if (never) return 0;
    // Saving other fields must not move an expiry nobody touched.
    if (token && date === originalDate) return token.expires_at;
    return Math.floor(new Date(`${date}T23:59:59`).getTime() / 1000);
  }

  return (
    <Dialog title={token ? 'Edit token' : 'New token'} onClose={onClose}>
      <DialogForm
        submitLabel={token ? 'Save changes' : 'Create token'}
        onCancel={onClose}
        onSubmit={() =>
          onSave({
            name,
            permissions,
            allowed_ips: ips.split(/[\s,]+/).filter(Boolean),
            rate_limit: Number(rate),
            expires_at: expiresAt(),
          })
        }
      >
        <Field label="Token name">
          {props => (
            <input
              {...props}
              required
              maxLength={64}
              value={name}
              onChange={e => setName(e.target.value)}
              placeholder="e.g. Production server"
            />
          )}
        </Field>
        <PermissionPicker
          value={permissions}
          available={account.permissions}
          onChange={setPermissions}
        />
        <Field
          label="Allowed IP addresses"
          hint={
            <>
              One address or CIDR block per line.{' '}
              {ips.trim() === '' && (
                <strong>Empty: this token works from any address. </strong>
              )}
              The server sees you as{' '}
              <code className="font-mono">{clientIp}</code>.
            </>
          }
        >
          {props => (
            <textarea
              {...props}
              rows={3}
              spellCheck={false}
              className={`${props.className} h-auto py-2.5 font-mono`}
              value={ips}
              onChange={e => setIps(e.target.value)}
              placeholder={'203.0.113.10\n198.51.100.0/24'}
            />
          )}
        </Field>
        <div className="grid gap-5 sm:grid-cols-2">
          <Field label="Requests per minute" hint="Empty for unlimited">
            {props => (
              <input
                {...props}
                type="number"
                min={0}
                step={1}
                value={rate}
                onChange={e => setRate(e.target.value)}
              />
            )}
          </Field>
          <Field label="Expires at end of">
            {props => (
              <input
                {...props}
                type="date"
                required={!never}
                disabled={never}
                min={minDate}
                className={`${props.className} disabled:opacity-40`}
                value={date}
                onChange={e => setDate(e.target.value)}
              />
            )}
          </Field>
        </div>
        <label className="flex cursor-pointer items-center justify-between gap-4 text-sm font-semibold">
          Never expires
          <input
            type="checkbox"
            role="switch"
            className="lv-switch"
            checked={never}
            onChange={e => setNever(e.target.checked)}
          />
        </label>
      </DialogForm>
    </Dialog>
  );
}
