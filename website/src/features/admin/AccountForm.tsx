import { useState } from 'react';
import { PERMISSIONS, type Account, type AccountInput } from './adminApi';
import { Dialog, DialogForm, Field, PermissionPicker } from './parts';

const lifetimes = [
  [0, 'Server default'],
  [3600, '1 hour'],
  [86400, '1 day'],
  [604800, '1 week'],
  [2592000, '30 days'],
  [7776000, '90 days'],
] as const;

export default function AccountForm({
  account,
  onSave,
  onClose,
}: {
  account?: Account;
  onSave: (input: AccountInput) => Promise<void>;
  onClose: () => void;
}) {
  const [name, setName] = useState(account?.name ?? '');
  const [permissions, setPermissions] = useState(
    account?.permissions ?? PERMISSIONS.map(p => p.id),
  );
  const [quota, setQuota] = useState(String(account?.monthly_quota || ''));
  const [maxKb, setMaxKb] = useState(
    account?.max_bytes ? String(account.max_bytes / 1024) : '',
  );
  const [maxExpiration, setMaxExpiration] = useState(
    account?.max_expiration ?? 0,
  );
  const [forceOneTime, setForceOneTime] = useState(
    account?.force_one_time ?? false,
  );
  const customLifetime = !lifetimes.some(([s]) => s === maxExpiration);

  return (
    <Dialog
      title={account ? 'Edit account' : 'New API account'}
      onClose={onClose}
    >
      <DialogForm
        submitLabel={account ? 'Save changes' : 'Create account'}
        onCancel={onClose}
        onSubmit={() =>
          onSave({
            name,
            permissions,
            disabled: account?.disabled ?? false,
            max_expiration: maxExpiration,
            max_bytes: Math.round(Number(maxKb) * 1024),
            force_one_time: forceOneTime,
            monthly_quota: Number(quota),
          })
        }
      >
        <Field label="Account name">
          {props => (
            <input
              {...props}
              required
              maxLength={64}
              value={name}
              onChange={e => setName(e.target.value)}
              placeholder="e.g. Billing system"
            />
          )}
        </Field>
        <PermissionPicker
          value={permissions}
          available={PERMISSIONS.map(p => p.id)}
          onChange={setPermissions}
        />
        <p className="m-0 -mt-2 text-xs text-base-content/65">
          The most any token of this account can do. Removing access here
          affects existing tokens immediately.
        </p>
        <div className="grid gap-5 sm:grid-cols-2">
          <Field label="Links per month" hint="Empty for unlimited">
            {props => (
              <input
                {...props}
                type="number"
                min={0}
                step={1}
                value={quota}
                onChange={e => setQuota(e.target.value)}
              />
            )}
          </Field>
          <Field label="Max size (KB)" hint="Empty for server default">
            {props => (
              <input
                {...props}
                type="number"
                min={0}
                step="any"
                value={maxKb}
                onChange={e => setMaxKb(e.target.value)}
              />
            )}
          </Field>
        </div>
        <Field
          label="Longest link lifetime"
          hint="The server's own expiration rules still apply."
        >
          {props => (
            <select
              {...props}
              value={maxExpiration}
              onChange={e => setMaxExpiration(Number(e.target.value))}
            >
              {customLifetime && (
                <option value={maxExpiration}>{maxExpiration} seconds</option>
              )}
              {lifetimes.map(([seconds, label]) => (
                <option key={seconds} value={seconds}>
                  {label}
                </option>
              ))}
            </select>
          )}
        </Field>
        <label className="flex cursor-pointer items-center justify-between gap-4 text-sm font-semibold">
          Only allow one-time links
          <input
            type="checkbox"
            role="switch"
            className="lv-switch"
            checked={forceOneTime}
            onChange={e => setForceOneTime(e.target.checked)}
          />
        </label>
      </DialogForm>
    </Dialog>
  );
}
