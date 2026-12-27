import { useState } from 'react';
import { useAsync } from 'react-use';
import { ScreenHeading, outlineButtonClass } from '@shared/components/ui';
import { useDateFormat } from '@shared/hooks/useDateFormat';
import { formatDateTime } from '@shared/lib/dateFormat';
import { getAudit, type AuditEntry } from './adminApi';
import { ErrorNote } from './parts';

const actionLabels: Record<string, string> = {
  'admin.login': 'Signed in',
  'admin.login_failed': 'Failed sign-in',
  'admin.credentials_reset': 'Admin credentials reset',
  'account.created': 'Account created',
  'account.updated': 'Account updated',
  'token.created': 'Token created',
  'token.updated': 'Token updated',
  'token.rotated': 'Token rotated',
  'token.revoked': 'Token revoked',
  'token.ip_denied': 'Token refused: IP not allowed',
};

const alarming = new Set(['admin.login_failed', 'token.ip_denied']);

export default function AuditLog() {
  const [dateFormat] = useDateFormat();
  const [older, setOlder] = useState<AuditEntry[]>([]);
  const [cursor, setCursor] = useState(0);
  const { value, loading, error } = useAsync(() => getAudit(cursor), [cursor]);
  const entries = loading ? older : [...older, ...(value?.entries ?? [])];

  return (
    <>
      <ScreenHeading title="Audit log">
        Sign-ins, changes made here, and tokens refused because of their IP
        limits.
      </ScreenHeading>
      {error && <ErrorNote>{error.message}</ErrorNote>}
      {entries.length > 0 && (
        <ul className="m-0 flex list-none flex-col divide-y divide-base-300 rounded-xl border border-base-300 p-0">
          {entries.map(e => (
            <li
              key={e.id}
              className="flex flex-col gap-1 px-4 py-3.5 text-sm sm:px-5"
            >
              <div className="flex flex-wrap items-baseline justify-between gap-x-4">
                <span>
                  <strong
                    className={alarming.has(e.action) ? 'text-error' : ''}
                  >
                    {actionLabels[e.action] ?? e.action}
                  </strong>
                  {e.target && <span className="break-all"> {e.target}</span>}
                </span>
                <span className="font-mono text-xs text-base-content/65">
                  {formatDateTime(e.at, dateFormat)}
                </span>
              </div>
              <span className="text-[13px] text-base-content/65">
                {e.actor}
                {e.ip && ` from ${e.ip}`}
              </span>
              {e.detail && (
                <span className="text-[13px] break-words text-base-content/65">
                  {e.detail}
                </span>
              )}
            </li>
          ))}
        </ul>
      )}
      {!loading && value?.more && (
        <button
          className={`${outlineButtonClass} self-center`}
          onClick={() => {
            setOlder(entries);
            setCursor(entries[entries.length - 1].id);
          }}
        >
          Show older
        </button>
      )}
    </>
  );
}
