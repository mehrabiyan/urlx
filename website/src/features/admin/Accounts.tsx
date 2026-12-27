import { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { useAsync } from 'react-use';
import { ArrowRightIcon, PlusIcon } from '@shared/components/icons';
import { ScreenHeading, primaryButtonClass } from '@shared/components/ui';
import { createAccount, listAccounts } from './adminApi';
import AccountForm from './AccountForm';
import { ErrorNote, Pill } from './parts';

export default function Accounts() {
  const navigate = useNavigate();
  const { value: accounts, error } = useAsync(listAccounts, []);
  const [creating, setCreating] = useState(false);

  return (
    <>
      <div className="flex flex-wrap items-start justify-between gap-4">
        <ScreenHeading title="API accounts">
          Each account is isolated: its tokens only ever see links that account
          created.
        </ScreenHeading>
        <button
          className={`${primaryButtonClass} !h-11`}
          onClick={() => setCreating(true)}
        >
          <PlusIcon className="size-4" />
          New account
        </button>
      </div>
      {error && <ErrorNote>{error.message}</ErrorNote>}
      {accounts?.length === 0 && (
        <p className="m-0 rounded-xl bg-base-200 px-5 py-8 text-center text-sm text-base-content/75">
          No API accounts yet. Create one, then add a token to it.
        </p>
      )}
      {!!accounts?.length && (
        <ul className="m-0 flex list-none flex-col divide-y divide-base-300 rounded-xl border border-base-300 p-0">
          {accounts.map(a => (
            <li key={a.id}>
              <Link
                to={`/accounts/${a.id}`}
                className="flex items-center gap-4 px-4 py-4 text-base-content no-underline transition-colors duration-150 hover:bg-base-200 sm:px-5"
              >
                <span className="min-w-0 flex-1">
                  <span className="block truncate font-semibold">{a.name}</span>
                  <span className="block text-[13px] text-base-content/65">
                    {a.active_tokens} active{' '}
                    {a.active_tokens === 1 ? 'token' : 'tokens'} ·{' '}
                    {a.used_this_month}
                    {a.monthly_quota > 0 && ` of ${a.monthly_quota}`} links this
                    month
                  </span>
                </span>
                <Pill tone={a.disabled ? 'bad' : 'good'}>
                  {a.disabled ? 'Disabled' : 'Active'}
                </Pill>
                <ArrowRightIcon className="size-4 flex-none text-base-content/50" />
              </Link>
            </li>
          ))}
        </ul>
      )}
      {creating && (
        <AccountForm
          onClose={() => setCreating(false)}
          onSave={async input => {
            const { id } = await createAccount(input);
            navigate(`/accounts/${id}`);
          }}
        />
      )}
    </>
  );
}
