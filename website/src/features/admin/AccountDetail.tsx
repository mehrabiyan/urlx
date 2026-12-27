import { useState, type ReactNode } from 'react';
import { Link, useParams } from 'react-router-dom';
import { useAsyncRetry } from 'react-use';
import { PlusIcon } from '@shared/components/icons';
import {
  ScreenHeading,
  outlineButtonClass,
  primaryButtonClass,
} from '@shared/components/ui';
import { useCopy } from '@shared/hooks/useCopy';
import { useDateFormat } from '@shared/hooks/useDateFormat';
import { formatDateTime } from '@shared/lib/dateFormat';
import {
  PERMISSIONS,
  createToken,
  getAccount,
  revokeToken,
  rotateToken,
  updateAccount,
  updateToken,
  type Account,
  type Token,
} from './adminApi';
import AccountForm from './AccountForm';
import TokenForm from './TokenForm';
import { Dialog, DialogForm, ErrorNote, Field, Pill } from './parts';

type OpenDialog =
  | { type: 'edit-account' | 'toggle-account' | 'create-token' }
  | { type: 'edit' | 'rotate' | 'revoke'; token: Token }
  | { type: 'reveal'; secret: string };

const linkTones = {
  active: 'good',
  viewed: 'quiet',
  expired: 'quiet',
  revoked: 'bad',
} as const;

const smallButton =
  'h-9 cursor-pointer rounded-lg border border-base-content/20 px-3 text-[13px] font-semibold transition-colors duration-150 hover:bg-base-200 pointer-coarse:h-10';

function tokenState(token: Token, now: number) {
  if (token.revoked_at) return 'Revoked';
  if (token.expires_at && token.expires_at <= now) return 'Expired';
  return 'Active';
}

function accountInput(a: Account) {
  return {
    name: a.name,
    permissions: a.permissions,
    disabled: a.disabled,
    max_expiration: a.max_expiration,
    max_bytes: a.max_bytes,
    force_one_time: a.force_one_time,
    monthly_quota: a.monthly_quota,
  };
}

function accessLabel(permissions: string[]) {
  return PERMISSIONS.filter(p => permissions.includes(p.id))
    .map(p => p.label)
    .join(', ');
}

function Fact({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex flex-col gap-0.5 bg-base-100 px-4 py-3">
      <dt className="text-xs text-base-content/65">{label}</dt>
      <dd className="m-0 text-sm font-semibold">{children}</dd>
    </div>
  );
}

export default function AccountDetail({ clientIp }: { clientIp: string }) {
  const { id = '' } = useParams();
  // The load time comes with the data so token states are judged against the
  // moment they were fetched.
  const { value, error, retry } = useAsyncRetry(async () => {
    const details = await getAccount(id);
    return { ...details, now: Math.floor(Date.now() / 1000) };
  }, [id]);
  const [dialog, setDialog] = useState<OpenDialog | null>(null);
  const [dateFormat] = useDateFormat();
  function date(epoch: number) {
    return formatDateTime(epoch, dateFormat);
  }

  const back = (
    <Link
      to="/"
      className="self-start text-[13px] font-semibold text-base-content/70 no-underline hover:text-base-content"
    >
      ← All accounts
    </Link>
  );
  if (!value) {
    return (
      <>
        {back}
        {error && <ErrorNote>{error.message}</ErrorNote>}
      </>
    );
  }
  const { account, tokens, links, now } = value;
  function close() {
    setDialog(null);
  }
  function done() {
    close();
    retry();
  }
  function reveal(secret: string) {
    setDialog({ type: 'reveal', secret });
    retry();
  }

  return (
    <>
      {back}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="flex flex-wrap items-center gap-3">
          <ScreenHeading title={account.name} />
          <Pill tone={account.disabled ? 'bad' : 'good'}>
            {account.disabled ? 'Disabled' : 'Active'}
          </Pill>
        </div>
        <div className="flex flex-wrap gap-2.5 max-sm:w-full">
          <button
            className={outlineButtonClass}
            onClick={() => setDialog({ type: 'edit-account' })}
          >
            Edit
          </button>
          <button
            className={outlineButtonClass}
            onClick={() => setDialog({ type: 'toggle-account' })}
          >
            {account.disabled ? 'Enable' : 'Disable'}
          </button>
        </div>
      </div>
      {error && <ErrorNote>{error.message}</ErrorNote>}

      <dl className="m-0 grid grid-cols-2 gap-px overflow-hidden rounded-xl border border-base-300 bg-base-300 lg:grid-cols-4">
        <Fact label="Links this month">
          {account.used_this_month}
          {account.monthly_quota > 0
            ? ` of ${account.monthly_quota}`
            : ' (unlimited)'}
        </Fact>
        <Fact label="Longest lifetime">
          {account.max_expiration
            ? `${account.max_expiration / 3600} h`
            : 'Server default'}
        </Fact>
        <Fact label="Max size">
          {account.max_bytes
            ? `${account.max_bytes / 1024} KB`
            : 'Server default'}
        </Fact>
        <Fact label="Link type">
          {account.force_one_time ? 'One-time only' : 'Any'}
        </Fact>
        <div className="col-span-full">
          <Fact label="Highest access a token can have">
            {accessLabel(account.permissions)}
          </Fact>
        </div>
      </dl>

      <section className="flex flex-col gap-4 pt-4">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <h3 className="m-0 text-lg font-semibold tracking-[-0.02em]">
            Tokens
          </h3>
          <button
            className={`${primaryButtonClass} !h-11`}
            onClick={() => setDialog({ type: 'create-token' })}
          >
            <PlusIcon className="size-4" />
            New token
          </button>
        </div>
        {tokens.length === 0 && (
          <p className="m-0 rounded-xl bg-base-200 px-5 py-8 text-center text-sm text-base-content/75">
            No tokens yet. This account cannot use the API until you create one.
          </p>
        )}
        {tokens.map(token => {
          const state = tokenState(token, now);
          return (
            <article
              key={token.id}
              aria-label={token.name}
              className={`flex flex-col gap-3 rounded-xl border border-base-300 p-4 sm:p-5 ${state === 'Active' ? '' : 'opacity-65'}`}
            >
              <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
                <span className="font-semibold break-words">{token.name}</span>
                <code className="font-mono text-[13px] text-base-content/65">
                  {token.prefix}…
                </code>
                <Pill tone={state === 'Active' ? 'good' : 'bad'}>{state}</Pill>
                {state === 'Active' && (
                  <div className="ml-auto flex gap-2 max-sm:ml-0 max-sm:w-full">
                    <button
                      className={smallButton}
                      onClick={() => setDialog({ type: 'edit', token })}
                    >
                      Edit
                    </button>
                    <button
                      className={smallButton}
                      onClick={() => setDialog({ type: 'rotate', token })}
                    >
                      Rotate
                    </button>
                    <button
                      className={`${smallButton} text-error`}
                      onClick={() => setDialog({ type: 'revoke', token })}
                    >
                      Revoke
                    </button>
                  </div>
                )}
              </div>
              <dl className="m-0 grid gap-x-6 gap-y-1.5 text-[13px] sm:grid-cols-[auto_1fr] [&_dd]:m-0 [&_dd]:break-words [&_dt]:text-base-content/65">
                <dt>Access</dt>
                <dd>
                  {accessLabel(
                    token.permissions.filter(p =>
                      account.permissions.includes(p),
                    ),
                  ) || 'None (removed from the account)'}
                </dd>
                <dt>Allowed IPs</dt>
                <dd className={token.allowed_ips.length ? 'font-mono' : ''}>
                  {token.allowed_ips.join(', ') || 'Any address'}
                </dd>
                <dt>Rate limit</dt>
                <dd>
                  {token.rate_limit
                    ? `${token.rate_limit} requests per minute`
                    : 'Unlimited'}
                </dd>
                <dt>{state === 'Revoked' ? 'Revoked' : 'Expires'}</dt>
                <dd>
                  {state === 'Revoked'
                    ? date(token.revoked_at)
                    : token.expires_at
                      ? date(token.expires_at)
                      : 'Never'}
                </dd>
                <dt>Last used</dt>
                <dd>
                  {token.last_used_at
                    ? `${date(token.last_used_at)} from ${token.last_used_ip}`
                    : 'Never'}
                </dd>
              </dl>
            </article>
          );
        })}
      </section>

      <section className="flex flex-col gap-4 pt-4">
        <div>
          <h3 className="m-0 text-lg font-semibold tracking-[-0.02em]">
            Recent links
          </h3>
          <p className="m-0 mt-1 text-[13px] text-base-content/65">
            Fingerprints only. The real link IDs and contents are not available
            here.
          </p>
        </div>
        {links.length === 0 ? (
          <p className="m-0 text-sm text-base-content/75">No links yet.</p>
        ) : (
          <div className="overflow-x-auto rounded-xl border border-base-300">
            <table className="w-full border-collapse text-left text-[13px] whitespace-nowrap [&_td]:px-4 [&_td]:py-2.5 [&_th]:px-4 [&_th]:py-2.5 [&_th]:font-semibold [&_th]:text-base-content/65 [&_tr+tr]:border-t [&_tr+tr]:border-base-300">
              <thead className="border-b border-base-300">
                <tr>
                  <th>Fingerprint</th>
                  <th>Type</th>
                  <th>Token</th>
                  <th>Created</th>
                  <th>Expires</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {links.map(link => (
                  <tr key={link.id}>
                    <td className="font-mono">{link.id.slice(0, 12)}</td>
                    <td>{link.kind === 'file' ? 'File' : 'Secret'}</td>
                    <td>{tokens.find(t => t.id === link.token_id)?.name}</td>
                    <td>{date(link.created_at)}</td>
                    <td>{date(link.expires_at)}</td>
                    <td>
                      <Pill tone={linkTones[link.status]}>
                        {link.status[0].toUpperCase() + link.status.slice(1)}
                      </Pill>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {dialog?.type === 'edit-account' && (
        <AccountForm
          account={account}
          onClose={close}
          onSave={async input => {
            await updateAccount(account.id, input);
            done();
          }}
        />
      )}
      {dialog?.type === 'toggle-account' && (
        <Dialog
          title={account.disabled ? 'Enable account?' : 'Disable account?'}
          onClose={close}
        >
          <DialogForm
            submitLabel={account.disabled ? 'Enable' : 'Disable'}
            destructive={!account.disabled}
            onCancel={close}
            onSubmit={async () => {
              await updateAccount(account.id, {
                ...accountInput(account),
                disabled: !account.disabled,
              });
              done();
            }}
          >
            <p className="m-0 text-sm text-base-content/75">
              {account.disabled
                ? 'Its active tokens will work again immediately.'
                : 'All its tokens stop working immediately. Links already created stay available to their recipients.'}
            </p>
          </DialogForm>
        </Dialog>
      )}
      {dialog?.type === 'create-token' && (
        <TokenForm
          account={account}
          clientIp={clientIp}
          onClose={close}
          onSave={async input =>
            reveal((await createToken(account.id, input)).token)
          }
        />
      )}
      {dialog?.type === 'edit' && (
        <TokenForm
          account={account}
          token={dialog.token}
          clientIp={clientIp}
          onClose={close}
          onSave={async input => {
            await updateToken(dialog.token.id, input);
            done();
          }}
        />
      )}
      {dialog?.type === 'rotate' && (
        <RotateDialog token={dialog.token} onClose={close} onRotated={reveal} />
      )}
      {dialog?.type === 'revoke' && (
        <Dialog title={`Revoke ${dialog.token.name}?`} onClose={close}>
          <DialogForm
            submitLabel="Revoke token"
            destructive
            onCancel={close}
            onSubmit={async () => {
              await revokeToken(dialog.token.id);
              done();
            }}
          >
            <p className="m-0 text-sm text-base-content/75">
              Anything using it stops working immediately. This cannot be
              undone. Links it created stay available to their recipients.
            </p>
          </DialogForm>
        </Dialog>
      )}
      {dialog?.type === 'reveal' && (
        <RevealDialog secret={dialog.secret} onClose={close} />
      )}
    </>
  );
}

function RotateDialog({
  token,
  onClose,
  onRotated,
}: {
  token: Token;
  onClose: () => void;
  onRotated: (secret: string) => void;
}) {
  const [grace, setGrace] = useState(24);
  return (
    <Dialog title={`Rotate ${token.name}`} onClose={onClose}>
      <DialogForm
        submitLabel="Create replacement"
        onCancel={onClose}
        onSubmit={async () =>
          onRotated((await rotateToken(token.id, grace)).token)
        }
      >
        <p className="m-0 text-sm text-base-content/75">
          Creates a new token with the same access, IP limits and lifetime.
        </p>
        <Field label="Keep the old token working for">
          {props => (
            <select
              {...props}
              value={grace}
              onChange={e => setGrace(Number(e.target.value))}
            >
              <option value={0}>Stop it now</option>
              <option value={1}>1 hour</option>
              <option value={24}>24 hours</option>
              <option value={72}>3 days</option>
              <option value={168}>7 days</option>
            </select>
          )}
        </Field>
      </DialogForm>
    </Dialog>
  );
}

// Has no onClose on the dialog itself: Escape must not discard a credential
// that can never be shown again.
function RevealDialog({
  secret,
  onClose,
}: {
  secret: string;
  onClose: () => void;
}) {
  const { copy, isCopied } = useCopy();
  return (
    <Dialog title="Copy the token now">
      <div className="flex flex-col gap-5">
        <p className="m-0 text-sm text-base-content/75">
          This is the only time it is shown. The server keeps just a hash of it.
        </p>
        <code
          data-testid="new-token"
          className="rounded-[10px] bg-base-200 px-4 py-3.5 font-mono text-sm break-all select-all"
        >
          {secret}
        </code>
        <div className="flex flex-wrap justify-end gap-2.5 max-sm:flex-col-reverse">
          <button className={outlineButtonClass} onClick={onClose}>
            I have saved it
          </button>
          <button
            className={`${primaryButtonClass} !h-11`}
            onClick={() => copy(secret)}
          >
            {isCopied() ? 'Copied' : 'Copy token'}
          </button>
        </div>
      </div>
    </Dialog>
  );
}
