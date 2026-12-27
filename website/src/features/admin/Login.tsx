import { useState } from 'react';
import { ScreenHeading, primaryButtonClass } from '@shared/components/ui';
import { login, type Session } from './adminApi';
import { ErrorNote, Field } from './parts';

export default function Login({
  onLogin,
}: {
  onLogin: (session: Session) => void;
}) {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [code, setCode] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  return (
    <form
      className="mx-auto flex w-full max-w-[400px] flex-col gap-5 pt-6 sm:pt-14"
      onSubmit={async event => {
        event.preventDefault();
        setError('');
        setBusy(true);
        try {
          onLogin(await login(username, password, code));
        } catch (e) {
          setError(e instanceof Error ? e.message : String(e));
          setCode('');
          setBusy(false);
        }
      }}
    >
      <ScreenHeading title="Admin sign in">
        Manage API accounts, tokens and limits.
      </ScreenHeading>
      <Field label="Username">
        {props => (
          <input
            {...props}
            required
            autoFocus
            autoComplete="username"
            autoCapitalize="none"
            spellCheck={false}
            value={username}
            onChange={e => setUsername(e.target.value)}
          />
        )}
      </Field>
      <Field label="Password">
        {props => (
          <input
            {...props}
            required
            type="password"
            autoComplete="current-password"
            value={password}
            onChange={e => setPassword(e.target.value)}
          />
        )}
      </Field>
      <Field label="Authenticator code" hint="6 digits. Each code works once.">
        {props => (
          <input
            {...props}
            required
            inputMode="numeric"
            autoComplete="one-time-code"
            pattern="[0-9 ]{6,7}"
            maxLength={7}
            className={`${props.className} font-mono tracking-[0.2em]`}
            value={code}
            onChange={e => setCode(e.target.value)}
          />
        )}
      </Field>
      {error && <ErrorNote>{error}</ErrorNote>}
      <button
        type="submit"
        disabled={busy}
        className={`${primaryButtonClass} justify-center`}
      >
        Sign in
      </button>
    </form>
  );
}
