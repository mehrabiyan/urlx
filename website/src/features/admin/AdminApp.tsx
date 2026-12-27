import { useEffect, useState } from 'react';
import { HashRouter, NavLink, Route, Routes } from 'react-router-dom';
import { useAsync } from 'react-use';
import { FingerprintMark } from '@shared/components/Brand';
import SettingsMenu from '@shared/components/SettingsMenu';
import AccountDetail from './AccountDetail';
import Accounts from './Accounts';
import AuditLog from './AuditLog';
import Docs from './Docs';
import Login from './Login';
import { SIGNED_OUT_EVENT, getSession, logout, type Session } from './adminApi';

const navClass =
  'flex h-8 cursor-pointer items-center rounded-lg px-2.5 text-[13px] whitespace-nowrap max-sm:px-2 font-medium no-underline transition-colors duration-150 select-none pointer-coarse:h-10';

function navLink({ isActive }: { isActive: boolean }) {
  return `${navClass} ${
    isActive
      ? 'bg-base-200 text-base-content'
      : 'text-base-content/70 hover:bg-base-200 hover:text-base-content'
  }`;
}

// The admin panel, served at /admin in place of the public app. It is
// English-only on purpose: it has a handful of operators, not the public.
export default function AdminApp() {
  const [session, setSession] = useState<Session | null>(null);
  const { loading } = useAsync(
    () => getSession().then(setSession, () => undefined),
    [],
  );

  useEffect(() => {
    function signedOut() {
      setSession(null);
    }
    window.addEventListener(SIGNED_OUT_EVENT, signedOut);
    return () => window.removeEventListener(SIGNED_OUT_EVENT, signedOut);
  }, []);

  return (
    <HashRouter>
      <div className="flex min-h-dvh flex-col overflow-x-clip bg-base-100 text-[14.5px] text-base-content">
        <header className="sticky top-0 z-30 flex h-[calc(4rem+env(safe-area-inset-top))] flex-none items-center gap-[11px] border-b border-base-300 bg-base-100/90 px-[max(1rem,env(safe-area-inset-left))] pt-[env(safe-area-inset-top)] backdrop-blur-md sm:px-8">
          <a
            href="/admin"
            className="flex items-center gap-[11px] text-base-content no-underline"
          >
            <FingerprintMark className="size-[34px] shrink-0" />
            <span className="text-lg font-semibold tracking-[-.03em] max-sm:sr-only">
              urlx
            </span>
            <span className="rounded-md bg-secondary px-1.5 py-0.5 font-mono text-[11.5px] font-medium text-secondary-content max-sm:hidden">
              admin
            </span>
          </a>
          <div className="ml-auto flex items-center gap-0.5 sm:gap-1">
            {session && (
              <nav className="flex items-center gap-0.5 sm:gap-1">
                <NavLink to="/" className={navLink}>
                  Accounts
                </NavLink>
                <NavLink to="/docs" className={navLink}>
                  <span>
                    API<span className="max-sm:sr-only"> docs</span>
                  </span>
                </NavLink>
                <NavLink to="/audit" className={navLink}>
                  <span>
                    Audit<span className="max-sm:sr-only"> log</span>
                  </span>
                </NavLink>
                <button
                  className={navLink({ isActive: false })}
                  title={`Signed in as ${session.username}`}
                  onClick={() => logout().finally(() => setSession(null))}
                >
                  Sign out
                </button>
              </nav>
            )}
            <SettingsMenu />
          </div>
        </header>
        <main className="mx-auto flex w-full max-w-[1000px] flex-col gap-6 px-[max(1.25rem,env(safe-area-inset-left))] pt-7 pb-16 sm:px-10 sm:pt-10">
          {loading ? null : session ? (
            <Routes>
              <Route path="/" element={<Accounts />} />
              <Route
                path="/accounts/:id"
                element={<AccountDetail clientIp={session.client_ip} />}
              />
              <Route path="/docs" element={<Docs />} />
              <Route path="/audit" element={<AuditLog />} />
            </Routes>
          ) : (
            <Login onLogin={setSession} />
          )}
        </main>
      </div>
    </HashRouter>
  );
}
