import { Suspense, lazy } from 'react';
import { AuthProvider } from '@shared/context/AuthProvider';
import App from './App';

// The admin panel shares this page and theme but loads as its own chunk, so
// visitors of the public site never download it.
const AdminApp = lazy(() => import('@features/admin/AdminApp'));

export default function Root() {
  if (/^\/admin\/?$/.test(window.location.pathname)) {
    return (
      <Suspense fallback={null}>
        <AdminApp />
      </Suspense>
    );
  }
  return (
    <AuthProvider>
      <App />
    </AuthProvider>
  );
}
