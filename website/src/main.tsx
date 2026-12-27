import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import '@fontsource-variable/geist';
import '@fontsource-variable/geist-mono';
import '@shared/styles/index.css';
import '@shared/lib/i18n';
import Root from '@app/Root.tsx';
import { ConfigProvider } from '@shared/context/ConfigProvider';
import { ThemeProvider } from '@shared/theme/ThemeProvider';

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <ConfigProvider>
      <ThemeProvider>
        <Root />
      </ThemeProvider>
    </ConfigProvider>
  </StrictMode>,
);
