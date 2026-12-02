import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { AnimateUIProvider } from '@animate-ui/react/provider';
import { ReducedMotionConfig } from '@animate-ui/react/utils/motion';
import App from './App';
import './styles/tokens.css';

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <ReducedMotionConfig>
      <AnimateUIProvider tempo={1}>
        <App />
      </AnimateUIProvider>
    </ReducedMotionConfig>
  </StrictMode>,
);
