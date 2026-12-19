import type { ReactNode } from 'react';

export function Stamp({ children, burned = false }: { children: ReactNode; burned?: boolean }) {
  return (
    <span className={`stamp${burned ? ' stamp--burned' : ''}`} aria-hidden="true">
      {children}
    </span>
  );
}
