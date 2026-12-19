import { useEffect, useState } from 'react';
import { Brand } from './components/Brand.tsx';
import { InfoDialog } from './components/InfoDialog.tsx';
import { CreatePage } from './pages/CreatePage.tsx';
import { RevealPage } from './pages/RevealPage.tsx';

type Route =
  | { name: 'create' }
  | { name: 'reveal'; id: string }
  | { name: 'notfound' };

function parseRoute(pathname: string): Route {
  const normalized = pathname.replace(/\/+$/, '') || '/';
  if (normalized === '/') {
    return { name: 'create' };
  }
  if (normalized.startsWith('/s/')) {
    const raw = normalized.slice(3);
    if (raw.length === 0 || raw.includes('/')) {
      return { name: 'reveal', id: '' };
    }
    try {
      return { name: 'reveal', id: decodeURIComponent(raw) };
    } catch {
      return { name: 'reveal', id: '' };
    }
  }
  return { name: 'notfound' };
}

export function App() {
  const [route, setRoute] = useState<Route>(() => parseRoute(window.location.pathname));
  const [infoOpen, setInfoOpen] = useState(false);

  useEffect(() => {
    const onPopState = (): void => setRoute(parseRoute(window.location.pathname));
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  return (
    <div className="app-shell">
      <header className="topbar">
        <Brand />
        <button type="button" className="nav-link" onClick={() => setInfoOpen(true)}>
          How it works
        </button>
      </header>

      <main className="main">
        {route.name === 'create' && <CreatePage />}
        {route.name === 'reveal' && <RevealPage key={route.id} id={route.id} />}
        {route.name === 'notfound' && (
          <div className="reveal-page">
            <section className="sheet state-sheet" aria-labelledby="notfound-title">
              <p className="sheet-kicker">Lost page</p>
              <h1 id="notfound-title" className="state-title">
                Nothing lives here.
              </h1>
              <p className="state-body">
                That address isn&apos;t a BAR burn link. If you were sent a secret, check that you
                copied the whole link from the message.
              </p>
              <div className="state-actions">
                <a className="btn btn-primary btn-large" href="/">
                  Create a burn link
                </a>
              </div>
            </section>
          </div>
        )}
      </main>

      <InfoDialog open={infoOpen} onClose={() => setInfoOpen(false)} />
    </div>
  );
}
