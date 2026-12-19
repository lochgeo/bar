import {
  useEffect,
  useRef,
  useState,
  type FormEvent,
  type ReactNode,
  type RefObject,
} from 'react';
import {
  ID_PATTERN,
  LINK_KEY_BYTES,
  MAX_PASSPHRASE_LENGTH,
  VERIFIER_BYTES,
} from '../../shared/constants.ts';
import {
  bytesToB64u,
  computeReadToken,
  constantTimeEqual,
  decodeSecretText,
  decryptVault,
  deriveVaultMaterial,
  parseB64u,
  parseVaultHeader,
  VaultError,
  type VaultHeader,
} from '../../shared/crypto.ts';
import { Stamp } from '../components/Stamp.tsx';
import {
  ApiError,
  burnSecret,
  getSecretMeta,
  prepareSecret,
  type SecretMeta,
} from '../lib/api.ts';
import { copyText } from '../lib/clipboard.ts';
import { formatExactDate, formatRemaining } from '../lib/format.ts';
import { useCountdown } from '../lib/useCountdown.ts';

interface LinkMaterial {
  key: string | null;
  keyError: 'missing' | 'damaged' | null;
}

type Phase =
  | { kind: 'loading' }
  | { kind: 'incomplete'; reason: 'missing' | 'damaged' }
  | { kind: 'unreachable' }
  | { kind: 'gone'; reason: 'gone' | 'hidden' | 'undecryptable' }
  | { kind: 'ready'; meta: SecretMeta }
  | { kind: 'revealed'; plaintext: string };

type ErrorTarget = 'recipient' | 'passphrase' | null;

/**
 * Read the link key from the URL fragment into memory. The fragment stays in
 * the address bar while the secret is live, so reloading the page still works
 * and the recipient can copy the working link. Once the secret is burned (or
 * confirmed gone), an effect strips the fragment from the current history
 * entry. The key itself is never sent to the server.
 */
function captureLinkMaterial(): LinkMaterial {
  const hash = window.location.hash.startsWith('#')
    ? window.location.hash.slice(1)
    : window.location.hash;
  const params = new URLSearchParams(hash);
  const rawKey = params.get('k');
  if (!rawKey) {
    return { key: null, keyError: 'missing' };
  }
  try {
    const keyBytes = parseB64u(rawKey, LINK_KEY_BYTES);
    return { key: bytesToB64u(keyBytes), keyError: null };
  } catch {
    return { key: null, keyError: 'damaged' };
  }
}

function StateSheet({
  kicker,
  title,
  children,
  headingRef,
}: {
  kicker: string;
  title: string;
  children: ReactNode;
  headingRef?: RefObject<HTMLHeadingElement | null>;
}) {
  return (
    <section className="sheet state-sheet sheet-enter" aria-labelledby="state-title">
      <p className="sheet-kicker">{kicker}</p>
      <h1 id="state-title" className="state-title" tabIndex={-1} ref={headingRef}>
        {title}
      </h1>
      {children}
    </section>
  );
}

export function RevealPage({ id }: { id: string }) {
  const [link] = useState<LinkMaterial>(() => captureLinkMaterial());
  const [phase, setPhase] = useState<Phase>({ kind: 'loading' });
  const [retryNonce, setRetryNonce] = useState(0);

  const [recipientId, setRecipientId] = useState('');
  const [passphrase, setPassphrase] = useState('');
  const [showPassphrase, setShowPassphrase] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  const [errorTarget, setErrorTarget] = useState<ErrorTarget>(null);
  const [submitting, setSubmitting] = useState(false);
  const [copied, setCopied] = useState<'idle' | 'copied' | 'error'>('idle');

  const revealedTitleRef = useRef<HTMLHeadingElement>(null);
  const stateHeadingRef = useRef<HTMLHeadingElement>(null);
  const recipientRef = useRef<HTMLInputElement>(null);
  const passphraseRef = useRef<HTMLInputElement>(null);
  const inFlightRef = useRef(false);
  const copyResetTimer = useRef<number | null>(null);

  // If a fragment is pasted into the address bar while this page is already
  // open (a same-document navigation), reload so the new key is captured.
  useEffect(() => {
    const onHashChange = (): void => window.location.reload();
    window.addEventListener('hashchange', onHashChange);
    return () => window.removeEventListener('hashchange', onHashChange);
  }, []);

  // After a successful burn (or when the server says the secret is gone), the
  // link is useless. Remove the key fragment from the visible URL and from the
  // current history entry.
  useEffect(() => {
    const burnedOrGone =
      phase.kind === 'revealed' || (phase.kind === 'gone' && phase.reason !== 'hidden');
    if (burnedOrGone && window.location.hash.length > 0) {
      window.history.replaceState(
        window.history.state,
        '',
        `${window.location.pathname}${window.location.search}`,
      );
    }
  }, [phase]);

  useEffect(() => {
    let cancelled = false;

    if (!ID_PATTERN.test(id)) {
      setPhase({ kind: 'gone', reason: 'gone' });
      return;
    }
    if (!link.key) {
      setPhase({ kind: 'incomplete', reason: link.keyError ?? 'missing' });
      return;
    }

    setPhase({ kind: 'loading' });
    getSecretMeta(id)
      .then((meta) => {
        if (cancelled) {
          return;
        }
        if (
          meta.status !== 'active' ||
          typeof meta.expiresAt !== 'string' ||
          typeof meta.serverTime !== 'string' ||
          typeof meta.requiresRecipient !== 'boolean' ||
          typeof meta.requiresPassphrase !== 'boolean'
        ) {
          setPhase({ kind: 'gone', reason: 'gone' });
          return;
        }
        setPhase({ kind: 'ready', meta });
      })
      .catch((error: unknown) => {
        if (cancelled) {
          return;
        }
        if (error instanceof ApiError && error.status === 404) {
          setPhase({ kind: 'gone', reason: 'gone' });
        } else {
          setPhase({ kind: 'unreachable' });
        }
      });

    return () => {
      cancelled = true;
    };
  }, [id, link.key, link.keyError, retryNonce]);

  const countdownExpiresAt = phase.kind === 'ready' ? phase.meta.expiresAt : undefined;
  const countdownServerTime = phase.kind === 'ready' ? phase.meta.serverTime : undefined;
  const remaining = useCountdown(countdownExpiresAt, countdownServerTime);
  const isExpired = phase.kind === 'ready' && remaining !== null && remaining <= 0;

  useEffect(() => {
    if (phase.kind === 'revealed') {
      revealedTitleRef.current?.focus();
    } else if (phase.kind === 'gone') {
      stateHeadingRef.current?.focus();
    }
  }, [phase.kind]);

  useEffect(() => {
    return () => {
      if (copyResetTimer.current !== null) {
        window.clearTimeout(copyResetTimer.current);
      }
    };
  }, []);

  function retryMeta(): void {
    setPhase({ kind: 'loading' });
    setRetryNonce((value) => value + 1);
  }

  function focusInvalidField(target: Exclude<ErrorTarget, null>): void {
    if (target === 'recipient') {
      recipientRef.current?.focus();
    } else {
      passphraseRef.current?.focus();
    }
  }

  function handlePrepareFailure(error: unknown): void {
    if (!(error instanceof ApiError)) {
      setFormError("BAR couldn't check this link right now. Nothing was burned; try again.");
      return;
    }
    switch (error.code) {
      case 'gone':
        setPhase({ kind: 'gone', reason: 'gone' });
        return;
      case 'invalid_link':
        setFormError(
          "This link's key doesn't match the secret. Nothing was burned. Ask the sender for the original link.",
        );
        return;
      case 'recipient_required':
        setErrorTarget('recipient');
        setFormError('Enter the user ID this secret was shared with. Nothing was burned.');
        focusInvalidField('recipient');
        return;
      case 'recipient_not_allowed':
        setErrorTarget('recipient');
        setFormError(
          "That user ID isn't on this secret's recipient list. Nothing was burned. Try again.",
        );
        focusInvalidField('recipient');
        return;
      case 'rate_limited':
        setFormError(error.message);
        return;
      default:
        if (error.status === 0) {
          setFormError(
            "Couldn't reach BAR. Nothing was burned; check your connection and try again.",
          );
        } else {
          setFormError("BAR couldn't check this link right now. Nothing was burned; try again.");
        }
    }
  }

  function handleBurnFailure(error: unknown): void {
    if (!(error instanceof ApiError)) {
      setFormError(
        "We couldn't confirm the reveal. The link may still be active; try again.",
      );
      return;
    }
    switch (error.code) {
      case 'gone':
        setPhase({ kind: 'gone', reason: 'gone' });
        return;
      case 'invalid_link':
        setFormError("This link's key is no longer valid. Nothing was burned; try again.");
        return;
      case 'recipient_required':
      case 'recipient_not_allowed':
        setErrorTarget('recipient');
        setFormError(
          error.code === 'recipient_required'
            ? 'Enter the user ID this secret was shared with. Nothing was burned.'
            : "That user ID isn't on this secret's recipient list. Nothing was burned. Try again.",
        );
        focusInvalidField('recipient');
        return;
      case 'rate_limited':
        setFormError(error.message);
        return;
      default:
        // The burn request may have succeeded on the server even if the
        // response never arrived. Be honest about that ambiguity.
        setFormError(
          "We couldn't confirm the reveal. The link may still be active; try again.",
        );
    }
  }

  async function handleReveal(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    if (phase.kind !== 'ready' || inFlightRef.current || !link.key) {
      return;
    }
    const { meta } = phase;

    if (meta.requiresRecipient && recipientId.trim().length === 0) {
      setErrorTarget('recipient');
      setFormError('Enter the user ID this secret was shared with. Nothing was burned.');
      focusInvalidField('recipient');
      return;
    }
    if (meta.requiresPassphrase && passphrase.length === 0) {
      setErrorTarget('passphrase');
      setFormError('Enter the passphrase for this secret. Nothing was burned.');
      focusInvalidField('passphrase');
      return;
    }

    setFormError(null);
    setErrorTarget(null);
    inFlightRef.current = true;
    setSubmitting(true);
    setCopied('idle');

    let material: Awaited<ReturnType<typeof deriveVaultMaterial>> | null = null;

    try {
      const token = await computeReadToken(link.key, id);
      const authExtras = meta.requiresRecipient ? { recipientId } : {};

      let prepared;
      try {
        prepared = await prepareSecret(id, { token, ...authExtras });
      } catch (error) {
        handlePrepareFailure(error);
        return;
      }

      let header: VaultHeader;
      try {
        header = parseVaultHeader(prepared.header);
      } catch {
        setFormError('BAR returned an invalid response. Nothing was burned; try again.');
        return;
      }

      const expectedMode = meta.requiresPassphrase ? 'passphrase' : 'link';
      if (header.id !== id || header.mode !== expectedMode) {
        setFormError(
          'BAR returned a mismatched response. Nothing was burned; reload the page and try again.',
        );
        return;
      }

      try {
        material = await deriveVaultMaterial(
          header,
          link.key,
          header.mode === 'passphrase' ? passphrase : '',
        );
      } catch (error) {
        if (error instanceof VaultError && error.code === 'passphrase_required') {
          setErrorTarget('passphrase');
          setFormError('Enter the passphrase for this secret. Nothing was burned.');
          focusInvalidField('passphrase');
        } else if (error instanceof VaultError && error.code === 'webcrypto_unavailable') {
          setFormError(error.message);
        } else {
          setFormError(
            "This browser couldn't run the unlock step. Try a current browser with WebAssembly enabled. Nothing was burned.",
          );
        }
        return;
      }

      let expectedVerifier: Uint8Array;
      let actualVerifier: Uint8Array;
      try {
        expectedVerifier = parseB64u(prepared.verifier, VERIFIER_BYTES);
        actualVerifier = parseB64u(material.verifier, VERIFIER_BYTES);
      } catch {
        setFormError('BAR returned an invalid response. Nothing was burned; try again.');
        return;
      }

      if (!constantTimeEqual(actualVerifier, expectedVerifier)) {
        if (header.mode === 'passphrase') {
          setErrorTarget('passphrase');
          setFormError("That passphrase didn't match. Nothing was burned. Try again.");
          focusInvalidField('passphrase');
          passphraseRef.current?.select();
        } else {
          setFormError(
            "This link's key doesn't match the secret. Nothing was burned. Ask the sender for the original link.",
          );
        }
        return;
      }

      // Key and passphrase are verified locally. Only now do we ask the server
      // to atomically delete the secret and return the ciphertext once.
      let burned;
      try {
        burned = await burnSecret(id, { token, ...authExtras });
      } catch (error) {
        handleBurnFailure(error);
        return;
      }

      let burnedHeader: VaultHeader;
      try {
        burnedHeader = parseVaultHeader(burned.header);
      } catch {
        setPhase({ kind: 'gone', reason: 'undecryptable' });
        return;
      }
      if (JSON.stringify(burnedHeader) !== JSON.stringify(header)) {
        setPhase({ kind: 'gone', reason: 'undecryptable' });
        return;
      }

      try {
        const plaintextBytes = await decryptVault(
          header,
          material.encryptionKey,
          burned.iv,
          burned.ciphertext,
        );
        const plaintext = decodeSecretText(plaintextBytes);
        plaintextBytes.fill(0);
        setPassphrase('');
        setShowPassphrase(false);
        setRecipientId('');
        setCopied('idle');
        setPhase({ kind: 'revealed', plaintext });
      } catch {
        setPhase({ kind: 'gone', reason: 'undecryptable' });
      }
    } catch {
      setFormError('Something got in the way before the link was burned. Reload the page and try again.');
    } finally {
      material?.encryptionKey.fill(0);
      inFlightRef.current = false;
      setSubmitting(false);
    }
  }

  async function handleCopySecret(): Promise<void> {
    if (phase.kind !== 'revealed') {
      return;
    }
    const ok = await copyText(phase.plaintext);
    setCopied(ok ? 'copied' : 'error');
    if (copyResetTimer.current !== null) {
      window.clearTimeout(copyResetTimer.current);
    }
    copyResetTimer.current = window.setTimeout(() => setCopied('idle'), 4000);
  }

  function handleHideSecret(): void {
    if (copyResetTimer.current !== null) {
      window.clearTimeout(copyResetTimer.current);
      copyResetTimer.current = null;
    }
    setCopied('idle');
    setPhase({ kind: 'gone', reason: 'hidden' });
  }

  if (phase.kind === 'loading') {
    return (
      <div className="reveal-page">
        <section className="sheet reveal-sheet" aria-busy="true" aria-label="Checking this link">
          <p className="loading-label" role="status">
            Checking this link…
          </p>
          <div className="sealed-preview sealed-preview--loading" aria-hidden="true">
            <div className="sealed-caption">
              <span>Sealed contents</span>
              <span>Checking status</span>
            </div>
            <span className="redact-bar redact-bar--one" />
            <span className="redact-bar redact-bar--two" />
            <span className="redact-bar redact-bar--three" />
            <span className="redact-bar redact-bar--four" />
          </div>
        </section>
      </div>
    );
  }

  if (phase.kind === 'incomplete') {
    return (
      <div className="reveal-page">
        <StateSheet
          kicker="Incomplete link"
          title={phase.reason === 'missing' ? 'This link is missing its key.' : "This link's key is damaged."}
        >
          <p className="state-body">
            Ask the sender to copy the whole link again, including everything after the{' '}
            <code>#</code>. Without that part, the secret can&apos;t be unlocked.
          </p>
          <div className="state-actions">
            <a className="text-link" href="/">
              What is BAR? Create your own burn link
            </a>
          </div>
        </StateSheet>
      </div>
    );
  }

  if (phase.kind === 'unreachable') {
    return (
      <div className="reveal-page">
        <StateSheet kicker="Connection problem" title="Couldn't reach BAR.">
          <p className="state-body">
            Check your connection and try again. Nothing has been burned.
          </p>
          <div className="state-actions">
            <button type="button" className="btn btn-primary btn-large" onClick={retryMeta}>
              Try again
            </button>
          </div>
        </StateSheet>
      </div>
    );
  }

  if (phase.kind === 'gone') {
    const copy =
      phase.reason === 'hidden'
        ? {
            kicker: 'Secret hidden',
            title: 'Secret hidden.',
            body: "It's gone from this page, and the link is dead for good. If you still need it, ask the sender for a new one.",
          }
        : phase.reason === 'undecryptable'
          ? {
              kicker: 'Link burned',
              title: "The secret couldn't be unlocked.",
              body: "The link has been burned for safety. Ask the sender for a new one.",
            }
          : {
              kicker: 'Link closed',
              title: 'This secret is gone.',
              body: 'It was already opened, expired, or never existed. Burn links only work once.',
            };
    return (
      <div className="reveal-page">
        <StateSheet kicker={copy.kicker} title={copy.title} headingRef={stateHeadingRef}>
          <p className="state-body">{copy.body}</p>
          <div className="state-actions">
            <a className="btn btn-primary btn-large" href="/">
              Create a burn link
            </a>
          </div>
        </StateSheet>
      </div>
    );
  }

  if (phase.kind === 'revealed') {
    return (
      <div className="reveal-page">
        <section className="sheet reveal-sheet sheet-enter" aria-labelledby="reveal-title">
          <div className="sheet-top">
            <div>
              <p className="sheet-kicker">Opened once</p>
              <h1 id="reveal-title" className="sheet-title" tabIndex={-1} ref={revealedTitleRef}>
                Here is your secret.
              </h1>
            </div>
            <Stamp burned>Burned</Stamp>
          </div>

          <p className="burn-banner">
            <span className="burn-dot" aria-hidden="true" />
            Link burned. This URL won&apos;t open again.
          </p>

          <div className="secret-panel">
            <div className="secret-panel-head">
              <span>Secret</span>
              <span>Only on this page</span>
            </div>
            <pre className="secret-text" tabIndex={0} aria-label="Revealed secret">
              {phase.plaintext}
            </pre>
          </div>

          <div className="reveal-actions">
            <button
              type="button"
              className="btn btn-primary btn-large"
              onClick={handleCopySecret}
            >
              Copy secret
            </button>
            <button type="button" className="btn btn-secondary btn-large" onClick={handleHideSecret}>
              Hide &amp; finish
            </button>
          </div>

          <p
            className={`copy-status copy-status--revealed${copied === 'copied' ? ' copy-status--copied' : copied === 'error' ? ' copy-status--error' : ''}`}
            role="status"
            aria-live="polite"
          >
            {copied === 'copied'
              ? 'Secret copied to your clipboard.'
              : copied === 'error'
                ? "Couldn't copy automatically. Select the text above and copy it."
                : "Copy it now. Once you hide it or leave this page, it's gone for good."}
          </p>
        </section>
      </div>
    );
  }

  const { meta } = phase;
  const revealErrorId = formError && !isExpired ? 'reveal-error' : null;

  return (
    <div className="reveal-page">
      <section className="sheet reveal-sheet sheet-enter" aria-labelledby="reveal-title">
        <div className="sheet-top">
          <div>
            <p className="sheet-kicker">Incoming secret</p>
            <h1 id="reveal-title" className="sheet-title">
              A secret was left for you.
            </h1>
          </div>
          <Stamp>One read only</Stamp>
        </div>

        <div className="meta-strip">
          <div className="meta-item">
            <span className="meta-label">Expires</span>
            <span className="meta-value">
              <strong className="countdown">
                {isExpired
                  ? 'Expired'
                  : remaining !== null
                    ? formatRemaining(remaining)
                    : formatExactDate(meta.expiresAt)}
              </strong>
              <span className="meta-sub">{formatExactDate(meta.expiresAt)}</span>
            </span>
          </div>
          <div className="meta-item">
            <span className="meta-label">Passphrase</span>
            <span className="meta-value">{meta.requiresPassphrase ? 'Required' : 'Not set'}</span>
          </div>
          <div className="meta-item">
            <span className="meta-label">Access</span>
            <span className="meta-value">
              {meta.requiresRecipient ? 'User ID required' : 'Anyone with the link'}
            </span>
          </div>
        </div>

        <div className="sealed-preview" aria-hidden="true">
          <div className="sealed-caption">
            <span>Sealed contents</span>
            <span>Hidden until revealed</span>
          </div>
          <span className="redact-bar redact-bar--one" />
          <span className="redact-bar redact-bar--two" />
          <span className="redact-bar redact-bar--three" />
          <span className="redact-bar redact-bar--four" />
        </div>

        <form className="reveal-form" onSubmit={handleReveal} noValidate>
          {isExpired ? (
            <div className="form-alert" role="alert">
              This link has expired. Ask the sender for a new one.
            </div>
          ) : (
            formError && (
              <div className="form-alert" id="reveal-error" role="alert">
                {formError}
              </div>
            )
          )}

          {meta.requiresRecipient && (
            <div className="field">
              <label htmlFor="recipient-id" className="field-label">
                Your user ID
              </label>
              <input
                id="recipient-id"
                ref={recipientRef}
                className="field-control"
                type="text"
                value={recipientId}
                onChange={(event) => {
                  setRecipientId(event.target.value);
                  if (errorTarget === 'recipient') {
                    setFormError(null);
                    setErrorTarget(null);
                  }
                }}
                placeholder="you@acme.com"
                maxLength={254}
                autoComplete="off"
                autoCapitalize="off"
                autoCorrect="off"
                spellCheck={false}
                disabled={submitting || isExpired}
                aria-invalid={errorTarget === 'recipient'}
                aria-describedby={`recipient-hint${revealErrorId && errorTarget === 'recipient' ? ' reveal-error' : ''}`}
              />
              <p id="recipient-hint" className="field-hint">
                Use the user ID or email the sender listed for you.
              </p>
            </div>
          )}

          {meta.requiresPassphrase && (
            <div className="field">
              <div className="field-head">
                <label htmlFor="reveal-passphrase" className="field-label">
                  Passphrase
                </label>
                <span className="label-note">Sent separately from this link</span>
              </div>
              <div className="input-wrap">
                <input
                  id="reveal-passphrase"
                  ref={passphraseRef}
                  className="field-control"
                  type={showPassphrase ? 'text' : 'password'}
                  value={passphrase}
                  onChange={(event) => {
                    setPassphrase(event.target.value);
                    if (errorTarget === 'passphrase') {
                      setFormError(null);
                      setErrorTarget(null);
                    }
                  }}
                  placeholder="Enter the passphrase"
                  maxLength={MAX_PASSPHRASE_LENGTH}
                  autoComplete="off"
                  autoCapitalize="off"
                  autoCorrect="off"
                  spellCheck={false}
                  disabled={submitting || isExpired}
                  aria-invalid={errorTarget === 'passphrase'}
                  aria-describedby={`passphrase-hint${revealErrorId && errorTarget === 'passphrase' ? ' reveal-error' : ''}`}
                />
                <button
                  type="button"
                  className="input-action"
                  onClick={() => setShowPassphrase((visible) => !visible)}
                  aria-label={showPassphrase ? 'Hide passphrase' : 'Show passphrase'}
                  aria-pressed={showPassphrase}
                  disabled={submitting || isExpired}
                >
                  {showPassphrase ? 'Hide' : 'Show'}
                </button>
              </div>
              <p id="passphrase-hint" className="field-hint">
                Capitals, spaces, and punctuation all count.
              </p>
            </div>
          )}

          <div className="submit-block">
            <button
              type="submit"
              className="btn btn-primary btn-large btn-full"
              disabled={submitting || isExpired}
              aria-busy={submitting}
            >
              {submitting ? (
                <>
                  <span className="spinner" aria-hidden="true" />
                  Revealing…
                </>
              ) : (
                'Reveal secret'
              )}
            </button>
            <p className="privacy-note">
              One successful reveal burns this link for everyone. Wrong passphrases and user IDs
              don&apos;t use it up.
            </p>
          </div>
        </form>
      </section>
    </div>
  );
}
