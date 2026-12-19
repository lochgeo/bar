import {
  useEffect,
  useMemo,
  useRef,
  useState,
  type ChangeEvent,
  type FormEvent,
} from 'react';
import {
  MAX_EXPIRY_SECONDS,
  MAX_PASSPHRASE_LENGTH,
  MAX_SECRET_BYTES,
  MIN_EXPIRY_SECONDS,
  MIN_PASSPHRASE_LENGTH,
} from '../../shared/constants.ts';
import { sealSecret, VaultError } from '../../shared/crypto.ts';
import {
  parseRecipientList,
  splitRecipientInput,
  ValidationError,
} from '../../shared/validation.ts';
import { Stamp } from '../components/Stamp.tsx';
import { ApiError, createSecret } from '../lib/api.ts';
import { copyText } from '../lib/clipboard.ts';
import {
  CUSTOM_UNIT_SECONDS,
  EXPIRY_PRESETS,
  expiryPresetSeconds,
  formatBytes,
  formatExactDate,
  formatRecipientCount,
  formatRemaining,
  recipientCountHint,
  type CustomUnit,
  type ExpiryPresetId,
} from '../lib/format.ts';
import { useCountdown } from '../lib/useCountdown.ts';

type FieldName = 'secret' | 'passphrase' | 'recipients' | 'expiry';
type FieldErrors = Partial<Record<FieldName, string>>;

interface CreateResult {
  url: string;
  expiresAt: string;
  serverTime: string;
  requiresPassphrase: boolean;
  recipientCount: number;
}

interface ValidatedForm {
  errors: FieldErrors;
  expirySeconds: number;
  recipients: string[];
}

const textEncoder = new TextEncoder();

export function CreatePage() {
  const [secret, setSecret] = useState('');
  const [passphrase, setPassphrase] = useState('');
  const [showPassphrase, setShowPassphrase] = useState(false);
  const [recipientInput, setRecipientInput] = useState('');
  const [expiryChoice, setExpiryChoice] = useState<ExpiryPresetId>('1h');
  const [customValue, setCustomValue] = useState('2');
  const [customUnit, setCustomUnit] = useState<CustomUnit>('hours');

  const [errors, setErrors] = useState<FieldErrors>({});
  const [formError, setFormError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [result, setResult] = useState<CreateResult | null>(null);
  const [copied, setCopied] = useState<'idle' | 'copied' | 'error'>('idle');

  const secretRef = useRef<HTMLTextAreaElement>(null);
  const passphraseRef = useRef<HTMLInputElement>(null);
  const recipientsRef = useRef<HTMLInputElement>(null);
  const customExpiryRef = useRef<HTMLInputElement>(null);
  const resultTitleRef = useRef<HTMLHeadingElement>(null);
  const copyResetTimer = useRef<number | null>(null);
  const inFlightRef = useRef(false);

  const secretBytes = useMemo(() => textEncoder.encode(secret).byteLength, [secret]);

  const recipientPreview = useMemo(() => {
    try {
      return { ids: parseRecipientList(splitRecipientInput(recipientInput)), error: null as string | null };
    } catch (error) {
      return {
        ids: [] as string[],
        error: error instanceof ValidationError ? error.message : 'Check the recipient IDs.',
      };
    }
  }, [recipientInput]);

  const remaining = useCountdown(result?.expiresAt, result?.serverTime);

  useEffect(() => {
    if (result) {
      resultTitleRef.current?.focus();
    }
  }, [result]);

  useEffect(() => {
    return () => {
      if (copyResetTimer.current !== null) {
        window.clearTimeout(copyResetTimer.current);
      }
    };
  }, []);

  function clearFieldError(field: FieldName): void {
    setErrors((previous) => {
      if (!previous[field]) {
        return previous;
      }
      const next = { ...previous };
      delete next[field];
      return next;
    });
  }

  function focusFirstError(fieldErrors: FieldErrors): void {
    window.requestAnimationFrame(() => {
      if (fieldErrors.secret) {
        secretRef.current?.focus();
      } else if (fieldErrors.passphrase) {
        passphraseRef.current?.focus();
      } else if (fieldErrors.recipients) {
        recipientsRef.current?.focus();
      } else if (fieldErrors.expiry) {
        if (expiryChoice === 'custom') {
          customExpiryRef.current?.focus();
        } else {
          document.getElementById(`expiry-${expiryChoice}`)?.focus();
        }
      }
    });
  }

  function validateForm(): ValidatedForm {
    const nextErrors: FieldErrors = {};

    if (secret.trim().length === 0) {
      nextErrors.secret = 'Enter the secret you want to protect.';
    } else if (secretBytes > MAX_SECRET_BYTES) {
      nextErrors.secret = `This secret is ${formatBytes(secretBytes)}. The limit is 16 KB.`;
    }

    const passphraseLength = Array.from(passphrase).length;
    if (passphraseLength > 0) {
      if (passphraseLength < MIN_PASSPHRASE_LENGTH) {
        nextErrors.passphrase = `Use at least ${MIN_PASSPHRASE_LENGTH} characters, or leave this blank to send without a passphrase.`;
      } else if (passphraseLength > MAX_PASSPHRASE_LENGTH) {
        nextErrors.passphrase = `Use ${MAX_PASSPHRASE_LENGTH} characters or fewer.`;
      }
    }

    let recipients: string[] = [];
    try {
      recipients = parseRecipientList(splitRecipientInput(recipientInput));
    } catch (error) {
      nextErrors.recipients =
        error instanceof ValidationError ? error.message : 'Check the recipient IDs.';
    }

    let expirySeconds = expiryPresetSeconds(expiryChoice) ?? 3600;
    if (expiryChoice === 'custom') {
      const raw = customValue.trim();
      if (!/^\d+$/.test(raw)) {
        nextErrors.expiry = 'Enter a whole number.';
        expirySeconds = 0;
      } else {
        const amount = Number(raw);
        const seconds = amount * CUSTOM_UNIT_SECONDS[customUnit];
        if (
          !Number.isSafeInteger(seconds) ||
          seconds < MIN_EXPIRY_SECONDS ||
          seconds > MAX_EXPIRY_SECONDS
        ) {
          nextErrors.expiry = 'Choose between 1 minute and 30 days.';
          expirySeconds = 0;
        } else {
          expirySeconds = seconds;
        }
      }
    }

    return { errors: nextErrors, expirySeconds, recipients };
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    if (inFlightRef.current) {
      return;
    }

    setFormError(null);
    const validated = validateForm();
    setErrors(validated.errors);
    if (Object.keys(validated.errors).length > 0) {
      focusFirstError(validated.errors);
      return;
    }

    inFlightRef.current = true;
    setSubmitting(true);
    try {
      const sealed = await sealSecret({ secret, passphrase });
      const response = await createSecret({
        id: sealed.id,
        envelope: sealed.envelope,
        verifier: sealed.verifier,
        tokenHash: sealed.tokenHash,
        expiresInSeconds: validated.expirySeconds,
        recipients: validated.recipients,
      });
      const url = `${window.location.origin}/s/${sealed.id}#k=${sealed.key}`;
      const requiresPassphrase = passphrase.length > 0;
      const recipientCount = validated.recipients.length;

      // Drop sensitive form values from React state once sealed.
      setSecret('');
      setPassphrase('');
      setShowPassphrase(false);
      setRecipientInput('');
      setCopied('idle');
      setResult({
        url,
        expiresAt: response.expiresAt,
        serverTime: response.serverTime,
        requiresPassphrase,
        recipientCount,
      });
    } catch (error) {
      if (error instanceof ApiError) {
        setFormError(error.message);
      } else if (error instanceof VaultError) {
        setFormError(error.message);
      } else {
        setFormError(
          "Something stopped the encryption step in this browser. Make sure WebAssembly is enabled and try a current browser.",
        );
      }
    } finally {
      inFlightRef.current = false;
      setSubmitting(false);
    }
  }

  async function handleCopyLink(): Promise<void> {
    if (!result) {
      return;
    }
    const ok = await copyText(result.url);
    setCopied(ok ? 'copied' : 'error');
    if (copyResetTimer.current !== null) {
      window.clearTimeout(copyResetTimer.current);
    }
    copyResetTimer.current = window.setTimeout(() => setCopied('idle'), 4000);
  }

  function handleReset(): void {
    setResult(null);
    setErrors({});
    setFormError(null);
    setCopied('idle');
    setExpiryChoice('1h');
    setCustomValue('2');
    setCustomUnit('hours');
    window.requestAnimationFrame(() => secretRef.current?.focus());
  }

  function handleExpiryChange(event: ChangeEvent<HTMLInputElement>): void {
    setExpiryChoice(event.target.value as ExpiryPresetId);
    clearFieldError('expiry');
  }

  function handleCopyFieldFocus(event: ChangeEvent<HTMLTextAreaElement>): void {
    event.currentTarget.select();
  }

  const expiryDescribedBy = `expiry-hint${errors.expiry ? ' expiry-error' : ''}`;

  return (
    <div className="create-layout">
      <section className="poster" aria-labelledby="hero-title">
        <div className="hero">
          <h1 id="hero-title" className="hero-title">
            <span>Burn</span>
            <span>after</span>
            <span>
              reading<span className="hero-period">.</span>
            </span>
          </h1>
          <p className="hero-copy">
            Paste an API key, password, or private note. BAR seals it in your browser, gives you
            a link that opens once, and leaves nothing readable behind.
          </p>
        </div>

        <div className="poster-card" aria-hidden="true">
          <div className="poster-card-head">
            <span>Sealed contents</span>
            <span className="poster-card-mark">BAR / 01</span>
          </div>
          <div className="poster-card-bars">
            <span className="poster-bar poster-bar--long" />
            <span className="poster-bar poster-bar--mid" />
            <span className="poster-bar poster-bar--short poster-bar--hot" />
          </div>
          <div className="poster-card-foot">
            <span>opens once</span>
            <span>#k=••••••••••••</span>
          </div>
        </div>

        <dl className="poster-facts">
          <div>
            <dt>Encryption</dt>
            <dd>AES-256-GCM with Argon2id passphrases, sealed in your browser.</dd>
          </div>
          <div>
            <dt>Server sees</dt>
            <dd>Ciphertext and hashes. Not the key, secret, or passphrase.</dd>
          </div>
          <div>
            <dt>Lifetime</dt>
            <dd>One successful read, or until the timer runs out.</dd>
          </div>
        </dl>
      </section>

      {result ? (
        <section className="sheet create-sheet sheet-enter" aria-labelledby="create-title">
          <div className="sheet-top">
            <div>
              <p className="sheet-kicker">Burn link created</p>
              <h2 id="create-title" className="sheet-title" tabIndex={-1} ref={resultTitleRef}>
                Your link is ready.
              </h2>
            </div>
            <Stamp>One read only</Stamp>
          </div>

          <p className="sheet-lede">
            Copy it now. BAR doesn&apos;t store the key, so this link can&apos;t be shown again.
          </p>

          <div className="link-field">
            <div className="field-head">
              <label htmlFor="burn-link" className="field-label">
                Burn link
              </label>
              <span className="field-meta">Copy before you leave</span>
            </div>
            <textarea
              id="burn-link"
              className="link-output"
              readOnly
              rows={3}
              value={result.url}
              spellCheck={false}
              autoCapitalize="off"
              autoCorrect="off"
              onFocus={handleCopyFieldFocus}
              aria-describedby="link-copy-status"
            />
            <div className="result-copy-row">
              <button type="button" className="btn btn-primary btn-large" onClick={handleCopyLink}>
                Copy link
              </button>
              <p
                id="link-copy-status"
                className={`copy-status${copied === 'copied' ? ' copy-status--copied' : copied === 'error' ? ' copy-status--error' : ''}`}
                role="status"
                aria-live="polite"
              >
                {copied === 'copied'
                  ? 'Link copied to your clipboard.'
                  : copied === 'error'
                    ? "Couldn't copy automatically. Select the link and copy it."
                    : 'The full link includes the key after the #.'}
              </p>
            </div>
          </div>

          <dl className="receipt">
            <div>
              <dt>Opens</dt>
              <dd>Once</dd>
            </div>
            <div>
              <dt>Expires</dt>
              <dd>
                <span>{formatExactDate(result.expiresAt)}</span>
                <span className="dd-sub">
                  {remaining !== null && remaining > 0
                    ? `In ${formatRemaining(remaining)}`
                    : 'Expiring now'}
                </span>
              </dd>
            </div>
            <div>
              <dt>Passphrase</dt>
              <dd>{result.requiresPassphrase ? 'Required' : 'Not set'}</dd>
            </div>
            <div>
              <dt>Recipients</dt>
              <dd>{formatRecipientCount(result.recipientCount)}</dd>
            </div>
          </dl>

          {result.requiresPassphrase ? (
            <div className="note note--calm">
              <strong>Passphrase required.</strong> Send it in a different message from the link —
              the link alone won&apos;t open the secret.
            </div>
          ) : (
            <div className="note note--warn">
              <strong>No passphrase set.</strong> Anyone who gets this link can open the secret
              until it&apos;s burned or expires. Send it over a channel you trust.
            </div>
          )}

          <button type="button" className="text-button" onClick={handleReset}>
            Create another burn link
          </button>
        </section>
      ) : (
        <section className="sheet create-sheet" aria-labelledby="create-title">
          <p className="sheet-kicker">New burn link</p>
          <h2 id="create-title" className="sheet-title">
            Seal a secret.
          </h2>
          <p className="sheet-lede">
            It becomes a one-time link. Only the first successful reveal opens it.
          </p>

          <form className="create-form" onSubmit={handleSubmit} noValidate>
            <div className="field">
              <div className="field-head">
                <label htmlFor="secret" className="field-label">
                  Secret
                </label>
                <span className="field-meta" aria-hidden="true">
                  {secret.length > 0 ? `${formatBytes(secretBytes)} / 16 KB` : '16 KB max'}
                </span>
              </div>
              <textarea
                id="secret"
                ref={secretRef}
                className="field-control"
                value={secret}
                onChange={(event) => {
                  setSecret(event.target.value);
                  clearFieldError('secret');
                }}
                placeholder="Paste an API key, password, connection string…"
                rows={5}
                spellCheck={false}
                autoCapitalize="off"
                autoCorrect="off"
                autoComplete="off"
                aria-invalid={Boolean(errors.secret)}
                aria-describedby={`secret-hint${errors.secret ? ' secret-error' : ''}`}
              />
              <p id="secret-hint" className="field-hint">
                Encrypted in this browser. Never stored as plain text.
              </p>
              {errors.secret && (
                <p id="secret-error" className="field-error">
                  {errors.secret}
                </p>
              )}
            </div>

            <div className="field">
              <div className="field-head">
                <label htmlFor="passphrase" className="field-label">
                  Passphrase
                </label>
                <span className="label-note">Optional, recommended</span>
              </div>
              <div className="input-wrap">
                <input
                  id="passphrase"
                  ref={passphraseRef}
                  className="field-control"
                  type={showPassphrase ? 'text' : 'password'}
                  value={passphrase}
                  onChange={(event) => {
                    setPassphrase(event.target.value);
                    clearFieldError('passphrase');
                  }}
                  placeholder="Enter a passphrase"
                  maxLength={MAX_PASSPHRASE_LENGTH}
                  autoComplete="off"
                  autoCapitalize="off"
                  autoCorrect="off"
                  spellCheck={false}
                  aria-invalid={Boolean(errors.passphrase)}
                  aria-describedby={`passphrase-hint${errors.passphrase ? ' passphrase-error' : ''}`}
                />
                <button
                  type="button"
                  className="input-action"
                  onClick={() => setShowPassphrase((visible) => !visible)}
                  aria-label={showPassphrase ? 'Hide passphrase' : 'Show passphrase'}
                  aria-pressed={showPassphrase}
                >
                  {showPassphrase ? 'Hide' : 'Show'}
                </button>
              </div>
              {passphrase.length === 0 ? (
                <p id="passphrase-hint" className="field-hint field-hint--warn">
                  No passphrase: anyone holding the link can open it. Add one and send it in a
                  different message from the link.
                </p>
              ) : (
                <p id="passphrase-hint" className="field-hint">
                  Needed to unlock the secret. Share it in a separate message from the link.
                </p>
              )}
              {errors.passphrase && (
                <p id="passphrase-error" className="field-error">
                  {errors.passphrase}
                </p>
              )}
            </div>

            <div className="field">
              <div className="field-head">
                <label htmlFor="recipients" className="field-label">
                  Recipient IDs
                </label>
                <span className="label-note">Optional</span>
              </div>
              <input
                id="recipients"
                ref={recipientsRef}
                className="field-control"
                type="text"
                value={recipientInput}
                onChange={(event) => {
                  setRecipientInput(event.target.value);
                  clearFieldError('recipients');
                }}
                placeholder="alex@acme.com, sam@acme.com"
                autoComplete="off"
                autoCapitalize="off"
                autoCorrect="off"
                spellCheck={false}
                aria-invalid={Boolean(errors.recipients)}
                aria-describedby={`recipients-hint${errors.recipients ? ' recipients-error' : ''}`}
              />
              <p
                id="recipients-hint"
                className={`field-hint${recipientPreview.error ? ' field-hint--error' : ''}`}
              >
                {recipientPreview.error ?? recipientCountHint(recipientPreview.ids.length)}
              </p>
              {errors.recipients && (
                <p id="recipients-error" className="field-error">
                  {errors.recipients}
                </p>
              )}
            </div>

            <fieldset className="field">
              <legend className="field-label">Expires after</legend>
              <div className="segmented">
                {EXPIRY_PRESETS.map((preset) => (
                  <label className="segmented-option" key={preset.id}>
                    <input
                      id={`expiry-${preset.id}`}
                      className="sr-only"
                      type="radio"
                      name="expiry"
                      value={preset.id}
                      checked={expiryChoice === preset.id}
                      onChange={handleExpiryChange}
                      aria-describedby={expiryDescribedBy}
                    />
                    <span className="segmented-label">{preset.label}</span>
                  </label>
                ))}
                <label className="segmented-option">
                  <input
                    id="expiry-custom"
                    className="sr-only"
                    type="radio"
                    name="expiry"
                    value="custom"
                    checked={expiryChoice === 'custom'}
                    onChange={handleExpiryChange}
                    aria-describedby={expiryDescribedBy}
                  />
                  <span className="segmented-label">Custom</span>
                </label>
              </div>

              {expiryChoice === 'custom' && (
                <div className="custom-expiry">
                  <input
                    ref={customExpiryRef}
                    id="custom-expiry"
                    className="field-control field-control--small"
                    type="number"
                    min={1}
                    step={1}
                    inputMode="numeric"
                    value={customValue}
                    onChange={(event) => {
                      setCustomValue(event.target.value);
                      clearFieldError('expiry');
                    }}
                    aria-label="Custom expiry amount"
                    aria-invalid={Boolean(errors.expiry)}
                    aria-describedby={expiryDescribedBy}
                  />
                  <select
                    className="field-control field-control--small"
                    value={customUnit}
                    onChange={(event) => {
                      setCustomUnit(event.target.value as CustomUnit);
                      clearFieldError('expiry');
                    }}
                    aria-label="Custom expiry unit"
                    aria-describedby={expiryDescribedBy}
                  >
                    <option value="minutes">minutes</option>
                    <option value="hours">hours</option>
                    <option value="days">days</option>
                  </select>
                </div>
              )}

              <p id="expiry-hint" className="field-hint">
                Unopened links are destroyed automatically. Between 1 minute and 30 days.
              </p>
              {errors.expiry && (
                <p id="expiry-error" className="field-error">
                  {errors.expiry}
                </p>
              )}
            </fieldset>

            {formError && (
              <div className="form-alert" role="alert">
                {formError}
              </div>
            )}

            <div className="submit-block">
              <button
                type="submit"
                className="btn btn-primary btn-large btn-full"
                disabled={submitting}
                aria-busy={submitting}
              >
                {submitting ? (
                  <>
                    <span className="spinner" aria-hidden="true" />
                    Sealing in your browser…
                  </>
                ) : (
                  'Create burn link'
                )}
              </button>
              <p className="privacy-note">
                Encryption happens on this device. BAR never receives the secret or passphrase.
              </p>
            </div>
          </form>
        </section>
      )}
    </div>
  );
}
