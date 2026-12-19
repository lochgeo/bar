import { useEffect, useRef } from 'react';

export function InfoDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  const dialogRef = useRef<HTMLDialogElement>(null);

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) {
      return;
    }
    if (open && !dialog.open) {
      dialog.showModal();
    } else if (!open && dialog.open) {
      dialog.close();
    }
  }, [open]);

  return (
    <dialog
      ref={dialogRef}
      className="info-dialog"
      aria-labelledby="info-title"
      onClose={onClose}
      onClick={(event) => {
        if (event.target === dialogRef.current) {
          onClose();
        }
      }}
    >
      <div className="info-sheet">
        <div className="info-head">
          <div>
            <p className="sheet-kicker">How BAR works</p>
            <h2 id="info-title" className="info-title">
              A locked box with the key in the link.
            </h2>
          </div>
          <button type="button" className="btn btn-quiet btn-small" onClick={onClose}>
            Close
          </button>
        </div>

        <ol className="info-steps">
          <li>
            <span className="step-num" aria-hidden="true">
              1
            </span>
            <div>
              <h3>Sealed on your device</h3>
              <p>
                Your browser encrypts the secret with AES-256-GCM. If you add a passphrase,
                Argon2id stretches it into a key and HKDF-SHA-256 mixes it with a random link key.
                The secret and the passphrase never leave this device in readable form.
              </p>
            </div>
          </li>
          <li>
            <span className="step-num" aria-hidden="true">
              2
            </span>
            <div>
              <h3>The key stays after the #</h3>
              <p>
                The decryption key sits in the fragment of the link, the part after{' '}
                <code>#</code>. Browsers never send fragments to the server. BAR stores only
                ciphertext and a few hashes, so a database copy is useless on its own.
              </p>
            </div>
          </li>
          <li>
            <span className="step-num" aria-hidden="true">
              3
            </span>
            <div>
              <h3>One read, then deleted</h3>
              <p>
                Opening the page spends nothing. A wrong passphrase or user ID does not burn the
                secret. Once the right person reveals it, the server returns the ciphertext once
                and deletes it in the same step.
              </p>
            </div>
          </li>
        </ol>

        <div className="info-note">
          <h3>What to know</h3>
          <p>
            Whoever opens the link first gets the secret. For anything sensitive, add a passphrase
            and send it in a different message from the link. Recipient IDs are checked by BAR, but
            they only prove identity when BAR runs behind your SSO or auth proxy. And once a secret
            is revealed, BAR cannot stop the recipient from copying it or taking a screenshot.
          </p>
        </div>
      </div>
    </dialog>
  );
}
