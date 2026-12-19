/**
 * Copy text with the async Clipboard API, falling back to a hidden textarea +
 * execCommand for older browsers or non-secure contexts. Returns success
 * instead of throwing so callers can show a calm inline status.
 */
export async function copyText(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // Permission denied or document not focused: try the fallback below.
  }

  try {
    const helper = document.createElement('textarea');
    helper.value = text;
    helper.setAttribute('readonly', '');
    helper.className = 'clipboard-helper';
    helper.setAttribute('aria-hidden', 'true');
    document.body.appendChild(helper);
    helper.focus();
    helper.select();
    const copied = document.execCommand('copy');
    helper.remove();
    return copied;
  } catch {
    return false;
  }
}
