/**
 * Injected into the TOP frame only (frameIds: [0]) via chrome.scripting.executeScript({ func }),
 * and only after the user picked a login. It must be self-contained (no imports, no closures):
 * Chrome serializes the function source.
 *
 * Refuses unless: it runs in the top frame, the page is https, and the page origin still equals
 * the origin the credentials were requested for (guards against a navigation in between).
 * Fills only visible, enabled, editable fields — never hidden "honeypot" inputs.
 */
export interface FillResult {
  filled: boolean;
  reason: 'ok' | 'not-top-frame' | 'not-https' | 'origin-changed' | 'no-password-field';
}

export function fillPage(expectedOrigin: string, username: string, password: string): FillResult {
  if (window.top !== window.self) return { filled: false, reason: 'not-top-frame' };
  if (location.protocol !== 'https:') return { filled: false, reason: 'not-https' };
  if (location.origin !== expectedOrigin) return { filled: false, reason: 'origin-changed' };

  const isVisible = (el: HTMLInputElement): boolean => {
    if (el.disabled || el.readOnly || el.type === 'hidden') return false;
    const rect = el.getBoundingClientRect();
    // A "1px" input still renders a few pixels with padding and border; real login fields are far larger.
    if (rect.width < 20 || rect.height < 10) return false;
    if (rect.bottom < 0 || rect.right < 0 || rect.top > innerHeight + scrollY + 2000 || rect.left > innerWidth + 2000) return false;
    for (let node: Element | null = el; node; node = node.parentElement) {
      const style = getComputedStyle(node);
      if (style.display === 'none' || style.visibility === 'hidden' || style.visibility === 'collapse' || Number(style.opacity) < 0.1) return false;
      if (node.getAttribute('aria-hidden') === 'true' || (node as HTMLElement).hidden || node.hasAttribute('inert')) return false;
    }
    return true;
  };

  const setValue = (el: HTMLInputElement, value: string): void => {
    el.focus();
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set;
    setter?.call(el, value);
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
  };

  const inputs = Array.from(document.querySelectorAll('input'));
  const passwordField = inputs.find((el) => el.type === 'password' && isVisible(el));
  if (!passwordField) return { filled: false, reason: 'no-password-field' };

  const scope = passwordField.form ?? document;
  const candidates = Array.from(scope.querySelectorAll('input')).filter(
    (el) => ['text', 'email', 'tel', ''].includes(el.type) && isVisible(el),
  );
  const before = candidates.filter((el) => el.compareDocumentPosition(passwordField) & Node.DOCUMENT_POSITION_FOLLOWING);
  const usernameField =
    candidates.find((el) => el.autocomplete === 'username') ?? before[before.length - 1] ?? null;

  if (usernameField && username) setValue(usernameField, username);
  setValue(passwordField, password);
  return { filled: true, reason: 'ok' };
}
