/**
 * OPTIONAL save-detection content script. Registered only after the user turns on "Offer to save
 * new logins" and grants the https://*/* permission. Runs in top frames of https pages only.
 * On form submission it hands the typed username/password to the extension, which keeps them in
 * memory-only session storage until the user chooses Save or Dismiss in the popup. Nothing is
 * filled or saved automatically.
 */
(() => {
  if (window.top !== window.self || location.protocol !== 'https:') return;

  const capture = (form: HTMLFormElement | null): void => {
    const scope: ParentNode = form ?? document;
    const password = Array.from(scope.querySelectorAll<HTMLInputElement>('input[type="password"]')).find((el) => el.value.length > 0);
    if (!password || password.value.length > 1024) return;
    const fields = Array.from(scope.querySelectorAll<HTMLInputElement>('input')).filter((el) => ['text', 'email', 'tel', ''].includes(el.type) && el.value.length > 0);
    const before = fields.filter((el) => el.compareDocumentPosition(password) & Node.DOCUMENT_POSITION_FOLLOWING);
    const username = (fields.find((el) => el.autocomplete === 'username') ?? before[before.length - 1])?.value ?? '';
    void chrome.runtime.sendMessage({ type: 'capture', origin: location.origin, username: username.slice(0, 4096), password: password.value });
  };

  document.addEventListener('submit', (event) => capture(event.target instanceof HTMLFormElement ? event.target : null), true);
})();
