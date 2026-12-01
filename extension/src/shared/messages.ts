export type PopupRequest =
  | { type: 'state'; tabId: number }
  | { type: 'fill'; tabId: number; ref: string }
  | { type: 'pair-start' }
  | { type: 'pair-confirm' }
  | { type: 'pair-cancel' }
  | { type: 'unpair' }
  | { type: 'generate' }
  | { type: 'save'; tabId: number; username: string; password: string; title?: string }
  | { type: 'capture-save'; tabId: number }
  | { type: 'capture-dismiss'; tabId: number }
  | { type: 'set-capture'; enabled: boolean };

export interface PopupState {
  paired: boolean;
  reachable: boolean;
  locked: boolean;
  /** https origin of the active tab, or null if it can never be filled. */
  origin: string | null;
  logins: { ref: string; title: string; username: string }[];
  captureEnabled: boolean;
  captured: { username: string } | null;
}
