// Approver token (APPROVER_TOKENS) shared by every dashboard control that needs it: the remediation
// panel, the system mode dropdown and the chaos page.
//
// The token is kept only in this tab's sessionStorage (gone when the tab closes) and is only ever
// sent as an "Authorization: Bearer" header by lib/api.js. It is never put in a URL, a request
// body, a log line or an error message.

export const TOKEN_KEY = 'autofixops.approverToken';

function tabStorage() {
  try {
    return typeof window !== 'undefined' ? window.sessionStorage : null;
  } catch {
    return null;   // storage blocked (private mode, sandboxed frame)
  }
}

/** The stored token, or '' when there is none or storage is unavailable. */
export function readToken(storage = tabStorage()) {
  try {
    return (storage && storage.getItem(TOKEN_KEY)) || '';
  } catch {
    return '';
  }
}

/** Stores the token for this tab. Returns false when it could only be kept in memory. */
export function saveToken(value, storage = tabStorage()) {
  try {
    if (!storage) return false;
    storage.setItem(TOKEN_KEY, value || '');
    return true;
  } catch {
    return false;   // private mode: the caller keeps it in component state only
  }
}

/** True for the API's 401 (no token sent, or one it does not accept). */
export function isApproverAuthError(error) {
  return Boolean(error) && (error.status === 401 || /APPROVER_AUTH_REQUIRED/.test(String(error.message || '')));
}

export const APPROVER_AUTH_MESSAGE =
  'Approver token missing or not accepted. Enter the approver token and try again. Nothing was changed.';

/** What to show for a failed request: a fixed message for auth failures, otherwise the API's own text. */
export function requestErrorMessage(error) {
  if (isApproverAuthError(error)) return APPROVER_AUTH_MESSAGE;
  return (error && error.message) || 'Request failed';
}

/** True when the API requires an approver token and none has been entered: do not send the request. */
export function tokenMissing(authRequired, token) {
  return authRequired === true && !String(token || '').trim();
}
