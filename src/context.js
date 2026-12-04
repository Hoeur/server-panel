// Per-request context (AsyncLocalStorage) so low-level helpers (e.g. sudo in ssh.js)
// can flag things on the current API request without threading `req` everywhere.
import { AsyncLocalStorage } from 'node:async_hooks';

export const requestContext = new AsyncLocalStorage();

/** Mark that the current request ran a command with sudo on `serverId`. */
export function markSudo(serverId) {
  const store = requestContext.getStore();
  if (store) { store.sudo = true; store.sudoServers = [...new Set([...(store.sudoServers || []), serverId])]; }
}
