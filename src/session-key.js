/** Persistent 32-byte HMAC key for OIDC state and browser-session cookies. */
import { randomBytes } from 'node:crypto'

/** Credential record owned by this plugin: `<scope>/<id>` in DSH credentials. */
export const SESSION_RECORD_KEY = 'dsh-oidc/browser-session'

const RECORD_VERSION = 1
const KEY_BYTES = 32
const BASE64URL = /^[A-Za-z0-9_-]+$/u
const CORRUPT_MESSAGE = 'dsh-oidc: the dsh-oidc/browser-session credential record is corrupt or unsupported; delete the whole dsh-oidc/browser-session entry under records: in the DSH credentials file (default $DSH_HOME/.credentials.yaml) to rotate the signing key (all sessions will be signed out)'

function corruptError() {
  return new Error(CORRUPT_MESSAGE)
}

function decodeBase64Url(value) {
  if (typeof value !== 'string' || value.length === 0 || !BASE64URL.test(value)) return undefined
  const bytes = Buffer.from(value, 'base64url')
  return bytes.toString('base64url') === value ? bytes : undefined
}

/**
 * Read and validate the persisted signing key from one credential record.
 * @param record - stored `<scope>/<id>` record, or undefined when none is stored.
 * @returns the 32-byte key, or undefined when no record is stored.
 * @throws when the record exists but its format or key length is unsupported.
 */
export function readSessionKey(record) {
  if (record === undefined) return undefined
  if (record === null || typeof record !== 'object' || Array.isArray(record)) throw corruptError()
  const payload = record.payload
  if (record.kind !== 'grant'
    || payload === null
    || typeof payload !== 'object'
    || Array.isArray(payload)
    || Object.keys(payload).length !== 2
    || payload.version !== RECORD_VERSION
    || typeof payload.secret !== 'string') {
    throw corruptError()
  }
  const key = decodeBase64Url(payload.secret)
  if (key === undefined || key.byteLength !== KEY_BYTES) throw corruptError()
  return key
}

/**
 * Load the persisted signing key, atomically creating it on first activation.
 * An existing key is never replaced, so sessions survive plugin and process
 * restarts. A corrupt record or an unwritable provider fails activation instead
 * of silently rotating the key.
 * @param credentials - mounted DSH credentials service.
 * @returns the 32-byte signing key.
 * @throws when credentials are unavailable, the record is corrupt, or the provider cannot persist a new key.
 */
export async function loadSessionKey(credentials) {
  if (credentials === undefined) {
    throw new Error('dsh-oidc: the credentials service is unavailable; a writable DSH credentials provider is required to persist the browser-session signing key')
  }

  let stored
  try {
    stored = await credentials.modifyRecord(SESSION_RECORD_KEY, (current) => {
      if (current !== undefined) {
        // Validate an existing record but leave it untouched: never rotate a
        // working key just because the plugin reloaded.
        readSessionKey(current)
        return Promise.resolve(undefined)
      }
      return Promise.resolve({
        kind: 'grant',
        payload: {
          version: RECORD_VERSION,
          secret: randomBytes(KEY_BYTES).toString('base64url'),
        },
      })
    })
  } catch (error) {
    // Our own corrupt-record error is already actionable; anything from the
    // provider is wrapped so the activation failure names the dependency.
    if (error instanceof Error && error.message.startsWith('dsh-oidc:')) throw error
    const reason = error instanceof Error ? error.message : String(error)
    throw new Error(`dsh-oidc: cannot load the browser-session signing key from DSH credentials: ${reason}`, { cause: error })
  }

  const key = readSessionKey(stored)
  if (key === undefined) {
    throw new Error('dsh-oidc: DSH credentials did not persist the browser-session signing key; configure a writable credential provider')
  }
  return key
}
