import assert from 'node:assert/strict'
import test from 'node:test'
import {
  SESSION_RECORD_KEY,
  loadSessionKey,
  readSessionKey,
} from '../src/session-key.js'

// Hand-derived 32 bytes (0x00..0x1f) in unpadded base64url.
const SECRET = 'AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8'
const SECRET_HEX = '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f'

function validRecord() {
  return { kind: 'grant', payload: { version: 1, secret: SECRET } }
}

function memoryCredentials(initialRecords = {}) {
  const records = new Map(Object.entries(initialRecords))
  const writes = []
  return {
    records,
    writes,
    async modifyRecord(key, mutate) {
      const current = records.get(key)
      const next = await mutate(current)
      if (next === undefined) return current
      writes.push({ key, record: next })
      records.set(key, next)
      return next
    },
  }
}

test('creates one 32-byte key record and reuses it on the next activation', async () => {
  const credentials = memoryCredentials()

  const first = await loadSessionKey(credentials)
  assert.equal(first.byteLength, 32)
  assert.equal(credentials.writes.length, 1)
  assert.equal(credentials.writes[0].key, SESSION_RECORD_KEY)
  assert.equal(credentials.writes[0].key, 'dsh-oidc/browser-session')

  const record = credentials.records.get(SESSION_RECORD_KEY)
  assert.equal(record.kind, 'grant')
  assert.equal(record.payload.version, 1)
  assert.match(record.payload.secret, /^[A-Za-z0-9_-]{43}$/u)

  const second = await loadSessionKey(credentials)
  assert.deepEqual(second, first)
  assert.equal(credentials.writes.length, 1)
})

test('loads an existing valid key without rewriting the record', async () => {
  const credentials = memoryCredentials({ [SESSION_RECORD_KEY]: validRecord() })

  const key = await loadSessionKey(credentials)
  assert.equal(key.toString('hex'), SECRET_HEX)
  assert.equal(credentials.writes.length, 0)
  assert.deepEqual(credentials.records.get(SESSION_RECORD_KEY), validRecord())
})

test('readSessionKey returns undefined when no record is stored', () => {
  assert.equal(readSessionKey(undefined), undefined)
})

const CORRUPT_RECORDS = [
  ['an api-key record', { kind: 'api-key', key: SECRET }],
  ['a null payload', { kind: 'grant', payload: null }],
  ['an array payload', { kind: 'grant', payload: [1] }],
  ['an unsupported version', { kind: 'grant', payload: { version: 2, secret: SECRET } }],
  ['a non-string secret', { kind: 'grant', payload: { version: 1, secret: 42 } }],
  ['an invalid base64url secret', { kind: 'grant', payload: { version: 1, secret: 'not base64url!' } }],
  ['a 31-byte secret', { kind: 'grant', payload: { version: 1, secret: 'AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHg' } }],
  ['an extra payload field', { kind: 'grant', payload: { version: 1, secret: SECRET, extra: true } }],
]

for (const [name, record] of CORRUPT_RECORDS) {
  test(`rejects ${name} without overwriting it`, async () => {
    const credentials = memoryCredentials({ [SESSION_RECORD_KEY]: record })

    await assert.rejects(loadSessionKey(credentials), (error) => {
      assert.match(error.message, /dsh-oidc: the dsh-oidc\/browser-session credential record is corrupt or unsupported/u)
      assert.match(error.message, /records:/u)
      assert.match(error.message, /\$DSH_HOME\/\.credentials\.yaml/u)
      return true
    })
    assert.equal(credentials.writes.length, 0)
    assert.deepEqual(credentials.records.get(SESSION_RECORD_KEY), record)
  })
}

test('wraps a credential-provider failure and keeps its cause', async () => {
  const failure = new Error('credential store is read-only')
  const credentials = {
    async modifyRecord() {
      throw failure
    },
  }

  await assert.rejects(loadSessionKey(credentials), (error) => {
    assert.match(error.message, /dsh-oidc: cannot load the browser-session signing key from DSH credentials: credential store is read-only/u)
    assert.equal(error.cause, failure)
    return true
  })
})

test('fails when the provider does not persist the key', async () => {
  const credentials = {
    async modifyRecord() {
      return undefined
    },
  }

  await assert.rejects(
    loadSessionKey(credentials),
    /dsh-oidc: DSH credentials did not persist the browser-session signing key/u,
  )
})

test('fails with an actionable error when no credentials service is mounted', async () => {
  await assert.rejects(
    loadSessionKey(undefined),
    /dsh-oidc: the credentials service is unavailable; a writable DSH credentials provider is required/u,
  )
})
