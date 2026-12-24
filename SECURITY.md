# Security notes — `VD\PHPHelper\Security` and related helpers

This document records the cryptographic contract of the library and the security-relevant behavior
of the other helpers. Tests are the PHPUnit suite (`composer test`); the crypto tests live in
`tests/SecurityTest.php`, `tests/SecurityKeysTest.php` and `tests/SecurityFileEncryptionTest.php`,
and the token, code, TOTP, webhook and PKCE tests in `tests/Security*Test.php` next to them
(`SecuritySignedTokenTest`, `SecurityTotpTest`, `SecurityWebhookPkceTest`, …).

> **Breaking changes** were made deliberately — the library is not consumed by any production
> project, so signatures, formats and behavior changed wherever that closed a real weakness.

## Keys

Everything below is only as strong as the master key and where it is kept.

**Make keys with `Security::generateKey()`** (base64 of 32 random bytes) and load them with
`Security::keyFromBase64()` or `Keyring::fromBase64()`, which accept exactly 32 bytes. Every method
also accepts any string of at least 32 bytes, but a passphrase typed by a person is weak: HKDF is
fast and adds no strength, so it can be brute-forced offline from a single ciphertext.

```bash
php -r "echo base64_encode(random_bytes(32)), PHP_EOL;"   # same as Security::generateKey()
```

```php
$keys = Keyring::fromBase64(getenv('APP_CRYPTO_KEY'), getenv('APP_CRYPTO_KEY_OLD'));
```

**Where to keep it**
- In an environment variable or a file outside the web root, readable only by the application's
  user. Never in the repository, never in the database or its backups — encryption at rest
  protects a leaked dump or backup only while the key is not in it.
- With an **offline copy** (a password manager or vault). A lost key means the data is lost: there
  is no recovery.
- Encryption at rest does **not** protect against an attacker who controls the application server:
  the key is there. Keep the database user of the application on the least privileges it needs,
  which also limits what an SQL injection can write (see *Replay*).

**Key ids.** `Security::keyId($key)` is a 16-hex fingerprint of a key (HKDF, info `key-id`); it
reveals nothing about the key. Given a `Keyring` it returns the id of the current key. The DB and
local envelopes and the v3 file header carry the id of the key that wrote them. About one key in
2,000 gets an id made only of decimal digits, which PHP turns into an **int** when it is an array
key: `Keyring::ids()` and `currentId()` always give strings, but the keys of `Keyring::all()`,
`generateSearchHashes()` and `signedTokenKeys()` may be ints — compare them as `(string) $id`.

**Hygiene.** Every key and plaintext parameter is marked `#[\SensitiveParameter]` — in the public
methods and in the private helpers they hand the value to, so the frame that throws (a refused
array, a disk-full write) is redacted too. A `Keyring` shows only its key ids in
`var_dump()`/`print_r()` and cannot be serialized; do not `var_export()` it (PHP offers no hook to
hide private properties there). Note that `zend.exception_ignore_args=Off` (the development default)
is what puts arguments into traces at all; in production keep it `On`.

### Key rotation — `Keyring`

A `Keyring` holds one **current** key, used for every encryption, and any number of **previous**
keys, used only to decrypt what they wrote. Every method that takes `$key` accepts a plain string
(a keyring of one) or a `Keyring`.

1. Generate a new key and deploy `Keyring::fromBase64(NEW, OLD)`. From then on everything new is
   written under NEW and everything old still reads.
2. Migrate what is still under OLD:
   - **DB values** — the envelope says which key wrote it:
     ```php
     $rows = $db->fetchAll("SELECT id, cpf_enc FROM users WHERE cpf_enc NOT LIKE ?", ['v2:' . $keys->currentId() . ':%']);
     foreach ($rows as $row) {
         $aad = Security::dbContext('users', 'cpf', $row['id']);
         $db->execute('UPDATE users SET cpf_enc = ? WHERE id = ?', [Security::reencryptDataDB($row['cpf_enc'], $keys, $aad), $row['id']]);
     }
     ```
   - **Blind indexes** — recompute each row's hash with the current key (decrypt the value, then
     `generateSearchHash`). While that runs, search with every key:
     `WHERE email_hash IN (...Security::generateSearchHashes($email, $keys))`.
   - **Files** — a v3 file names its key in its header: `Security::fileKeyId($path)` reads it
     without decrypting. Re-encrypt every file whose id is not `$keys->currentId()`
     (`decryptFile` with the keyring, then `encryptFile`).
   - **Cross-platform values** carry no key id (the format is aes-bridge's): `decryptCrossPlatform`
     tries each key of the keyring. Re-encrypt them and keep track of which ones are done.
   - **Local values** (`encryptLocal`) are usually short-lived tokens: let them expire, or
     re-encrypt them like DB values.
3. When nothing is left under OLD, remove it from the keyring and destroy it.

## Cryptographic contract

- **Keys are >= 32 bytes.** HKDF cannot add entropy, so the AES-256 paths require a 32-byte master
  key. Derivation is HKDF-SHA256 with **per-domain** `info` labels (`db-cell`, `file-v3`, `local`,
  `search-hash`, `signed-token|…`, `csrf-token|…`, …) so unrelated subsystems never share a key.
  The public `deriveSubkey()` uses `subkey|{length}|{purpose}`, a prefix no internal label has and
  nothing else uses, so no purpose reproduces an internal key (see *Subkeys*).
- **A salt names exactly one key.** A salt is a label, not a secret: at most 64 bytes and no NUL
  byte, on every method. HKDF-Extract is HMAC keyed with the salt, and HMAC NUL-pads a short key and
  hashes a long one, so `"s"` and `"s\0"` (and `S` and `SHA-256(S)` past 64 bytes) would otherwise
  derive the same key — and a file header could be rewritten in dozens of equivalent spellings.
- **Randomness fails closed.** Nonces come from `random_bytes()` with no weak fallback; if no strong
  RNG is available the call throws instead of encrypting with a predictable nonce.
- **Decryption of a tampered/relocated value THROWS.** It never returns a value a caller could
  mistake for success. This includes `decryptCrossPlatform` (aes-bridge itself returns `""` on an
  authentication failure; the library parses the format itself and throws instead).
- **Envelopes are canonical.** The base64 of a DB or local envelope must be exactly what the
  library emitted: whitespace, missing padding and non-zero padding bits — which PHP's strict
  decoder tolerates — are refused, so one ciphertext has one stored spelling and an equality check
  on the stored text cannot be fooled by a rewritten-but-equivalent value.
- **`null` is "no value"; `""` is a value.** `null` passes through every encrypt/decrypt method
  unchanged — **unauthenticated**: nothing checks a null against its context, key or version. An
  empty string is **encrypted like any other value**, so no method ever produces `""` — and
  decrypting `""` **throws** (`Empty value: …`). A column someone blanked to `''` is therefore
  detected; a column someone set to **NULL is not** (see *Replay*).
- **Non-scalar input is refused.** Arrays and plain objects throw `InvalidArgumentException` instead
  of being encrypted (or blind-indexed) as the literal text `"Array"`.

### Field encryption — `encryptDataDB` / `decryptDataDB`

AES-256-GCM with a **required AAD** binding each value to its location, and a self-describing
envelope `"v2:{key id}:" + base64(iv || tag || ciphertext)`. The version, the key id and the AAD are
all authenticated (GCM AAD `v2|{key id}|{aad}`). Envelopes of the earlier `v1` format are no longer
read.

Build the AAD with **`Security::dbContext($table, $column, $rowId, $version = null)`**: one
canonical, unambiguous form (hand-built strings like `"a.b:c"` collide when a name contains a
separator, and two code paths formatting the same cell differently cannot decrypt each other's
values).

```php
$aad = Security::dbContext('users', 'cpf', $userId);
$ct  = Security::encryptDataDB($cpf, $keys, $aad, $userSalt);
$pt  = Security::decryptDataDB($ct, $keys, $aad, $userSalt);
```

Without the AAD, a valid ciphertext could be copied from one row/column to another and still
decrypt. An empty AAD is rejected. Use the **same** salt on both sides. The AAD must not include
anything that changes over the row's life other than the version (not an e-mail, not a status), or
the value stops decrypting when it changes. The row id must be a string or an int: a float is
refused rather than coerced (`1.5` would have silently become row `"1"`, and two rows would have
shared one context), and so is a bool.

#### Replay — and the version in the AAD

GCM proves that a value is **genuine and belongs to this cell**. It cannot prove that it is the
**latest** value of that cell. An attacker who can write to the database — through an SQL
injection, a leaked database account, a restored backup — but does not have the key can put back
an **older genuine value** of the same cell, and it decrypts:

1. Monday: the attacker's wallet holds R$ 1.000. Through the injection they read their own row and
   save `balance_enc` (`v2:…:Ab3…`).
2. Tuesday: they spend it all; the application writes a new `balance_enc` (R$ 0).
3. Wednesday: `UPDATE wallets SET balance_enc = 'v2:…:Ab3…' WHERE id = 42`.
4. The application decrypts it: same key, same cell, valid tag → `"1000.00"`. Repeat at will.

What the attacker still cannot do: copy another user's balance into their row (another row id is
another AAD → exception), or invent a value (no key). Replay is limited to values that already
existed **in that cell** — and without encryption they could simply write any number. It only
matters for fields where an old value is worth something: balances and limits, roles and
permissions, a revoked 2FA secret, a rotated token.

What the attacker **can** also do, and no version stops: set the cell to **NULL**. `null` is "no
value" and is never authenticated, so a nulled `totp_secret_enc` reads back as "2FA not set up". For
a value whose absence is itself a decision, make the column `NOT NULL` and encrypt an explicit
"none" sentinel instead of storing NULL.

**Level 1 — a version in the AAD.** Keep a version column next to the protected value, increment it
on every write, and bind it with `dbContext(..., $version)`. The version is an ordinary column of
the same row, so you read it together with the value:

```php
// Read
$row = $db->fetch('SELECT id, balance_enc, balance_version FROM wallets WHERE id = ?', [$id]);
$balance = Security::decryptDataDB(
    $row['balance_enc'], $keys,
    Security::dbContext('wallets', 'balance', $row['id'], $row['balance_version'])
);

// Write: the next version, and only if nobody else wrote in between (optimistic locking)
$next = $row['balance_version'] + 1;
$enc  = Security::encryptDataDB($newBalance, $keys, Security::dbContext('wallets', 'balance', $row['id'], $next));
$db->execute(
    'UPDATE wallets SET balance_enc = ?, balance_version = ? WHERE id = ? AND balance_version = ?',
    [$enc, $next, $row['id'], $row['balance_version']]
); // 0 rows affected: someone else wrote first — reload and retry

// Insert: start at version 1
```

Now step 3 above fails: the saved value was bound to version 7, the row is at version 8. Prefer one
version column **per protected value** (`balance_version`); if several encrypted columns share one
row version, every one of them must be re-encrypted (`Security::reencryptDataDB($value, $keys,
$oldAad, $newAad)`) whenever it moves.

**What level 1 does not stop:** an attacker who writes the old version number back as well restores
a consistent old row, and it decrypts. Both columns live in the database they control.

**Level 2 — the latest version outside the database.** Keep the latest version of each protected
value somewhere the database attacker cannot write (a store with separate credentials) and refuse
a row whose version is lower on read. This detects a full rollback, at the cost of keeping the two
in step.

**Level 3 — for money and permissions, do not store a value that changes.** Keep an append-only
ledger (one encrypted row per movement, AAD bound to the movement's own id) and compute the balance
from it; give the application's database user only `INSERT`/`SELECT` on that table. An injection can
then neither delete a debit nor forge a credit (no key), nor re-insert an old credit (its id already
exists, and under a new id its AAD no longer matches).

### Blind index — `generateSearchHash`

Keyed HMAC-SHA256 over an HKDF-derived subkey → 64 hex chars, deterministic. Use a **fixed** salt
per index domain (equal input must map to equal hash for lookup/uniqueness):

```php
$hash = Security::generateSearchHash($normalizedEmail, $keys); // current key; salt "" = stable
```

Being deterministic, it reveals which rows share a value — inherent to any blind index. Normalize
the input (case, spaces, masks) before hashing, or equal values will not match.

**A blind index is not authenticated.** Someone who can write to the database can copy the victim's
hash into their own row, and a lookup by the victim's e-mail then returns the attacker's row. Two
defenses, both on the application side:
- Put a **`UNIQUE`** constraint on the hash column of a unique field (e-mail, CPF): the copy then
  collides with the victim's row.
- After a lookup, **decrypt the value and compare** it with what was searched:
  ```php
  $row = $db->fetch('SELECT id, email_enc FROM users WHERE email_hash = ?', [Security::generateSearchHash($email, $keys)]);
  if ($row !== null && !hash_equals($email, Security::decryptDataDB($row['email_enc'], $keys, Security::dbContext('users', 'email', $row['id'])))) {
      throw new RuntimeException('Blind index does not match the stored value');
  }
  ```

### Form tokens — `generateFormToken` / `verifyFormToken`

A form token is `"{unix time}.{HMAC}"`: the search hash of the time under your key, with the
purpose as its salt. It proves the submission came through a page you rendered, not too fast and
not too long ago, with nothing stored on the server. `verifyFormToken` tries every key of the
keyring (pages rendered before a rotation still verify), compares with `hash_equals`, and answers
FALSE for anything a client can send; only the caller's mistakes (a short key, a bad purpose or
age range) throw.

- **It is not a session-bound CSRF token.** Anyone can load the page and take a fresh token: it
  stops scripts that post without the page, bots faster than a person and stale pages, not a
  determined client. Pair it with `HTTP::isSameSiteRequest` (foreign pages) and a `RateLimiter`.
  For a logged-in user, use `generateCsrfToken` (*CSRF tokens* below).
- **One purpose per form** (`'contact'`, `'signup'`), so a token taken from one form does not
  verify on another. Never the empty purpose: that is the salt of every plain search hash.

### Subkeys — `deriveSubkey`

`deriveSubkey($key, $purpose, $length = 32)` gives another component its **own** key, so the
master key is never handed out (a service that signs webhooks, a cache that encrypts its entries;
a verifier of signed tokens gets `signedTokenKeys()` instead):

```
subkey = HKDF-SHA256(IKM = master key, salt = "" (empty), info = "subkey|{length}|{purpose}", L = length)
```

- The length is part of the info, so a 16-byte and a 32-byte subkey of one purpose are unrelated
  (plain HKDF makes the shorter one a prefix of the longer one).
- **Domain separation.** No derivation the class does internally (`key-id`, `search-hash`,
  `db-cell`, `local`, `derived-key`, `file-v3|…`, `signed-token|…`, `csrf-token|…`) has an info
  starting with `subkey|`, and `deriveSubkey` is the only derivation that uses that prefix, so no
  purpose — any text at all — and no length can reproduce an internal key. There are no reserved
  purposes. `tests/SecuritySignedTokenTest.php` checks this directly, and reads from the source of
  `src/Security.php` every call by name to HKDF (`hash_hkdf` or the private `deriveKey`, in any
  case, qualified or not: the method it is in and its info, constants resolved) and to an HMAC, a
  hash or another KDF primitive (with what it is keyed with). It also refuses, there and in the
  rest of `src/`, any reference to `deriveSubkey` but its definition, a KDF named in a string or
  aliased, and an HKDF call whose info it cannot read. So a derivation added later and called by
  its name fails the test until it has been checked; a function name assembled at run time is not
  seen.
- Purpose: 1 to 128 bytes, no NUL; used as raw bytes, so keep it ASCII if another language derives
  it too. Length: 16 to 64 bytes. The result is raw bytes: base64- or hex-encode it to hand it over.
- **A subkey is never a token key.** To let another service verify `signToken` tokens, hand it
  `signedTokenKeys()` (see *Signed tokens*), not a subkey.
- It derives from the **current** key of a keyring. For the subkey under a previous key, pass that
  key: `Security::deriveSubkey($keys->get($oldId), $purpose)`.

### Signed tokens — `signToken` / `verifyToken`

A stateless, expiring token carrying claims, verifiable by a service that holds only the token
key of its purpose, never the master key. **This format is a contract** (it is verified by
JavaScript elsewhere):

```
token     = "v1." kid "." payload "." sig
kid       = Security::keyId(master key that signed)            16 lowercase hex
payload   = base64url_nopad( canonicalJson( claims + {"iat": now, "exp": now + ttl} ) )
sig       = base64url_nopad( HMAC-SHA256( key = token key, message = ASCII "v1." kid "." payload ) )
token key = HKDF-SHA256(master key, salt "", info "signed-token|{purpose}", 32)
          = Security::signedTokenKeys(master key, purpose)[kid]
```

The token key is an internal key, outside `deriveSubkey`'s `subkey|` namespace: no subkey of any
purpose is a token key.

- `base64url_nopad` is RFC 4648 section 5 (`-` and `_`) without `=`. The JSON is
  `Parser::canonicalJson()` (RFC 8785, sorted keys, no whitespace, no floats); `iat`/`exp` are unix
  seconds set by the library — claims that carry them are refused — and `exp` stays within 2^53 − 1.
- **A token is valid while `iat − leeway <= now < exp + leeway`.** `verifyToken` returns the claims
  (`iat` and `exp` included) or `null`, never an exception for what a client sends; only the
  caller's mistakes throw (short key, bad purpose, negative leeway).
- **The MAC is checked before the JSON is decoded**, by comparing the expected signature TEXT with
  `hash_equals`: the 43rd character of a signature carries 2 unused bits, and comparing text (not
  decoded bytes) leaves one accepted spelling per token.
- **Length cap: 4096 bytes.** `verifyToken` refuses a longer token before any work, and `signToken`
  refuses to make one. The claims nest at most 512 levels (`canonicalJson`'s limit), and
  `verifyToken` reads every such payload back: `signToken` never issues a token a verifier drops.
- **Purpose**: the rules of `generateFormToken`'s purpose (1 to 64 bytes, no NUL). A token made for
  one purpose never verifies for another: another purpose is another token key.
- **Rotation**: the kid names the master key, so a `Keyring` verifies tokens signed before a
  rotation with `get($kid)` for as long as the old key stays in it.
- **Signed, not encrypted**: the claims are readable by whoever holds the token. Put identifiers in
  them, not secrets or personal data. Not a JWT (no header, no algorithm to negotiate), and it
  cannot be revoked before `exp`: keep TTLs short and keep server-side state for what must be
  revocable.

**Handing a verifier its keys.** `Security::signedTokenKeys($keys, $purpose)` returns
`kid => token key` (raw 32 bytes) for **every** key of the keyring, current first, so tokens signed
before a rotation keep verifying on the other side too. Hand the map over hex-encoded, as JSON, and
hand it over again after every rotation:

```php
use VD\PHPHelper\Security;

// $keys: your Keyring (or master key). json_encode() writes every kid as a string.
$edgeKeys = json_encode(array_map('bin2hex', Security::signedTokenKeys($keys, 'session')), JSON_THROW_ON_ERROR);
// {"<kid>":"<64 hex>", ...} — configure it on the edge service as a secret
```

- **A token key also signs.** The MAC is symmetric: whoever holds the key of a kid can issue
  tokens of that purpose that `verifyToken` accepts. Treat the map as a secret, give each service
  only the purposes it verifies, and never ship it in code sent to a browser.
- An all-digit kid is an `int` key of the PHP array (see *Key ids*); compare with
  `(string) $kid`. `json_encode` writes it back as a string.

**Verifying in JavaScript (WebCrypto)** — Cloudflare Workers, Deno, Node 18+ (a server-side
runtime: the key must not reach a browser):

```js
// edgeKeys: the JSON handed over above, parsed: { "<kid>": "<64 hex>", ... }. Returns the claims or null.
const b64url = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes)))
  .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64url = (s) => Uint8Array.from(
  atob(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - s.length % 4) % 4)), (c) => c.charCodeAt(0));
const hexToBytes = (hex) => {                       // a bad configured key throws: never a token's fault
  if (typeof hex !== 'string' || !/^[0-9a-f]{64}$/.test(hex)) throw new Error('a token key is 64 lowercase hex characters');
  return Uint8Array.from(hex.match(/../g), (pair) => parseInt(pair, 16));
};

async function verifyToken(token, edgeKeys, now = Math.floor(Date.now() / 1000), leeway = 0) {
  if (typeof token !== 'string' || token.length > 4096) return null;
  const m = /^v1\.([0-9a-f]{16})\.([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]{43})$/.exec(token);
  if (!m || !Object.hasOwn(edgeKeys, m[1])) return null;
  const key = await crypto.subtle.importKey('raw', hexToBytes(edgeKeys[m[1]]), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const expected = b64url(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(`v1.${m[1]}.${m[2]}`)));
  let diff = 0;                                     // constant-time comparison of the signature text
  for (let i = 0; i < 43; i++) diff |= expected.charCodeAt(i) ^ m[3].charCodeAt(i);
  if (diff !== 0) return null;
  let claims;                                       // only now is the payload decoded
  try { claims = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(unb64url(m[2]))); } catch { return null; }
  if (claims === null || typeof claims !== 'object' || Array.isArray(claims)) return null;
  if (!Number.isSafeInteger(claims.iat) || !Number.isSafeInteger(claims.exp)) return null;
  if (claims.iat > now + leeway || now >= claims.exp + leeway) return null;
  return claims;
}
```

When `node` (18+) is installed, the suite reads both code blocks above out of this file and runs
them exactly as written: the PHP block makes the map, and the JavaScript block verifies tokens made
by PHP with it.

**Test vector** (asserted in `tests/SecuritySignedTokenTest.php`):

| | |
|---|---|
| master key | 32 bytes, each ASCII `k` (0x6b) |
| kid (`keyId`) | `0735d1be7e009715` |
| purpose | `session` → HKDF info `signed-token\|session`, empty salt, 32 bytes |
| token key (hex) | `56069a7daee9a47c242b9353851227bfe2a191278f8bf61ee38c414bf985afec` |
| handed-over map | `{"0735d1be7e009715":"56069a7daee9a47c242b9353851227bfe2a191278f8bf61ee38c414bf985afec"}` |
| claims, now, TTL | `{"sub":"user-42","role":"editor"}`, `1700000000`, `3600` |
| payload JSON | `{"exp":1700003600,"iat":1700000000,"role":"editor","sub":"user-42"}` |
| token | `v1.0735d1be7e009715.eyJleHAiOjE3MDAwMDM2MDAsImlhdCI6MTcwMDAwMDAwMCwicm9sZSI6ImVkaXRvciIsInN1YiI6InVzZXItNDIifQ.TzrN8SImVDbAwRKKsEKbUVv5uQ92I2Ae7AEFl6TkO6g` |
| valid for | `1700000000 <= now < 1700003600` |

### CSRF tokens — `generateCsrfToken` / `verifyCsrfToken`

OWASP's **signed double-submit** pattern: a token bound to the user's session, put in the page (a
hidden field, a `<meta>` for `fetch()`), and checked on every state-changing request.

- It is a signed token of the format above whose claims are `iat`, `exp` (`iat` + one week) and a
  random nonce `n` (16 bytes), signed with `HKDF-SHA256(master key, salt "", info "csrf-token|" .
  hex(SHA-256(session id)), 32)` — an internal key: never handed out, and no `deriveSubkey` purpose
  reproduces it. The session id is only an input of the key derivation: **the token does not
  reveal it** (it ends up in HTML), and **another session id is another key**, so the token fails
  for any other session. The nonce makes every token different, which also defeats BREACH-style
  compression attacks on pages that reflect input.
- `verifyCsrfToken($token, $sessionId, $keys, $maxAgeSeconds = 43200)` accepts a token at most
  `$maxAgeSeconds` old (1 to 604800, inclusive; the one-week `exp` in the token is exclusive), never
  from the future, under any key of the keyring; FALSE for anything a client sends.
- **Versus form tokens**: anyone can load a page and obtain a valid `generateFormToken` token, so it
  only proves "through the page, not too fast, not too old". A CSRF token proves the request comes
  from a page rendered for **this session**, which a foreign site cannot obtain.
- Regenerating the session id (as you should at login) invalidates the tokens issued before it:
  render fresh ones. An empty session id (no session started) throws.

### Opaque tokens — `generateToken` / `isWellFormedToken`

API keys, personal access tokens, reset and confirmation links: `{prefix}{random}{checksum}`, in the
style of GitHub's token format.

- `random` = `$bytes` CSPRNG bytes (16 to 64, default 32) as a base62 number (`0-9A-Za-z`, in that
  order), left-padded with `0` to a fixed length per size: 22 characters for 16 bytes, 43 for 32, 86
  for 64. `prefix`: 0 to 32 characters of `[A-Za-z0-9_]` (e.g. `pat_`).
- `checksum` = CRC-32 (IEEE, as `crc32()`/zlib) of `"{prefix}{random}"`, as 6 base62 characters.
  **It is a typo and garbage filter, not a security control**: anyone can compute it. It lets
  `isWellFormedToken($token, $prefix, $bytes)` refuse a mistyped or random string without touching
  the database, and lets secret scanners tell a real token from noise.
- **Store only `generateSearchHash($token, $keys, '<purpose>')`** — an HMAC under a subkey of the
  master key, one salt per kind of token (`'api-token'`, `'reset-token'`), in a `UNIQUE` column.
  A leaked database then gives neither the tokens nor a way to brute-force them. During a key
  rotation, look up with `WHERE token_hash IN (...generateSearchHashes($token, $keys, '<purpose>'))`
  and re-hash a row found under an old key.

### Short codes — `generateNumericCode` / `generateRecoveryCodes` / `normalizeCode`

- `generateNumericCode($digits = 6)`: uniform over `0 .. 10^digits − 1` (`random_int`), zero-padded;
  4 to 10 digits.
- `generateRecoveryCodes($count = 10, $length = 8, $groupSize = 4)`: Crockford base32
  (`0123456789ABCDEFGHJKMNPQRSTVWXYZ`, no I/L/O/U), `XXXX-XXXX` by default (40 bits), unique within
  the batch; 1 to 100 codes of 8 to 32 characters.
- `normalizeCode($input)`: what to apply to user input (and to the generated code) before hashing
  and comparing — removes whitespace and hyphens (Unicode dashes and the no-break space included),
  uppercases, maps O→0 and I/L→1. `"123 456"` → `"123456"`, `" 7kq2-mz9f"` → `"7KQ2MZ9F"`.
  **Garbage gives `""`**: a non-string, anything over 256 bytes, and anything left with a character
  other than `0-9` and `A-Z` after those steps (punctuation, markup, a NUL byte, non-ASCII, invalid
  UTF-8). Refuse `""` before the lookup; it never throws.
- **Low-entropy codes MUST be stored keyed**:
  `generateSearchHash(normalizeCode($code), $keys, 'email-code')`. A plain SHA-256 of a 6-digit code
  is reversed from a leaked database in milliseconds — there are only a million to try. Give codes a
  short expiry and few attempts (`RateLimiter`), use each once, and delete a recovery code once
  used.

### TOTP — `generateTotpSecret` / `totpUri` / `totpCode` / `verifyTotp`

RFC 6238 (HOTP of RFC 4226 over `floor(now / period)`, T0 = 0), tested against the RFC 6238
Appendix B vectors for SHA-1, SHA-256 and SHA-512 and the RFC 4226 Appendix D vectors.

- Secrets: RFC 4648 base32 without padding, 16 to 64 bytes (RFC 4226 requires at least 128 bits;
  default 20). Legacy 80-bit (16-character) secrets are refused. **Store the secret encrypted**
  (`encryptDataDB` with its own `dbContext`): whoever reads it can make every future code. A secret
  someone set to NULL reads as "2FA not set up" — see *Replay*.
- Options: `algorithm` sha1 (default) / sha256 / sha512, `digits` 6 (default) to 8, `period` in
  seconds, 30 (default), 1 to 3600. `totpUri` writes the `otpauth://totp/{issuer}:{account}?secret=…&issuer=…`
  Key URI (RFC 3986 percent-encoding) and names algorithm/digits/period only when not the defaults;
  many authenticator apps ignore them, so keep the defaults for codes people type.
- `verifyTotp($code, $secret, $window = 1, $lastUsedStep = null)` compares every candidate of the
  window in constant time and returns **the time step that matched**, or FALSE. **Store that step
  and pass it back**: any step `<= $lastUsedStep` is refused, so each code works once (write it with
  `... WHERE totp_last_step IS NULL OR totp_last_step < ?` so two concurrent requests cannot both
  use it). Spaces are tolerated; any other malformed code is FALSE; only the caller's mistakes
  (secret, options, window 0..10, `$now` outside 0..999999999999 — the year 33658) throw.
  Rate-limit attempts.

### Webhook signatures — `generateWebhookSecret` / `signWebhook` / `verifyWebhook`

The [Standard Webhooks](https://www.standardwebhooks.com) scheme, interoperable with its libraries
(the Svix test vector is in the suite):

- Secret `whsec_` + base64 of a 24- to 64-byte key; the HMAC key is the **decoded** bytes.
- `webhook-signature: v1,{base64 HMAC-SHA256("{msg_id}.{timestamp}.{body}")}`; several
  space-separated signatures may be present (a rotation): `verifyWebhook` accepts when any `v1`
  signature matches any of the configured secrets, and skips other versions (`v1a`).
- The timestamp must be within `$toleranceSeconds` (default 300) of now; this stops the replay of
  an old message only — within the window, process each `webhook-id` once.
- The msg id is 1 to 256 printable ASCII characters **without `.`**, as the spec requires (the
  signed content is dot-separated). The timestamp is decimal digits without leading zeros.
- FALSE for anything the sender controls; only a bad configured secret (missing prefix, invalid or
  non-canonical base64, wrong key size) or a negative tolerance throws. Verify the **raw** body
  (`file_get_contents('php://input')`), never a re-encoded JSON.

### PKCE — `generatePkceVerifier` / `pkceChallenge` / `verifyPkce`

RFC 7636 with the `S256` method only (tested with the Appendix B vector): the verifier is base64url
of 32 to 96 random bytes (43 to 128 characters), the challenge `BASE64URL(SHA256(verifier))`.
`verifyPkce` checks the verifier's charset (`[A-Za-z0-9-._~]`) and length, and compares in constant
time; a malformed verifier or stored challenge is FALSE, never an exception — including a stored
challenge that is `null` (the client sent none) or not a string at all.

### Authenticated files — `encryptFile` / `decryptFile`

Streaming AES-256-GCM in the **v3** format — the only file format: `encryptFile` writes it and
`decryptFile` reads nothing else. Files in the earlier v1/v2 formats (the removed
`encryptFileV1`/`encryptFileV2`) are refused with an "only file format v3 is supported" error;
decrypt them with the library version that wrote them and encrypt them again with this one.

**Format v3 stays readable in every later version** of this library: the format is never changed
in place, so a v3 file encrypted today needs no re-encryption after an upgrade. A regression test
(`tests/SecurityFileFormatV3GoldenTest.php`) decrypts golden v3 files committed with the library
(`tests/fixtures/file-v3-golden*.enc`, written once by 3.0) to their known content; a change that
broke them would fail it even though it still round-trips against itself.

```
header:      "aes-256-gcm", "v3", key id, salt, file id (16 random bytes, hex)
data block i: ciphertext_i || tag_i            ← no IV stored
end marker:   ciphertext("{block count}") || tag
file key  = HKDF-SHA256(master key, salt, info "file-v3|{file id}")   ← one key per file
nonce i   = i as a 12-byte big-endian integer (the end marker of an n-block file uses n)
AAD       = "{file id}|v3|D|{i}"   ("{file id}|v3|F|{n}" for the end marker)
```

- **No nonce can repeat, at any block size or volume.** Every file has its own key, and within a
  file the nonce is the block number. (The removed v2 format drew a random nonce per block under
  one key shared by every file with the same master key and salt, which capped the safe volume at
  about 2³² blocks per key — 4 GiB of data at 1-byte blocks.) Nothing per block is stored but the
  tag, so files are also smaller: at 1-byte blocks, about half the size v2 needed.
- **Truncation, reordering, duplication and cross-file splicing** are all rejected: the end marker
  authenticates the block count, and every block is bound to its position by its nonce and AAD,
  and to its file by the file key.
- **The header names the key.** With a `Keyring`, `decryptFile` goes straight to the key with that
  id; an id the keyring does not hold fails with an error naming it. Rewriting the id to another key
  of the keyring makes every block fail. `Security::fileKeyId($path)` reads the id without
  decrypting (see *Key rotation*).
- The header is not authenticated on its own, but every field of it selects the key (key id, salt,
  file id) or is checked for equality (cipher, version), so tampering with it fails every block.
  The container encoding (`{len}-{base64}` blocks) is parsed strictly, so non-canonical encodings
  (leading zeros, `+`, whitespace, bad padding) are rejected too, and a salt with a NUL byte or over
  64 bytes is refused (see the contract above) — so exactly one byte sequence is the file. The salt
  is stored in clear (a salt is not a secret); the key never is.
- A file in an earlier format is refused with "only file format v3 is supported, 'v1'/'v2' found"
  — a v1 file is recognized by its `aes-128-cbc` cipher block. `decryptFile` reads and checks the
  whole header and resolves its key **before** it resolves the destination, so a refused file
  creates nothing, not even the destination's missing directory.

Two process-global settings (reset with `null`):

| Setting | Default | Meaning |
|---|---|---|
| `setFileEncryptBlocksBytes()` | 3,200,000 | Plaintext bytes per encrypted block (min 1). Any size is safe for the cipher; it trades memory against file size and speed. |
| `setFileMaxEncodedBlockBytes()` | 16,777,216 (16 MiB) | Largest encoded block accepted, on **both** encrypt and decrypt (min 44 — the size of the file-id block every file contains). |

`encryptFile` refuses, before creating anything, a block size or salt whose encoded block would
exceed the limit — it never writes a file that `decryptFile` could not read back. A block is written
with its 16-byte tag, so the largest usable block size is `3*floor(limit/4) - 16`: 12,582,896 bytes
under the default limit. A file encrypted under a raised limit needs that limit on the decrypting
side as well; the error message names the size required.

The limit is also a **memory** promise. `decryptFile` refuses a block that *declares* more than the
limit before allocating anything, and while it reads a block within the limit it holds about 1.75x
its encoded size (the encoded bytes, the decoded ciphertext, the plaintext). A hostile upload with
a block at the limit therefore costs ~28 MB under the default, which a 128M `memory_limit` absorbs
with a clean exception. (The former 256 MiB default let a ~48 MB upload kill the worker with a
memory fatal — which no `catch` sees — and leave the staging file behind.) Raise the limit only
together with `memory_limit`.

Output is written to a hidden staging file next to the destination and renamed into place only on
success, so a failure (wrong key, tamper, full disk, crash) never destroys an existing destination
and never leaves unauthenticated plaintext behind. In-place operation (destination == source, by
any spelling, symlink or hard link) is refused. **Append mode** (`"a"`) is the one step that writes
into the destination instead of renaming over it: a destination that is a symlink is refused there
(`fopen` would follow it and append — and apply `$permissionMode` — to its target), and the file
actually opened is checked to be the directory entry that was examined.

What the format does not hide, and what to do about it:
- **Size and name.** The ciphertext reveals the plaintext size (to the block), and the file name is
  yours. Store encrypted files under random names (a UUID) and keep the real name encrypted in the
  database (`encryptDataDB` with `dbContext('files', 'name', $fileId)`).
- **Staging files.** A crash during decryption can leave a `.phphelper-*.part` file with partial
  plaintext next to the destination. It is created owner-only on POSIX, but inherits the folder's
  ACL on Windows. Decrypt into a directory outside the web root with restricted permissions, and
  remove stale `.phphelper-*.part` files periodically.

### Local strings — `encryptLocal` / `decryptLocal`

AES-256-CTR with encrypt-then-HMAC-SHA256: envelope `"l1:{key id}:" + base64(MAC || IV ||
ciphertext)`, the MAC covering the prefix too, verified with `hash_equals` before decrypting; a
wrong key or any modification throws. It is **not bound to a context**: a value encrypted under the
same key and salt decrypts wherever it is pasted. Use `encryptDataDB` with an AAD when a value must
not be movable.

### Cross-platform — `encryptCrossPlatform` / `decryptCrossPlatform`

aes-bridge GCM format. The passphrase handed to aes-bridge is **not** the master key but the raw
32 bytes of `HKDF-SHA256(master key, salt, info "derived-key")`; a peer must derive the same bytes.
See the method docblock for the exact recipe. The format carries no key id: with a `Keyring`,
`decryptCrossPlatform` tries each key (one PBKDF2 run per key tried).

### Passwords — `encryptPassword` / `verifyPassword` / `passwordNeedsRehash`

Argon2id via `password_hash`/`password_verify`. Never use the encryption helpers for passwords.

- `encryptPassword($password, $options = [])` takes the Argon2id costs `memory_cost` (KiB, at least
  8 x threads), `time_cost` and `threads`. `[]` keeps PHP's defaults, exactly as before. An unknown
  key (a typo PHP would silently ignore), a non-int value or a value out of range throws
  `InvalidArgumentException` — PHP's own `\ValueError` never leaks. `memory_cost` is in **KiB**:
  `65536` is 64 MiB, `64` would be 64 KiB.
- **Floor: `memory_cost` >= 7168 KiB.** OWASP's Password Storage Cheat Sheet gives five Argon2id
  profiles of equal strength (threads 1): 47104 KiB (46 MiB) with `time_cost` 1, 19456 (19 MiB)
  with 2, 12288 (12 MiB) with 3, 9216 (9 MiB) with 4, 7168 (7 MiB) with 5. Less memory than the
  lowest of them is refused on both methods — it is almost always MiB written for KiB. Above the
  floor, pair less memory with more passes as the profiles do.
- **Behavior change**: a second argument to `encryptPassword` used to be silently ignored, so a
  `password_hash()`-style `encryptPassword($pw, PASSWORD_DEFAULT)` hashed with PHP's defaults. It
  must now be an options array; anything else is a `TypeError`.
- `passwordNeedsRehash($hash, $options = [])` is TRUE for a hash that is not Argon2id (a legacy
  bcrypt) or whose costs differ from `$options` (PHP's defaults for `[]`). Call it after a
  successful `verifyPassword` and store `encryptPassword($password, $options)` when it says so.

## Security-relevant behavior of the other helpers

- **SQL** — `SQL::escapeString` returns a quoted literal: it doubles the quote (`''`) and the
  backslash, and writes NUL as `\0`. No value can leave its literal under MySQL (either `sql_mode`),
  standard-conforming PostgreSQL or SQLite; outside MySQL's default mode a backslash or NUL is stored
  doubled, so the value changes but nothing is injected. It is **not** safe on
  big5/cp932/gbk/gb18030/sjis connections. A negative number is rendered bare (`-5`): concatenated
  straight after a minus (`"credit-" . escapeString(-5)`) it reads `credit--5`, and in SQLite and
  PostgreSQL `--` opens a comment that swallows the rest of the statement — put a space or
  parentheses between an operator and a concatenated value. Prefer prepared statements.
- **XSS** — `Security::xssCleanRecursive` is a DOM-based **allowlist** sanitizer (elements,
  attributes and URL schemes). Array keys and private/protected object state are not walked;
  escape them on output.
- **Rich text** — `Security::cleanRichText` is the allowlist for the HTML of an editor, where the
  formatting must survive. The most it keeps is the public constant `Security::RICH_TEXT_ALLOWED`; a
  caller narrows the elements, attributes, styles and schemes, and adds only class names. Asking for
  anything else throws, because nothing there would check its value.
  - Styles are kept by property, each with the whole value it may have: colors, `text-align`,
    `font-weight` and indents. No `url()`, `var()`, `!important`, escape, position, size or negative
    margin gets through, nor `transparent` or a color less than about a tenth opaque. The indents of
    an element and of those around it add up to 400px at most; one past that leaves.
    Nested lists and headings still grow by the page's own CSS (98 lists of 24px are 2,400px wide):
    pass a smaller `$maxDepth` where that matters.
  - A link keeps an `http`, `https`, `mailto` or `tel` address and gets `rel="noopener noreferrer"`;
    with any other address, a relative one included, only its text stays. A web address must have
    `//` and a host (`https:/x` is an address inside your own site), no `\` and no user before the
    host (`https://bank.example@evil.example/`). A checkbox is written `disabled`. Images, media,
    SVG, forms, scripts, events, `id`, `data-*` and comments leave.
  - The result is stable: cleaned again with the same arguments, it does not change.
  - It refuses with `\UnexpectedValueException` instead of cutting: over `$maxBytes` (100,000 by
    default, for the text received and for the cleaned one), nested over `$maxDepth` (100), or with a
    tag, or a quote inside one, never closed (it swallows the text after it).
  - One loss it cannot refuse: an element dropped with its content (`iframe`, `noembed`, `noframes`,
    `object`, `svg` …) that holds a table **never closed** takes the text after it too — libxml does
    not let the end tag close the table. No editor writes that.
  - **Give each field its own `$maxBytes`.** Formatted text is fast (99 KB in about 15 ms), but one
    tag full of different attributes costs libxml the square of the size, and nothing short of
    another parser tells it apart beforehand. Worst case measured (libxml 2.11.9, one desktop core):

    | Limit | 10 KB | 20 KB | 40 KB | 64 KB | 100 KB (default) | 400 KB |
    |---|---|---|---|---|---|---|
    | Time | 0.01 s | 0.05 s | 0.2 s | 0.7 s | 1.7 s | 21 s |

    20 KB is plenty for a note and 64 KB for a long document. `xssCleanRecursive` costs the same and
    has no size limit: bound its input before calling it.
  - It parses with `DOMDocument`, not PHP 8.4's `Dom\HTMLDocument`: that one builds the tree HTML5
    asks for, where unclosed formatting is reopened in every paragraph — 9.5 KB of input became
    642,000 nodes and 245 MB.
- **Files** — `File::unzipFile` rejects zip-slip entries, refuses to write through links inside the
  destination (re-checked, uncached, right before each write and rename), verifies each entry's
  CRC, and refuses a second entry that lands on a file it already wrote — by device + inode, so a
  non-ASCII case variant on NTFS (`Ä.txt`/`ä.txt`) or an 8.3 short name (`LONGFI~1.TXT`) cannot
  silently replace the first. `File::deleteFoldersRecursively`/`resetFolder` never follow links,
  re-check the directory's identity before every delete, and refuse blank paths (a blank path used
  to resolve to the working directory). `File::zipDirectory` skips links and reads each small file
  itself (checked by inode) rather than letting libzip open the path later. `File::deleteFiles`
  accepts only plain leaf names. `File::downloadFile` builds a safe `Content-Disposition` (quotes
  escaped, RFC 5987 `filename*`). See *Caller responsibilities* for the threat boundary of all of
  these: a directory other users can write to concurrently.
- **HTTP** — `HTTP::callWebService` allows only `http`/`https`, for the request and for redirects;
  CR/LF in the method or header values is rejected; TLS verification is on unless the caller turns
  it off. `HTTP::getClientIpAddresses` lists `REMOTE_ADDR` first; forwarded headers follow.
  `HTTP::getClientIp` returns one address: `REMOTE_ADDR`, or, behind the proxies you name,
  `X-Forwarded-For` read from the right past them — never its leftmost, client-written entries.
  `"*"` trusts the connection only, never the addresses in the header.
  `HTTP::isSameSiteRequest` refuses `Sec-Fetch-Site: cross-site`, the opaque `Origin: null` and an
  Origin of another host; a request with neither header passes (it guards against foreign pages,
  not scripts).
- **SSRF guard** — `HTTP::resolvePublicUrl` vets a URL that came from outside: https only (http by
  option), no userinfo, no whitespace/control characters/backslashes, `localhost` names and the
  numeric host forms other parsers read as addresses (`2130706433`, `0x7f.1`, `127.1`) refused; the
  host is resolved (A and AAAA, resolver injectable) and **every** address must be public
  (`HTTP::isPublicIp`, from the IANA special-purpose registries: loopback, private, CGNAT,
  link-local — the cloud metadata service —, unique-local `fc00::/7` — the AWS IPv6 metadata
  address —, multicast, reserved, documentation and benchmarking blocks; an IPv6 address carrying
  an IPv4 one — mapped, NAT64, 6to4 — is judged by it). It checks the resolved addresses, never the
  spelling of the host, and its messages do not name the refused address. `callWebService(...,
  ssrfGuard: [])` applies it and then pins the connection to the vetted addresses with
  `CURLOPT_RESOLVE` (no second DNS answer, so no DNS rebinding), uses no proxy (not even one from the
  environment), follows no redirect, restricts the protocols to the allowed schemes and keeps TLS
  verification on; a refused URL comes back as the error envelope (code 0), never as an exception.
  That is about what the guard refuses: `callWebService`'s `$url` is a `string` parameter, so a
  non-string from the client (`url[]=`, a missing field) is PHP's `TypeError` there. Check
  `is_string()` first, or vet raw input with `resolvePublicUrl`, which takes anything and refuses a
  non-string as `REASON_SYNTAX`. The guard covers the connection only: what the target answers is
  still untrusted data.
- **Rate limits** — `RateLimiter` names its counter files with an HMAC of the bucket under a
  subkey of your secret, so the directory is not a list of addresses (a plain hash of an IPv4
  address is reversed in minutes). It fails open (a counter it cannot write allows the hit) and
  sweeps only its own files. Count IPv6 by its /64 (`RateLimiter::ipBucket`): one subscriber holds
  2^64 addresses. `RateLimiter::withStore(RedisRateLimitStore::...)` keeps the same windows and the
  same keyed names in Redis (the key is a prefix and the HMAC: no address or e-mail reaches Redis);
  each hit is one Lua script that reads, increments and sets the TTL atomically, so a crash never
  leaves a counter without expiry. It fails open as well when Redis is unreachable — pass
  `$onError` and log it — and the windows follow the PHP servers' clocks (keep them on NTP).
- **URLs** — `URL::getFormattedUrl` rejects every scheme but `http`/`https`, including the
  `javascript:1/alert(1)` shape that `parse_url()` reads as a host and a port. It is a formatter,
  not an HTML sanitizer: escape the result for the context it goes into, and pass `$protocol` for an
  href or redirect (a browser reads a scheme-less `host:port/...` as a scheme).
- **Headers/mail** — `URL::buildHttpHeaderArray` rejects CR/LF/NUL; `Validator::validateMail` and
  `Mailer` reject addresses carrying whitespace or control characters anywhere, ends included —
  every recipient list and the sender go through `validateMail()`, since PHPMailer would otherwise
  trim and send. The rule is `Validator::validateMail`'s, the same in both classes, and it also
  refuses what SMTP's rules do not allow, and PHPMailer refuses to send to (a domain label with a
  hyphen at an end, an underscore in the domain, a last label starting with a digit —
  `user@192.168.0.1` without brackets —, more than 64 characters before the `@` or 254 in all), so
  an address is not stored to be refused at every later send.
  Mailer debug output goes to `error_log`, never to stdout, with the SMTP password
  masked, and `$configs` is a `#[\SensitiveParameter]` so an exception that escapes `sendMail`
  does not carry the password in its trace. The `$error` of a failed send is one line (a server's
  answer cannot plant line breaks in your log) with the password masked, but it can name the
  recipient the server refused: pass it through `Str::redactEmails()` before a log kept in clear.
  `$configs['timeout']` bounds the wait for each server reply as well as the connection, so a
  server that goes silent cannot hold the request for PHPMailer's default five minutes.
- **E-mail domains** — `Validator::emailDomainReceivesMail` asks the DNS whether the domain takes
  mail (MX, or an address when there is no MX; the null MX of RFC 7505 is a no). It fails OPEN when
  the server's own resolver does not answer (the root is asked before saying no), so a DNS outage
  on your side never turns visitors away; it says nothing about whether the mailbox exists.
- **Breached passwords** — `Validator::isPasswordPwned` uses the Pwned Passwords range API with
  k-anonymity: only the first 5 hex characters of the password's SHA-1 leave the server, with
  `Add-Padding: true` (the padding entries, count 0, are ignored), TLS verified, no redirect, 3/5 s
  timeouts and the generic User-Agent `PHPHelper`. A failed lookup — unreachable, a non-200 status,
  a body that is not a range response — **throws** `PwnedPasswordLookupException`, never reads as
  "not pwned"; failing open or closed is the caller's choice (see the docblock). That exception
  never carries the hash: the password, the 35-character hash suffix (unsalted, enough to test
  guesses offline) and the response body are `#[\SensitiveParameter]` in every frame, private
  helpers included, and no message quotes them. The
  `validatePassword` rule `notEqualTo` refuses a password equal to a context value (e-mail,
  username, company) under Unicode case folding, and NFKC with `ext-intl`.
- **S3 presigned URLs, multipart, metadata** — presigned URLs are signed locally (SigV4, 1 s to
  7 days); an empty key is refused (it would presign the bucket listing). A presigned PUT binds its
  Content-Type into the signature when one is given (recent AWS SDKs no longer do this by default;
  without it the client chooses the type S3 stores) and its metadata always; it cannot bind the
  size. `completeMultipartUpload` validates the client's part list (numbers, ETags, duplicates)
  before sending anything. `setMetadata` is a copy-to-self conditional on the ETag it read, carrying
  over the system headers that `MetadataDirective=REPLACE` would otherwise reset; metadata values
  must be printable ASCII, keys header tokens, 2 KB in all.
- **S3 connection** — `S3Storage::setFollowRedirects(false)` makes the S3 client follow no redirect
  (Guzzle, under the AWS SDK, follows up to 5 by default), and turns a 3xx answer (304 aside) into
  an error: the SDK would otherwise read an unfollowed redirect as an empty success, so an upload
  answered with a 307 would have reported the object stored. `S3Storage::setPinnedAddresses()`
  takes the `curlResolve` entries of `HTTP::resolvePublicUrl()` and pins every request to them:
  a request whose `host:port` has no entry is refused before connecting (only the `setEndpoint()`
  host, when it is a literal address, needs none — any other literal address is refused), the
  connection is made by cURL only (Guzzle's PHP-stream handler, which it would use for streamed
  downloads or without ext-curl, cannot pin — and without ext-curl every call fails), with no
  proxy (not even the environment's) and no redirect. A request's own `@http` options cannot
  loosen it: their `curl` options are discarded (only the pinned `CURLOPT_RESOLVE` and the
  low-speed limit are set), and so are a `handler`, which would replace the whole cURL stack, and a
  `verify`, so TLS verification cannot be turned off for one request. TLS verification checks the
  certificate against the host name.
- **S3 Express One Zone is refused.** For a bucket name ending in `--x-s3` (directory buckets) or
  `--xa-s3` (their access points) the AWS SDK switches to S3 Express signing, whose session
  credentials it fetches through a second client of its own — with no endpoint, pin or timeout of
  `S3Storage`, the host's own AWS credentials (the instance-metadata service included), the
  environment's proxies and redirects followed — even while presigning. `S3Storage` refuses those
  names everywhere, before any request, and builds its client with
  `disable_express_session_auth`, so that second client cannot exist. Bucket names ending in
  `--op-s3` (S3 on Outposts access point aliases, which the SDK sends to an Outposts host of its
  own) are refused the same way.
- **S3 time and listing bounds** — `S3Storage::setTimeouts($connect, $total, $lowSpeed)` bounds
  every request (opt-in: by default cURL waits 300 s to connect and has no total bound, so a
  stalling endpoint holds the worker). The bounds are per request — the SDK retries a timed-out one,
  three attempts in its default mode — and are forced over a request's own options on a pinned
  or no-redirect connection. With any bound set, `DOWNLOAD_STREAM` goes through cURL too (the object
  is received before it is relayed): Guzzle's PHP-stream handler, which it streams through
  otherwise, bounds each read but not the response, so a server dripping its headers would hold
  it. Without ext-curl every request goes through that handler, and that limit remains. Every listing loop (`list()`,
  `delete($recursive)`, `deleteAllVersions()`) fails closed when the service stops moving forward
  — a marker it already followed, a key outside the prefix or not after the previous one (checked
  before `delete()` acts on the page) — and after `setMaxListPages()` pages (100,000 by default);
  `listUploadedParts()` needs ascending part markers below 10,000. Service text that reaches
  `getLastError()` (error messages, the per-key failures of a deletion) has its control bytes
  escaped; error messages and the failures `deleteAllVersions()` reports are also cut to their
  first 512 bytes (on a UTF-8 character boundary, marked `…`).
- **S3 downloads and versions** — `S3Storage::download(..., $maxBytes)` refuses an object over the
  limit: before its body when the response declares a larger `Content-Length`, otherwise at the
  first byte past the limit, which a sink refuses (cURL aborts the transfer), so no more than the
  limit is ever written to `php://temp` or to SAVE's temporary file, and nothing over the limit is
  returned or kept. Such a refusal is not retried. `DOWNLOAD_STREAM` relays as it receives, so an
  object without a declared size is cut mid-relay (the client gets a truncated download).
  `S3Storage::deleteAllVersions()` removes every version and delete marker of one key, matched
  byte for byte among the prefix listing — never another key that starts with it. It returns `true`
  only when a listing of the key, from the start, finds none of them left: after the deletion pass
  it lists again, deletes what that listing still shows and lists again, up to 3 confirmation
  listings, then returns `false`. A page with more entries than the 1,000 it asks for (`MaxKeys`)
  never ends the deletion, whatever its `IsTruncated` says, and never confirms. Adobe S3Mock 5.2.3
  answers 1,001 versions and `IsTruncated=false` while more remain, so there one call reaches
  `true` for up to 3 × 1,001 versions (plus the delete markers on those pages); above that it
  returns `false`, and a further call continues. An entry of the key without a `VersionId`, an
  entry outside the key's prefix or without a `Key`, and a truncated page whose `NextKeyMarker`
  is outside the prefix (a server that did not apply `Prefix`) return `false` too.
- **S3 large uploads** — `S3Storage::upload()` sends a file above `getMultipartThreshold()` (5 GiB,
  PutObject's limit, by default) as a multipart upload: every part carries the SHA-256 of its own
  bytes, which S3 verifies, so the object's checksum is composite (`…-<parts>`), not the SHA-256 of
  the file; a whole-file checksum value in `$options` is refused for it. `$overwrite = false` puts
  `If-None-Match: *` on the completion (the parts are sent before S3 can refuse), and any failure
  aborts the upload so no part is left stored. The URL it returns is built by the SDK from the
  endpoint, bucket and key — never the completion's `<Location>`, which is the server's text.
- **XML** — `Parser::xmlToArray` parses **content only** (files go through `xmlFileToArray`),
  blocks external entities with `LIBXML_NONET`, and restores the previous entity loader afterwards.
  `Parser::arrayToXml` serializes only public object state, validates the root name, and writes a
  key that is not a valid element name as `<item key="…">` instead of pasting it into markup.
- **Canonical JSON and base32** — `Parser::canonicalJson` is RFC 8785 (JCS): keys sorted by UTF-16
  code units, strings as ECMAScript `JSON.stringify` writes them, no whitespace, integers within
  ±(2^53 − 1). **Deviation: floats are refused** (their canonical form needs ECMAScript number
  formatting, and a float serialized differently from JavaScript would silently break every hash
  or signature over it); so are invalid UTF-8, every object but `stdClass`, resources, and nesting
  past 512 levels. Use it for request hashes (idempotency keys), hash chains and signatures over
  JSON. `Parser::base32Decode` (RFC 4648) accepts one spelling per byte string, letter case and
  optional padding aside: a bad character, length or padding, or non-zero trailing bits throw, and
  the message never repeats the input.
- **Spreadsheets** — CSV/HTML cells are returned verbatim; formulas in them are never evaluated.
- **Randomness** — `Str::generateGuid` and `Str::generateUniqueKey` use `random_bytes()`;
  `File::renameUploadFile` uses `random_int()`.

## Caller responsibilities (not enforced by the library)

- **The key** — generation, storage, backup and rotation, as described under *Keys*.
- **Replay** — a version per protected value (level 1) is the application's to keep; levels 2 and 3
  are design decisions. See *Replay*.
- **Blind-index lookups** — verify the decrypted value after a lookup, and make unique hashes
  `UNIQUE`. See *Blind index*.
- **One-time use and attempts** — the library verifies tokens and codes statelessly; the
  application stores what makes them single-use and bounded: the last TOTP step per user, a used
  flag (or deletion) for reset tokens and recovery codes, the processed `webhook-id`s within the
  tolerance window, and an attempt limit (`RateLimiter`) on every code check. Signed tokens cannot
  be revoked before `exp`.
- **Directories other users can write to.** Every link check in `File` (and in `decryptFile`'s
  append mode) describes the tree as it is when each entry is examined; PHP cannot open a path
  relative to a directory handle (`openat`), so another user who can write to the same tree while
  a delete, a zip or an extraction runs can still swap a directory for a link in the microseconds
  between a check and the operation (a TOCTOU race). The walkers re-check identities to narrow
  that window; they cannot close it. Delete, zip, extract and decrypt in directories that only
  your process writes to, never with privileges over a shared `/tmp` or another account's upload
  folder.
- **SSRF** — the guard is opt-in: `HTTP::callWebService` without `$ssrfGuard` (the default) still
  has no private-IP check, so pass `ssrfGuard: []` (or vet with `HTTP::resolvePublicUrl` and pin
  `curlResolve` in your own client) for every URL that comes from outside, and follow a redirect
  only by vetting its Location as a new URL. `allowedRanges` is for your own internal services,
  never filled from user input. What the guard cannot do: stop a public target from being slow or
  huge (keep `$timeout`; it does not cap the response size), or replace an egress firewall that
  blocks the internal networks for the whole server. Never disable peer verification in
  production.
- **Forwarded client IPs** — only `REMOTE_ADDR` is trustworthy; trust `X-Forwarded-For` only behind
  a known proxy, and name the proxies to `HTTP::getClientIp` (not whole networks that also hold
  clients).
- **`filterValue(addSlashes: true)`** is not SQL escaping. `filterValue(escapeDB: true)` delegates to
  `SQL::escapeString` and has the same limits. Use prepared statements.
- **S3 uploads** — `S3Storage::upload` detects the content type from the file's bytes; pass an
  explicit `ContentType` for user uploads if the bucket is served from a trusted domain. For a
  presigned PUT pass `$contentType` (from your own allowlist, not from the client's word), keep the
  expiry short, and check the object afterwards (`find()`): the size cannot be bound into the URL.
  For multipart uploads, fix the Content-Type at `createMultipartUpload` and give the bucket a
  lifecycle rule that aborts incomplete uploads. Bucket CORS must allow the PUT and the returned
  headers, and expose `ETag` for multipart parts. On an S3-compatible service, verify once against
  a throwaway bucket that a no-overwrite `upload()` of a file above the multipart threshold is
  refused when the key exists: one that ignored `If-None-Match` on `CompleteMultipartUpload` would
  overwrite. An S3 endpoint that comes from outside (a tenant's own bucket) is an SSRF target like
  any URL: vet it with `HTTP::resolvePublicUrl` and pin it with `S3Storage::setPinnedAddresses`,
  bound what you download from it (`$maxBytes`) and how long it may take (`setTimeouts`).
- **Seeds** — `System::makeSeed` produces a seed for `mt_rand`-style generators, not a secret.
