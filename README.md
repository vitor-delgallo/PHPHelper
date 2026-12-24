# PHPHelper by VD

A collection of static helper classes for PHP 8.2+: strings, dates, numbers, Brazilian documents
(CPF / CNPJ / CEP), files and zip archives, HTTP, e-mail, spreadsheets, Amazon S3 and authenticated
encryption.

Everything lives under the `VD\PHPHelper` namespace and is called statically — no instances, no
container, no configuration file.

---

## ✅ Highlights

- 🔒 **Secure by default** — AES-256-GCM with context binding (AAD), HKDF per-domain keys, streamed
  and authenticated file encryption, CR/LF-safe headers, zip-slip and symlink-safe file operations.
- 📣 **Fails loudly** — invalid input throws (usually `InvalidArgumentException`) instead of
  producing a plausible-looking wrong result. Each method's docblock states exactly what it returns
  and when it throws.
- 🇧🇷 **Brazil-ready** — CPF and CNPJ (including the alphanumeric CNPJ), CEP, `R$ 1.234,56`
  formatting, pt-BR date texts, Windows-1252 CSV files.
- 🧩 **Pay for what you use** — PHPMailer, PhpSpreadsheet, the AWS SDK and aes-bridge are only
  needed by the class that uses them.
- 🧪 **Tested** — about 4,000 PHPUnit tests, run on Windows and Linux.

---

## 📂 Classes

| Class | What it does |
|---|---|
| `DateTime` | Strict date parsing/validation, format and timezone conversion, intervals with month-end clamping, date ranges, age, durations (`HH:mm:ss` ↔ seconds), pt-BR texts |
| `DBF` | Reads dBase (`.dbf`) files, with a configurable text encoding |
| `File` | Directories, temp files, `.env` read/update, zip/unzip, uploads, file downloads, recursive delete (never follows links) |
| `Formatter` | Number formatting (`R$ 1.234,56`), CPF/CNPJ/CEP masks, flat list → nested tree |
| `HTTP` | cURL requests (`callWebService`, with an opt-in SSRF guard that pins the connection to vetted public addresses), public-IP check (IANA special-purpose registries), URL vetting for server-side fetches, status headers, client IP behind trusted proxies, IP/CIDR matching, same-site check for forms, `Accept-Language`, JSON/XML responses, downloads |
| `Keyring` | The keys `Security` uses: one current key plus previous keys, for key rotation |
| `Mailer` | E-mail through PHPMailer: attachments, embedded images, your own text part, provider shortcuts (Gmail, Office 365, …), the server's reason on a failed send |
| `Number` | Rounding (round/floor/ceil), random decimals, parity |
| `Parser` | Conversions: array ↔ XML/object, JSON extraction, canonical JSON (RFC 8785), base64/base64url, base32 (RFC 4648), hex/binary, booleans, text lines |
| `RateLimiter` | Hits per bucket in fixed windows, in keyed files (no database) or in Redis for several servers (`RedisRateLimitStore`, atomic Lua); IPv6 counted by /64, networks by /24 and /48 |
| `S3Storage` | Upload (multipart above 5 GiB), download (optionally bounded by a byte limit), copy, move, delete (or delete every version of a key), list and find objects on Amazon S3 or an S3-compatible endpoint (Cloudflare R2, MinIO …); presigned GET/PUT URLs (the PUT can bind its Content-Type), multipart uploads whose parts the client sends, user metadata; a hardened connection — no redirect followed, pinned to vetted addresses, time-bounded requests (S3 Express directory buckets and S3 on Outposts aliases are not supported) |
| `Security` | Field, file and string encryption, key generation and rotation, subkeys, blind-index hashes, signed form tokens, signed expiring tokens (verifiable in JavaScript), session-bound CSRF tokens, opaque API tokens with a checksum, numeric and recovery codes, TOTP (RFC 6238), webhook signatures (Standard Webhooks), PKCE (RFC 7636), passwords (Argon2id, tunable costs, rehash check), XSS sanitizing, cleaning of rich text editor HTML (colors, alignment, task lists), input filtering |
| `Spreadsheet` | Reads `.xlsx` / `.xls` / `.ods` / `.csv` / `.html` into arrays |
| `SQL` | Literal escaping and batched MySQL `INSERT … ON DUPLICATE KEY UPDATE` builder |
| `Str` | Multibyte-safe string helpers: accents, casing, substrings, occurrences, random keys and GUIDs, e-mail addresses redacted from log text |
| `System` | Memory units and usage, server memory, seeds, timers |
| `URL` | HTTP header arrays, URL encoding and normalization, appending query parameters |
| `Validator` | CPF, CNPJ, e-mail (syntax, with the SMTP lengths and host name rules, and whether its domain receives mail), password rules (NIST SP 800-63B style policies, context words), breached passwords (Pwned Passwords, k-anonymity), JSON, XML, HTML, base64, dates, emptiness checks |

---

## 🧪 Requirements

- PHP **>= 8.2** with `ext-mbstring` and `ext-json`.
- Anything else is needed only by the classes listed below:

| Dependency | Needed by |
|---|---|
| `ext-openssl` | `Security` encryption (and `SQL::encryptDataDB`, which delegates to it) |
| `ext-dom`, `ext-libxml`, `ext-simplexml` | `Security::xssCleanRecursive` and `cleanRichText`, `Parser` XML helpers, `Validator::validateXml`, `Mailer` embedded images |
| `ext-curl` | `HTTP::callWebService`, the default lookup of `Validator::isPasswordPwned` |
| `ext-zip` | `File` zip/unzip helpers |
| `ext-ctype` | `Validator::isHex` (falls back to a regex without it), `S3Storage` mode parsing |
| `ext-intl` | *(optional)* `URL` and `HTTP::resolvePublicUrl` — convert internationalized hosts (`münchen.de`) to punycode; `Validator::validatePassword` — NFKC before comparing with `notEqualTo` |
| `ext-fileinfo` | *(optional)* `S3Storage` — content-type detection on upload |
| `ext-iconv` | *(optional)* `DBF` — code pages mbstring lacks (CP437, CP852, CP1250) |
| `ext-redis` | *(optional)* `RedisRateLimitStore::fromPhpRedis` — any other Redis client works through its constructor |
| `phpmailer/phpmailer` | `Mailer` |
| `phpoffice/phpspreadsheet` | `Spreadsheet` |
| `aws/aws-sdk-php` | `S3Storage` |
| `mervick/aes-bridge` | `Security::encryptCrossPlatform` / `decryptCrossPlatform` |

`Security::encryptPassword` also needs a PHP build with Argon2 support (`PASSWORD_ARGON2ID`).

---

## 📦 Installation

```bash
composer config repositories.phphelper vcs https://github.com/vitor-delgallo/PHPHelper
composer require vitor-delgallo/phphelper:^3.0
```

Use `dev-master` instead of `^3.0` to track the latest unreleased code. Then require only the
optional packages you use, e.g. `composer require phpmailer/phpmailer`. Release notes are on the
[releases page](https://github.com/vitor-delgallo/PHPHelper/releases).

---

## 🚀 Quick start

```php
use VD\PHPHelper\{DateTime, Formatter, HTTP, Security, Str, URL, Validator};

// Brazilian documents and money
Validator::validateCpf('529.982.247-25');                          // true
Validator::validateCnpj('12.ABC.345/01DE-35');                     // true (alphanumeric CNPJ)
Formatter::formatCpf('52998224725');                               // '529.982.247-25'
Formatter::formatNumber('1234.5', '.', ',', '.', 'R$', '', 2);      // 'R$ 1.234,50'

// Dates
DateTime::convertDateToFormat('31/01/2024', 'Y-m-d', 'd/m/Y');      // '2024-01-31'
DateTime::applyInterval('P1M', '2024-01-31', true, 'Y-m-d', 'Y-m-d'); // '2024-02-29' (clamped)

// Strings and URLs
Str::removeAccents('Ação Coração');                                // 'Acao Coracao'
Str::generateGuid();                                               // random v4 UUID
URL::appendParamsToUrl('https://example.com/search#top', ['q' => 'café']);
// 'https://example.com/search?q=caf%C3%A9#top'

// HTTP: returns the raw 2xx body, or a JSON error envelope for any failure / non-2xx status
$body = HTTP::callWebService(
    'https://api.example.com/orders',
    'POST',
    postData: ['id' => 1],
    useRaw: true,                                   // send $postData as a JSON body
    headers: ['Authorization' => 'Bearer <token>'],
);
```

### Encryption

Generate a key once and keep it outside the code and the database — an environment variable or a
secrets file:

```bash
php -r "echo base64_encode(random_bytes(32)), PHP_EOL;"    # or Security::generateKey()
```

```php
use VD\PHPHelper\{Keyring, Security};

// The current key, plus (after a rotation) the old one, still needed to read older values
$keys = Keyring::fromBase64(getenv('APP_CRYPTO_KEY'), getenv('APP_CRYPTO_KEY_OLD'));

// A database cell, bound to where it lives: moved to another row/column, it no longer decrypts
$aad    = Security::dbContext('customers', 'document', $customerId);
$cipher = Security::encryptDataDB('529.982.247-25', $keys, $aad);  // 'v2:{key id}:…'
$plain  = Security::decryptDataDB($cipher, $keys, $aad);           // throws if tampered, moved or blanked

// null stays null; '' is encrypted like any other value, and a blank column throws on decrypt
Security::encryptDataDB(null, $keys, $aad);                        // null

// Deterministic blind index, to search an encrypted column
$hash = Security::generateSearchHash('529.982.247-25', $keys);     // 64 hex chars

// Files: streamed block by block, a key of their own, authenticated end to end
Security::encryptFile('/data/report.pdf', $keys, '/data/report.pdf.enc');
Security::decryptFile('/data/report.pdf.enc', $keys, '/tmp/report.pdf');

// Passwords (Argon2id)
$stored = Security::encryptPassword($password);
Security::verifyPassword($password, $stored);                      // true

// XSS: allowlist sanitizer, walks arrays and plain objects
Security::xssCleanRecursive(['bio' => '<b>hi</b><img src=x onerror=alert(1)>']);
// ['bio' => '<b>hi</b><img src="x" />']

// The HTML of a rich text editor: keeps colors, alignment, indents and task lists; never an image
Security::cleanRichText('<p style="text-align: center; position: fixed">a <a href="https://b.example">b</a><img src=x></p>');
// '<p style="text-align: center;">a <a href="https://b.example" rel="noopener noreferrer">b</a></p>'
```

A plain 32-byte string works wherever a `Keyring` does. Read **[`SECURITY.md`](SECURITY.md)** before
relying on these: it documents the exact cryptographic contract, key rotation, how to protect a
value against replay with `dbContext(..., $version)`, the file format limits and what remains the
caller's responsibility. The file format (v3) stays readable in every later version.

### S3

```php
use VD\PHPHelper\{HTTP, S3Storage};

S3Storage::setKey($accessKeyId);
S3Storage::setSecret($secretAccessKey);
S3Storage::setBucket('my-bucket');

// An endpoint you do not fully trust: vet it once, then pin the connection to the vetted
// addresses (no second DNS answer, no proxy, no redirect followed)
$target = HTTP::resolvePublicUrl('https://s3.example.com', ['ports' => [443]]);
S3Storage::setEndpoint($target['url']);
S3Storage::setPinnedAddresses($target['curlResolve']);
// or, without pinning, just never follow a redirect:
S3Storage::setFollowRedirects(false);
// and bound the time of every request (connect, total, lowest rate)
S3Storage::setTimeouts(10, 300, ['bytes' => 1024, 'seconds' => 30]);

S3Storage::upload('files/3f2c….enc', '/data/report.pdf.enc', false); // > 5 GiB goes multipart
S3Storage::download('files/3f2c….enc', 'SAVE:[/tmp/report.pdf.enc]', '', 50 * 1048576); // refuses > 50 MiB
S3Storage::deleteAllVersions('files/3f2c….enc');                    // every version, exact key only; true once a new listing finds none
```

Every method returns `false` on failure (an upload refused because the key exists under
`$overwrite = false` returns `true`), and `S3Storage::getLastError()` says why.

---

## ⚙️ Process-wide settings

The classes are static, so these settings last for the whole PHP process — on a long-lived worker
(FPM, queue workers, Swoole) they carry over between requests until changed. The two `Security`
setters and `File::setDownloadBlockSize()` accept `null` to restore their default.

| Setting | Default |
|---|---|
| `Security::setFileEncryptBlocksBytes()` — plaintext bytes per encrypted file block | 3,200,000 |
| `Security::setFileMaxEncodedBlockBytes()` — largest encoded block accepted when encrypting and decrypting files (decryption holds ~1.75x one block in memory) | 16 MiB |
| `DateTime::setDefaultTimezone()` / `setDefaultFormat()` | PHP's default timezone / `Y-m-d` |
| `File::setDefaultMode()` / `setDownloadBlockSize()` | `0755` / 3 MiB |
| `S3Storage::setKey()`, `setSecret()`, `setRegion()`, `setBucket()`, `setEndpoint()` … (`reset()` clears them) | — |
| `S3Storage::setFollowRedirects()` — `false`: the S3 client follows no HTTP redirect, and a 3xx answer (304 aside) is an error | `true` (the AWS SDK's own: up to 5 redirects) |
| `S3Storage::setPinnedAddresses()` — `CURLOPT_RESOLVE` entries (`HTTP::resolvePublicUrl()`'s `curlResolve`): every request goes to a pinned address of its host (a host with none is refused before connecting), through cURL only, with no proxy and no redirect; `null` unpins | `null` (not pinned) |
| `S3Storage::setMultipartThreshold()` — size above which `upload()` sends a local file as a multipart upload (8 MiB parts, a SHA-256 checksum per part, aborted on failure); 5 MiB to 5 GiB, `null` for the default | 5 GiB (the PutObject limit) |
| `S3Storage::setTimeouts($connectSeconds, $totalSeconds, $lowSpeed)` — opt-in bounds on every request: connect (1–300 s), total per request (1–86400 s), and a lowest rate (`['bytes' => …, 'seconds' => …]`, ext-curl); the SDK retries a timed-out request (3 attempts); with a bound, `DOWNLOAD_STREAM` goes through cURL and receives the object before relaying it | none (cURL's own 300 s connect, no total) |
| `S3Storage::setMaxListPages()` — the most pages `list()`, `delete($recursive)` and each listing of `deleteAllVersions()` follow before failing; every listing also fails as soon as it stops moving forward | 100,000 pages |
| `S3Storage::setCopyChecksumAlgorithm()` — checksum algorithm `copy()`/`move()`/`rename()` ask CopyObject for: one S3 defines (`CRC32`, `CRC32C`, `SHA1`, `SHA256`, `CRC64NVME`, `SHA512`, `MD5`, `XXHASH64`, `XXHASH3`, `XXHASH128`, any case), or `null` for none (for an S3-compatible service that does not support it); any other value returns `false`. A per-call `$options['ChecksumAlgorithm']` follows the same list | `'auto'`: SHA-256, none when the endpoint the S3 client sends to has a host ending in `.r2.cloudflarestorage.com` (Cloudflare R2's S3 API, which does not support it on CopyObject). That endpoint is the `setEndpoint()` value, else the one the AWS SDK configures by itself from `AWS_ENDPOINT_URL_S3`, `AWS_ENDPOINT_URL` or `endpoint_url` in the shared AWS config. A proxy or custom domain in front of R2 is not detected |

**Cloudflare R2 and `$overwrite = false`.** On an R2 S3 API endpoint (detected as above), `copy()`, `move()`
and `rename()` without overwrite send R2's `cf-copy-destination-if-none-match: *` instead of the standard
`If-None-Match: *`, which R2's [S3 API compatibility list](https://developers.cloudflare.com/r2/api/s3/api/)
does not list for CopyObject. AWS and every other endpoint keep `If-None-Match`. R2 answers 412 when the
destination exists: the call returns `false`, and `move()` keeps the source. The header is a Cloudflare
[extension, in beta](https://developers.cloudflare.com/r2/api/s3/extensions/), and Cloudflare says it is not
atomic with the source conditions (`x-amz-copy-source-if-…`). If R2 ignored it, a no-overwrite `move()` would
overwrite the destination and then delete the source, so verify it once against a throwaway R2 bucket:

1. put `dst.txt` with the body `old` and `src.txt` with the body `new`;
2. `S3Storage::copy('src.txt', 'dst.txt')` must return `false` and leave `dst.txt` reading `old`;
3. `S3Storage::copy('src.txt', 'dst.txt', true)` must return `true`.

---

## 🧪 Testing

```bash
composer install
composer test                               # the whole suite
vendor/bin/phpunit --exclude-group slow     # skips the exhaustive bit-flip and 64 MiB file tests
vendor/bin/phpunit tests/SecurityFileEncryptionTest.php
```

- The dev dependencies need `ext-zip` enabled (`composer install` checks it). Running the suite also
  needs `ext-openssl`, `ext-dom`/`ext-simplexml`/`ext-libxml`, `ext-curl` and `pdo_sqlite`.
- No test touches the network: HTTP and Mailer run against loopback servers, S3 runs on the AWS
  SDK's `MockHandler` (and its connection features — redirects, pinned addresses, download limits
  — against a loopback server), DNS lookups and the Pwned Passwords lookup are injected.
- `tests/S3StorageConnectionTest.php` needs PHP to bind and serve 127.0.0.1 ports; where it cannot,
  the class is skipped — set `PHPHELPER_REQUIRE_LOOPBACK=1` (CI) to make that a failure.
- `tests/SecurityFileFormatV3GoldenTest.php` decrypts the golden v3 files of `tests/fixtures/`:
  never regenerate them — a failure there means a change broke files already encrypted.
- `tests/RedisRateLimitStoreTest.php` runs the Redis store's Lua scripts against a live Redis only
  when `REDIS_URL` is set (`redis://[:password@]host[:port][/db]`, e.g. `redis://127.0.0.1:6379/15`);
  it uses phpredis when `ext-redis` is loaded and a small built-in RESP client otherwise, and
  deletes the keys it wrote.
- `tests/SQLEngineTest.php` checks the SQL escaping against a real SQLite (`pdo_sqlite`), and
  against a live MySQL only when `VDPH_TEST_MYSQL_DSN` (plus `_USER` / `_PASSWORD`) is set.
- Tests that need something the platform lacks (symlink privilege, POSIX permissions, a locale) are
  skipped with the reason.

---

## 🤝 Contributing

Issues and pull requests are welcome.

---

## 📜 License

This project is licensed under the **MIT** license — see [`LICENSE`](LICENSE).
