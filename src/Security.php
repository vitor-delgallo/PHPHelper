<?php

namespace VD\PHPHelper;

class Security {
    /**
     * Plaintext bytes per data block used by encryptFile until setFileEncryptBlocksBytes() says
     * otherwise.
     *
     * @var int
     */
    private const DEFAULT_FILE_ENCRYPT_BLOCK_BYTES = 3200000;

    /**
     * Default for the largest length-encoded block of an encrypted file, measured as it sits on
     * disk (base64). See setFileMaxEncodedBlockBytes().
     *
     * 16 MiB: decryptFile holds about 1.75x one encoded block in memory while it reads it, so this
     * default keeps a hostile (or merely large-block) file within a 128M memory_limit. It used to
     * be 256 MiB, which let a ~48 MB upload kill a worker with an uncatchable memory fatal.
     *
     * @var int
     */
    private const DEFAULT_FILE_MAX_ENCODED_BLOCK_BYTES = 16777216; // 16 MiB

    /**
     * Longest salt deriveKey() accepts, in bytes: the SHA-256 block size. HKDF-Extract uses the
     * salt as an HMAC key, and HMAC pads a shorter key with NUL bytes to the block size and hashes
     * a longer one — so "salt" and "salt\0" (and S and SHA-256(S) for a long S) would derive the
     * SAME key. Refusing NUL bytes and over-long salts keeps every salt a distinct key.
     *
     * @var int
     */
    private const MAX_SALT_BYTES = 64;

    /**
     * Cipher the removed encryptFileV1 wrote as the first header block. Recognized only to name
     * the format in the "unsupported file format" error.
     *
     * @var string
     */
    private const FILE_V1_CIPHER = 'aes-128-cbc';

    /**
     * Plaintext bytes read per data block by encryptFile. 0 = not set (the default applies).
     *
     * @var int
     */
    private static int $fileEncryptBlocksBytes = 0;

    /**
     * Largest length-encoded block (bytes, base64) of an encrypted file. 0 = not set (the default
     * applies).
     *
     * @var int
     */
    private static int $fileMaxEncodedBlockBytes = 0;

    /**
     * Minimum master-key length (in bytes) for the AES-256 code paths. HKDF cannot add
     * entropy, so a 32-byte master is required to reach real 256-bit strength.
     *
     * @var int
     */
    private const MIN_KEY_BYTES = 32;

    /**
     * Version tag for the encryptDataDB/decryptDataDB envelope "v2:{key id}:{base64}". Emitted as
     * a prefix AND bound into the GCM AAD, so a value cannot be reinterpreted under another
     * version. v1 (no key id) is no longer read.
     *
     * @var string
     */
    private const DB_ENVELOPE_VERSION = 'v2';

    /**
     * Version tag for the encryptLocal/decryptLocal envelope "l1:{key id}:{base64}". Covered by
     * the HMAC together with the key id.
     *
     * @var string
     */
    private const LOCAL_ENVELOPE_VERSION = 'l1';

    /**
     * Raw bytes behind a key id; it is written hex-encoded (16 characters).
     *
     * @var int
     */
    private const KEY_ID_BYTES = 8;

    /**
     * The file format encryptFile() writes and decryptFile() reads — the only one: a key per file,
     * counter nonces, key id in the header. Earlier formats (v1, v2) are refused.
     *
     * @var string
     */
    private const FILE_VERSION = 'v3';

    /**
     * Cipher of the file format; also written as the file's first header block.
     *
     * @var string
     */
    private const FILE_CIPHER = 'aes-256-gcm';

    /**
     * Random bytes behind the per-file id. It is written hex-encoded, i.e. as twice as many
     * characters.
     *
     * @var int
     */
    private const FILE_ID_BYTES = 16;

    /**
     * AES-GCM nonce and tag sizes.
     *
     * @var int
     */
    private const GCM_IV_BYTES = 12;
    private const GCM_TAG_BYTES = 16;

    /**
     * Generates cryptographically secure random bytes, failing CLOSED.
     *
     * Uses random_bytes(), which throws when the platform CSPRNG is unavailable. There is
     * deliberately NO openssl_random_pseudo_bytes() fallback: that path can return
     * non-strong bytes, and a weak/repeated GCM nonce is catastrophic (nonce reuse leaks the
     * GHASH authentication key and enables forgery). Aborting beats encrypting with
     * unverified randomness.
     *
     * @param int $length Number of bytes to generate
     *
     * @throws \Exception When no cryptographically strong RNG is available
     * @return string
     */
    private static function secureRandomBytes(int $length): string {
        try {
            return random_bytes($length);
        } catch (\Throwable $e) {
            throw new \Exception("No cryptographically strong RNG available.", 0, $e);
        }
    }

    /**
     * Refuses a master key shorter than MIN_KEY_BYTES.
     *
     * @param string $key Master key
     *
     * @throws \InvalidArgumentException
     * @return void
     */
    private static function assertKeyLength(#[\SensitiveParameter] string $key): void {
        if (strlen($key) < self::MIN_KEY_BYTES) {
            throw new \InvalidArgumentException("Invalid encryption key. The key must be at least " . self::MIN_KEY_BYTES . " bytes long.");
        }
    }

    /**
     * A plain key is a keyring of one; a Keyring is used as given.
     *
     * @param string|Keyring $key
     *
     * @throws \InvalidArgumentException For a key shorter than 32 bytes
     * @return Keyring
     */
    private static function keyring(#[\SensitiveParameter] string|Keyring $key): Keyring {
        return ($key instanceof Keyring ? $key : new Keyring($key));
    }

    /**
     * Splits a "{version}:{key id}:{payload}" envelope and resolves its key in the keyring.
     *
     * @param string $envelope Envelope to parse
     * @param string $version Expected version tag
     * @param Keyring $keys Keys to resolve the key id against
     *
     * @throws \Exception On a malformed envelope, an unsupported version or an unknown key id
     * @return array{0: string, 1: string, 2: string} [key id, raw master key, payload]
     */
    private static function openEnvelope(string $envelope, string $version, #[\SensitiveParameter] Keyring $keys): array {
        $parts = explode(":", $envelope, 3);
        if (count($parts) < 2) {
            throw new \Exception("Malformed envelope: missing version prefix.");
        }
        if ($parts[0] !== $version) {
            // Only a version-shaped prefix is echoed: a value that was never encrypted ("secret:1")
            // would otherwise have its first bytes copied into the exception message, hence logs.
            $found = (preg_match('/\A[a-z][0-9]\z/', $parts[0]) === 1 ? "'{$parts[0]}'" : "(not a version tag)");
            throw new \Exception("Unsupported envelope version {$found} (expected '{$version}').");
        }
        if (count($parts) !== 3 || !preg_match('/\A[0-9a-f]{' . (2 * self::KEY_ID_BYTES) . '}\z/', $parts[1])) {
            throw new \Exception("Malformed envelope: missing or invalid key id.");
        }

        $key = $keys->get($parts[1]);
        if ($key === null) {
            throw new \Exception(
                "No key with id {$parts[1]} in the keyring: the value was encrypted under a key that was not passed. "
                . "After a key rotation, pass a Keyring that still holds the old key as a previous key."
            );
        }

        return [$parts[1], $key, $parts[2]];
    }

    /**
     * Derives a key of the specified length from the given key & salt using HKDF with SHA-256.
     * This function is used to generate encryption keys of the required length from a base key.
     *
     * @param string $key Base key to derive from
     * @param int $length Desired length of the derived key in bytes
     * @param string|null $salt Optional salt value to add randomness to the derived key. At most
     *                          MAX_SALT_BYTES bytes and no NUL byte: HMAC (HKDF-Extract) would make
     *                          "s", "s\0" and "s\0\0" the same salt, and hash a longer one.
     * @param string $info Domain label: keys derived for different purposes never coincide
     *
     * @throws \InvalidArgumentException For a short key, or a salt with a NUL byte or over 64 bytes
     * @throws \Exception
     * @return string
     */
    private static function deriveKey(#[\SensitiveParameter] string $key, int $length, ?string $salt = "", string $info = 'derived-key'): string {
        self::assertKeyLength($key);
        self::assertSalt($salt);

        return hash_hkdf(
            'sha256',
            $key,
            $length,
            $info,
            ($salt ?? "")
        );
    }

    /**
     * Refuses a salt that would not be a distinct HKDF salt: one with a NUL byte (HMAC pads a
     * short key with NULs, so "s" and "s\0" derive the same key) or longer than 64 bytes (hashed
     * to 32 by HMAC, so S and SHA-256(S) derive the same key). Every derivation — DB cells, local
     * values, blind indexes, cross-platform passphrases and file keys (whose salt is read from the
     * file header) — goes through this, so a salt names exactly one key everywhere.
     *
     * @param string|null $salt Salt as given to a public method (NULL is "")
     *
     * @throws \InvalidArgumentException
     * @return void
     */
    private static function assertSalt(?string $salt): void {
        if ($salt === null) {
            return;
        }
        if (strlen($salt) > self::MAX_SALT_BYTES) {
            throw new \InvalidArgumentException("Invalid salt: at most " . self::MAX_SALT_BYTES . " bytes (" . strlen($salt) . " given).");
        }
        if (str_contains($salt, "\0")) {
            throw new \InvalidArgumentException("Invalid salt: it must not contain a NUL byte.");
        }
    }

    /**
     * Converts a value to the string an encrypt/hash method operates on.
     *
     * The old `(string) $value` turned EVERY array into the literal "Array" (with only a warning):
     * encryptDataDB/encryptLocal stored "Array" for real data — silent, unrecoverable corruption —
     * and generateSearchHash gave every array the same blind index. A non-Stringable object raised
     * an \Error past the documented \Exception. Both are refused now.
     *
     * @param mixed $value Scalar or Stringable. true/false become "1"/"0".
     * @param string $method Calling method, for the message
     *
     * @throws \InvalidArgumentException For an array, a non-Stringable object or a resource
     * @return string
     */
    private static function scalarToString(#[\SensitiveParameter] mixed $value, string $method): string {
        if (is_string($value)) {
            return $value;
        }
        if (is_bool($value)) {
            return ($value ? "1" : "0");
        }
        if (is_int($value) || is_float($value) || $value instanceof \Stringable) {
            return (string) $value;
        }

        throw new \InvalidArgumentException(
            "{$method}() accepts a string, int, float, bool, Stringable or null; " . get_debug_type($value) . " given."
        );
    }

    /**
     * Size of $rawBytes once base64-encoded, as a length-encoded block carries it: 4*ceil(n/3).
     *
     * @param int $rawBytes Raw payload size
     *
     * @return int|float A float only for a size too large for a PHP int (block sizes near PHP_INT_MAX)
     */
    private static function encodedBlockBytes(int $rawBytes): int|float {
        // intdiv() first: ($rawBytes + 2) would overflow for a size near PHP_INT_MAX.
        return intdiv($rawBytes, 3) * 4 + ($rawBytes % 3 === 0 ? 0 : 4);
    }

    /**
     * The smallest usable max-encoded-block limit: the encoded size of the largest FIXED-size block
     * every file contains — the hex file id, 44 bytes. Below it not even an empty file could be
     * written or read. The other fixed blocks are smaller: cipher name (16), version (4), key id
     * (24), and the smallest data block, one byte of ciphertext plus its tag (24). The end marker
     * holds the block count plus a tag, so a 44-byte limit still fits the end marker of any file of
     * fewer than 10^17 blocks.
     *
     * @return int
     */
    private static function fileMinEncodedBlockBytes(): int {
        return (int) max(
            self::encodedBlockBytes(strlen(self::FILE_CIPHER)),
            self::encodedBlockBytes(strlen(self::FILE_VERSION)),
            self::encodedBlockBytes(2 * self::KEY_ID_BYTES),
            self::encodedBlockBytes(2 * self::FILE_ID_BYTES),
            self::encodedBlockBytes(1 + self::GCM_TAG_BYTES)
        );
    }

    /**
     * Refuses to encrypt when a block could be written that decryptFile would refuse to read.
     *
     * The limit used to be enforced on READ only: a large enough block size (or a huge salt)
     * produced a file that the encrypt call reported as a success and that could never be
     * decrypted. The check is made against the CONFIGURED block size, not against the size of the
     * file at hand, so a bad configuration fails on every call instead of only on the first file
     * that happens to be large.
     *
     * A v3 data block is the ciphertext AND its 16-byte tag, so its encoded size is
     * 4*ceil((blockBytes + 16) / 3), and the largest block size a limit L allows is
     * 3*floor(L/4) - 16 — 12.582.896 bytes under the default limit.
     *
     * @param int $blockBytes Plaintext bytes per data block
     * @param string $salt Salt as it will be written to the header
     *
     * @throws \Exception
     * @return void
     */
    private static function assertFileBlocksFitLimit(int $blockBytes, string $salt): void {
        $limit = self::getFileMaxEncodedBlockBytes();
        $largestBlock = intdiv($limit, 4) * 3 - self::GCM_TAG_BYTES;

        if ($blockBytes > $largestBlock) {
            // $blockBytes + 16 may exceed PHP_INT_MAX: computed in float, it is only for the message.
            $encodedBlock = ($blockBytes > PHP_INT_MAX - self::GCM_TAG_BYTES)
                ? ((float) $blockBytes + self::GCM_TAG_BYTES) / 3 * 4
                : self::encodedBlockBytes($blockBytes + self::GCM_TAG_BYTES);

            throw new \Exception(sprintf(
                "Refusing to encrypt: a %d-byte plaintext block (setFileEncryptBlocksBytes) is written, with its %d-byte tag, as a "
                . "%.0f-byte base64 block, above the max-encoded-block limit of %d bytes (setFileMaxEncodedBlockBytes); decryptFile "
                . "would refuse it and the file could never be decrypted. Lower the block size to at most %d bytes, or raise the "
                . "limit to at least %.0f bytes — and decrypt under a limit at least that large.",
                $blockBytes,
                self::GCM_TAG_BYTES,
                $encodedBlock,
                $limit,
                $largestBlock,
                $encodedBlock
            ));
        }

        $encodedSalt = self::encodedBlockBytes(strlen($salt));
        if ($encodedSalt > $limit) {
            throw new \Exception(sprintf(
                "Refusing to encrypt: a %d-byte salt is written as a %.0f-byte header block, above the max-encoded-block limit of "
                . "%d bytes (setFileMaxEncodedBlockBytes); decryptFile would refuse it. Use a shorter salt, or raise the limit "
                . "to at least %.0f bytes — and decrypt under a limit at least that large.",
                strlen($salt),
                $encodedSalt,
                $limit,
                $encodedSalt
            ));
        }
    }

    /**
     * Reads one length-encoded block, "{length}-{base64}", and returns its DECODED payload.
     *
     * Strict on purpose. The header blocks are authenticated only indirectly, and every declared
     * length precedes an allocation, so the container accepts exactly one byte sequence per file:
     *  - the length is canonical decimal: digits only, no sign, no leading zero, never 0 (fread()
     *    with 0 is a ValueError), within getFileMaxEncodedBlockBytes() and within what is left of
     *    the file — checked BEFORE the read, which allocates the declared length up front, so a
     *    hostile length cannot force a huge allocation ahead of authentication;
     *  - the payload is the CANONICAL base64 of what it decodes to. PHP's strict base64_decode()
     *    still skips whitespace and ignores non-zero padding bits, so a modified file could decode
     *    to identical bytes and decrypt "successfully".
     *
     * Every failure THROWS, naming $what. A declared length above the limit gets a message naming
     * the setter, because the ordinary cause is a file written by a process with a raised limit.
     *
     * @param resource $fp File pointer opened for reading
     * @param string $what Name of the block, for the error message
     *
     * @throws \Exception
     * @return string|null The decoded payload (never ""), or NULL at a clean end of file — nothing
     *                     at all left to read. Callers decide whether that EOF is legitimate.
     */
    private static function readLengthEncodedBlock($fp, string $what): ?string {
        $limit = self::getFileMaxEncodedBlockBytes();
        $limitString = (string) $limit;

        $digits = "";
        while (true) {
            // @: a read error (e.g. a byte-range lock on Windows) ends in an exception or a
            // "truncated" failure below — a raw notice would only leak the path.
            $char = @fgetc($fp);
            if ($char === false) {
                if ($digits === "") {
                    return null;
                }
                throw new \Exception("Error on reading {$what}: the file ends inside a block length (truncated).");
            }
            if ($char === "-") {
                break;
            }
            if (strspn($char, "0123456789") !== 1 || ($digits === "" && $char === "0")) {
                throw new \Exception("Error on reading {$what}: malformed block length.");
            }

            $digits .= $char;
            if (strlen($digits) > strlen($limitString)) {
                throw self::blockOverLimitException($what, "at least " . $digits, $limit);
            }
        }

        if ($digits === "") {
            throw new \Exception("Error on reading {$what}: malformed block length.");
        }
        // Same number of digits and no leading zeros: comparing the strings compares the numbers,
        // with no int overflow for a length near PHP_INT_MAX.
        if (strlen($digits) === strlen($limitString) && strcmp($digits, $limitString) > 0) {
            throw self::blockOverLimitException($what, $digits, $limit);
        }

        $length = (int) $digits;

        // fread() allocates the full $length up front, so a 20-byte file declaring a block just
        // under the limit would still cost a limit-sized allocation. Compare with what is left.
        $stat = fstat($fp);
        $position = ftell($fp);
        if ($stat !== false && $position !== false && $length > $stat['size'] - $position) {
            throw new \Exception("Error on reading {$what}: the file ends inside a block (truncated).");
        }

        $data = @fread($fp, $length);
        if ($data === false || strlen($data) !== $length) {
            throw new \Exception("Error on reading {$what}: the file ends inside a block (truncated).");
        }

        // Canonical base64, checked WITHOUT re-encoding the whole block (a second block-sized copy
        // that raised the peak memory of a read): the alphabet, the length, the padding and the
        // final bits are checked separately. PHP's strict base64_decode() alone would still skip
        // whitespace and ignore non-zero padding bits.
        $padding = $length - strlen(rtrim($data, "="));
        if (
            $length % 4 !== 0
            || $padding > 2
            || strspn($data, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/") !== $length - $padding
        ) {
            throw new \Exception("Error on reading {$what}: the block is not canonical base64.");
        }

        $decoded = base64_decode($data, true);
        if ($decoded === false || $decoded === "") {
            throw new \Exception("Error on reading {$what}: the block is not canonical base64.");
        }

        // Non-zero bits under the padding decode to the same bytes: re-encode only the last quantum.
        $tail = strlen($decoded) % 3;
        if (base64_encode(substr($decoded, -($tail === 0 ? 3 : $tail))) !== substr($data, -4)) {
            throw new \Exception("Error on reading {$what}: the block is not canonical base64.");
        }

        return $decoded;
    }

    /**
     * readLengthEncodedBlock() for a block that MUST be present: an end of file there is a
     * truncation, never a clean end.
     *
     * @param resource $fp File pointer opened for reading
     * @param string $what Name of the block, for the error message
     *
     * @throws \Exception
     * @return string
     */
    private static function readRequiredLengthEncodedBlock($fp, string $what): string {
        $block = self::readLengthEncodedBlock($fp, $what);
        if ($block === null) {
            throw new \Exception("Error on reading {$what}: the file ends before it (truncated).");
        }

        return $block;
    }

    /**
     * The error for a block whose declared length exceeds the max-encoded-block limit.
     *
     * @param string $what Name of the block
     * @param string $declared Declared length, as read
     * @param int $limit Limit in effect
     *
     * @return \Exception
     */
    private static function blockOverLimitException(string $what, string $declared, int $limit): \Exception {
        return new \Exception(
            "Error on reading {$what}: the block declares {$declared} encoded bytes, above the max-encoded-block limit of "
            . "{$limit} bytes in effect in this process. If the file is trusted and was encrypted by a process with a larger "
            . "block size, raise the limit with Security::setFileMaxEncodedBlockBytes() to at least the declared size before "
            . "decrypting; otherwise the file is corrupt or hostile."
        );
    }

    /**
     * Writes $raw as one length-encoded block: "{length}-{base64}".
     *
     * @param resource $fp File pointer opened for writing
     * @param string $raw Raw content to be encoded and written; never "" (it would read back as the
     *                    rejected "0-")
     * @param string $what Name of the block, for the error message
     *
     * @throws \Exception When the block did not reach the stream in full
     * @return void
     */
    private static function writeLengthEncodedBlock($fp, #[\SensitiveParameter] string $raw, string $what): void {
        $encoded = base64_encode($raw);

        // Two writes rather than one concatenation: no third copy of a multi-megabyte block.
        self::writeAll($fp, strlen($encoded) . "-", $what);
        self::writeAll($fp, $encoded, $what);
    }

    /**
     * Writes $data in full or throws.
     *
     * A PARTIAL write is a failure. fwrite() returns a SHORT count (or 0) rather than false on a
     * full disk or an exhausted quota; accepting it truncates the output while the caller reports
     * success. Every stream written here is a local file this class opened, so a short count is
     * never a benign "try again later".
     *
     * @param resource $fp File pointer opened for writing
     * @param string $data Bytes to write
     * @param string $what Name of what is written, for the error message
     *
     * @throws \Exception
     * @return void
     */
    private static function writeAll($fp, #[\SensitiveParameter] string $data, string $what): void {
        $length = strlen($data);
        $written = @fwrite($fp, $data);
        if ($written === false || $written !== $length) {
            throw new \Exception(
                "Error on writing {$what}: only " . (int) $written . " of {$length} bytes reached the file (disk full or quota exceeded?)."
            );
        }
    }

    /**
     * The GCM AAD of one file block: binds it to its file, the format version, its kind ("D" data,
     * "F" end marker) and its position, so reorder, duplication, cross-file splice and header
     * tamper all fail authentication. Shared by both directions so they cannot drift apart.
     *
     * @param string $fileId Per-file id, as written in the header
     * @param string $kind "D" or "F"
     * @param int $index Position of a data block; the block count for the end marker
     *
     * @return string
     */
    private static function fileAad(string $fileId, string $kind, int $index): string {
        return $fileId . "|" . self::FILE_VERSION . "|" . $kind . "|" . $index;
    }

    /**
     * The nonce of block $index of a v3 file: the block counter as a 12-byte big-endian integer.
     * Data blocks are 0..n-1 and the end marker of an n-block file is n, so no nonce repeats within
     * a file; and every file has its own key, so no (key, nonce) pair is ever used twice.
     *
     * @param int $index Block position (the block count for the end marker)
     *
     * @return string 12 bytes
     */
    private static function fileV3Nonce(int $index): string {
        return "\0\0\0\0" . pack('J', $index);
    }

    /**
     * Encrypts one v3 block and writes it as a single length-encoded block: ciphertext || tag.
     *
     * @param resource $fp File pointer opened for writing
     * @param string $key The file's own key
     * @param string $fileId Per-file id
     * @param string $kind "D" (data) or "F" (end marker)
     * @param int $index Position of a data block; the block count for the end marker
     * @param string $plaintext Non-empty plaintext
     *
     * @throws \Exception
     * @return void
     */
    private static function writeFileV3Block($fp, #[\SensitiveParameter] string $key, string $fileId, string $kind, int $index, #[\SensitiveParameter] string $plaintext): void {
        $tag = "";
        $ciphertext = openssl_encrypt(
            $plaintext,
            self::FILE_CIPHER,
            $key,
            OPENSSL_RAW_DATA,
            self::fileV3Nonce($index),
            $tag,
            self::fileAad($fileId, $kind, $index),
            self::GCM_TAG_BYTES
        );

        $isData = ($kind === "D");
        if ($ciphertext === false || strlen($ciphertext) !== strlen($plaintext)) {
            throw new \Exception($isData ? "Error on creating cipher of plaintext" : "Error on creating end marker");
        }
        if (strlen($tag) !== self::GCM_TAG_BYTES) {
            throw new \Exception($isData ? "Error on validating tag length" : "Error on validating end marker tag length");
        }

        self::writeLengthEncodedBlock($fp, $ciphertext . $tag, $isData ? "ciphertext" : "end marker");
    }

    /**
     * Resolves and validates the real source file path.
     *
     * @param string $source Source file path (or the tmp_name of an upload)
     *
     * @throws \Exception When it does not exist or is not a regular file
     * @return string Returns the validated real source file path
     */
    private static function getRealSource(string $source) : string {
        // realpath("") is the current DIRECTORY, not "no file"; and a NUL byte makes realpath()
        // raise a ValueError — an \Error past every documented `catch (\Exception)`.
        $ret = ($source === "" || str_contains($source, "\0") ? false : realpath($source));
        if ($ret === false && $source !== "" && !str_contains($source, "\0") && is_uploaded_file($source)) {
            // A genuine PHP upload whose realpath() failed: keep the tmp path itself.
            $ret = $source;
        }

        if ($ret === false || $ret === "") {
            throw new \Exception("File not found: the source path does not exist.");
        }

        // realpath() resolves a DIRECTORY too. Read as a file it came back empty on POSIX, so
        // the file encryption wrote a valid ciphertext of nothing and reported success.
        if (!is_file($ret)) {
            throw new \Exception("The source is not a regular file.");
        }

        return $ret;
    }

    /**
     * Resolves and validates the destination file path for writing.
     * It extracts the file name and directory, creates a missing target directory (with
     * File::getDefaultMode() — never with the caller's FILE mode: a '0600' directory has no execute
     * bit and nothing could be created inside it), and normalizes the final path.
     *
     * @param string $destination Destination file path
     *
     * @throws \Exception
     * @return string Returns the validated full destination file path
     */
    private static function getRealDestination(string $destination) : string {
        // Checked here too, not only trusted to File::getPathInfo(): a NUL byte reaching a
        // filesystem function is a ValueError, and a blank path must never resolve to the cwd.
        if (trim($destination) === "" || str_contains($destination, "\0")) {
            throw new \Exception("Invalid destination path provided for writing!");
        }

        $destPath = File::getPathInfo($destination, keepFileNotExists: true, createPath: true);

        // Strict checks: empty() also rejected a destination file literally named "0".
        if (($destPath['path'] ?? "") === "" || ($destPath['file'] ?? "") === "") {
            throw new \Exception("Invalid destination path provided for writing!");
        }

        if (($destPath['dir'] ?? "") === "" || !is_dir($destPath['dir'])) {
            throw new \Exception("Error on creating destination path!");
        }

        return $destPath['path'];
    }

    /**
     * Rejects a file operation whose destination IS the source file.
     *
     * The destination is only replaced once the output is complete, so an in-place call would no
     * longer shred the input mid-read — but it would REPLACE the only copy of the input with the
     * output. For encryptFile that is irreversible the moment the key is mistyped or lost, and
     * for decryptFile in append mode it is meaningless. It is refused, loudly, before anything
     * is opened; write elsewhere and rename afterwards.
     *
     * Identity is decided on RESOLVED paths and on file identity, never on the raw strings:
     * './x' vs 'x', a trailing separator, '..' segments, a symlink to the source and — on Windows
     * — an 8.3 short name or a different case all name the SAME file while comparing unequal as
     * strings.
     *
     * Two checks, because neither alone is sufficient:
     *  1. Device+inode equality. This is the PRIMARY check and the only one that catches a HARD
     *     LINK or a junction: those are second, equally real names for one file, so realpath()
     *     correctly reports two different paths and no path comparison can see through them.
     *     Skipped when the platform reports no inode (ino 0) rather than guessing — an
     *     unavailable inode must not make every ordinary call fail.
     *  2. Canonical path equality (realpath), as the FALLBACK for a platform with no inodes.
     *     realpath() output is canonical but not guaranteed fully expanded (it can leave an 8.3
     *     short name in the prefix), so two of its results can differ for one file: check 1 leads.
     *
     * Case is deliberately NOT folded, on any platform: a directory can opt into case sensitivity
     * (fsutil; WSL does it by default), where 'x.txt' and 'X.TXT' are two different files. On a
     * case-insensitive volume the two spellings are one file, so realpath() returns the same
     * on-disk name for both AND they share an inode.
     *
     * @param string $source Resolved source path, as returned by getRealSource()
     * @param string $destination Resolved destination path, as returned by getRealDestination()
     *
     * @throws \Exception If the destination resolves to the same file as the source
     * @return void
     */
    private static function assertDestinationIsNotSource(string $source, string $destination): void {
        $message = "The destination must not be the same file as the source. The output replaces the "
            . "destination, so an in-place call would replace the only copy of the input; write to a "
            . "different path.";

        clearstatcache(true, $source);
        clearstatcache(true, $destination);

        // realpath() returns false for a path that does not exist — the normal case for a
        // destination. Fall back to the given path then: getRealSource()/getRealDestination() have
        // already resolved everything that CAN be resolved.
        $sourceReal = realpath($source);
        $destinationReal = realpath($destination);

        $paths = [];
        foreach ([($sourceReal === false ? $source : $sourceReal), ($destinationReal === false ? $destination : $destinationReal)] as $path) {
            // Unify the separators ONLY on Windows, where '/' and '\' are interchangeable. On
            // POSIX a backslash is an ordinary, legal character in a file name.
            if (DIRECTORY_SEPARATOR === "\\") {
                $path = str_replace("/", DIRECTORY_SEPARATOR, $path);
            }

            // Drop trailing separators ("x/" is the same file as "x") without eating a root.
            while (strlen($path) > 1 && str_ends_with($path, DIRECTORY_SEPARATOR)) {
                $path = substr($path, 0, -1);
            }

            $paths[] = $path;
        }

        if ($paths[0] === $paths[1]) {
            throw new \Exception($message);
        }

        // Distinct canonical paths can still be one file (hard link, junction). That needs both
        // sides to exist: an unresolvable destination does not exist, hence is not the source.
        if ($sourceReal === false || $destinationReal === false) {
            return;
        }

        $sourceStat = @stat($sourceReal);
        $destinationStat = @stat($destinationReal);
        if ($sourceStat === false || $destinationStat === false) {
            return;
        }

        // An inode of 0 means "not reported by this platform/filesystem", NOT "inode zero".
        if (empty($sourceStat['ino']) || empty($destinationStat['ino'])) {
            return;
        }

        if ($sourceStat['ino'] === $destinationStat['ino'] && $sourceStat['dev'] === $destinationStat['dev']) {
            throw new \Exception($message);
        }
    }

    /**
     * Parses the caller's octal permission mode BEFORE anything is touched.
     *
     * File::getPermissionMode() silently turns a malformed mode into the 0755 default — wider than
     * what a caller asking for '0600' on a decrypted secret wanted — so a malformed mode is refused
     * here instead, like File::writeFile() does.
     *
     * @param string|null $permissionMode Octal string such as "0600"; NULL = not given
     *
     * @throws \InvalidArgumentException When given but not an octal mode <= 07777
     * @return int|null
     */
    private static function parseFileMode(?string $permissionMode): ?int {
        if ($permissionMode === null) {
            return null;
        }

        $length = strlen($permissionMode);
        if ($length < 1 || $length > 5 || strspn($permissionMode, "01234567") !== $length || octdec($permissionMode) > 07777) {
            throw new \InvalidArgumentException("Invalid permission mode '{$permissionMode}': expected an octal string such as '0600'.");
        }

        return (int) octdec($permissionMode);
    }

    /**
     * Refuses to replace a READ-ONLY destination unless the caller passed a $permissionMode.
     *
     * The old code chmod()ed every existing destination to the 0755 default before writing, so a
     * read-only file was silently made writable (and executable) and overwritten, on every
     * platform. A read-only bit is taken to mean "do not overwrite" now; an explicit mode is the
     * caller saying otherwise.
     *
     * @param string $destination Resolved destination path
     * @param int|null $mode Parsed permission mode
     *
     * @throws \Exception
     * @return void
     */
    private static function assertDestinationReplaceable(string $destination, ?int $mode): void {
        clearstatcache(true, $destination);
        if ($mode === null && is_file($destination) && !is_writable($destination)) {
            throw new \Exception(
                "The destination exists and is read-only; it is only replaced when a \$permissionMode is given."
            );
        }
    }

    /**
     * Creates the staging file the file functions write into, instead of writing the destination
     * directly: a NEW, exclusively created sibling of $destination (so the final rename() stays on
     * one filesystem and is atomic, and 'x' never opens a file or symlink someone else planted).
     *
     * It is created OWNER-ONLY (umask 077) and keeps that mode while it is written. Permissions are
     * checked when a file is opened, not on each read, so a staging file created 0644 and
     * narrowed afterwards could be opened by another user in between — who would then read every
     * byte of plaintext written later. applyStagingMode() sets the final mode once it is complete.
     *
     * @param string $destination Resolved destination path
     *
     * @throws \Exception
     * @return array{0: string, 1: resource} [staging path, handle opened for writing]
     */
    private static function openStagingFile(string $destination): array {
        $directory = dirname($destination);
        $path = "";
        $fp = false;
        $oldUmask = umask(0077);
        try {
            for ($attempt = 0; $attempt < 3 && $fp === false; $attempt++) {
                $path = $directory . DIRECTORY_SEPARATOR . ".phphelper-" . bin2hex(self::secureRandomBytes(8)) . ".part";
                $fp = @fopen($path, 'xb');
                if ($fp === false && !file_exists($path)) {
                    break;
                }
            }
        } finally {
            umask($oldUmask);
        }

        if ($fp === false) {
            throw new \Exception("Error while writing to the destination file: cannot create a staging file in its directory.");
        }

        return [$path, $fp];
    }

    /**
     * Gives a COMPLETE staging file its final mode, right before it replaces the destination:
     * $mode when given; otherwise the permission bits of the destination it replaces (a 0600 file
     * must not come back 0644); otherwise what a plain new file gets (0666 & ~umask).
     *
     * @param string $stagingPath Finished, closed staging file
     * @param string $destination Resolved destination path
     * @param int|null $mode Parsed permission mode
     *
     * @throws \Exception When an explicit $mode cannot be applied
     * @return void
     */
    private static function applyStagingMode(string $stagingPath, string $destination, ?int $mode): void {
        $explicitMode = ($mode !== null);
        if (!$explicitMode) {
            clearstatcache(true, $destination);
            $existing = (is_file($destination) ? @fileperms($destination) : false);
            $mode = ($existing === false ? (0666 & ~umask()) : ($existing & 07777));
        }

        // Only a mode the CALLER asked for is fatal to miss; the fallbacks are best effort (some
        // filesystems do not model permission bits at all).
        if (!@chmod($stagingPath, $mode) && $explicitMode) {
            throw new \Exception("Error while writing to the destination file: cannot apply permission mode " . sprintf('%04o', $mode) . ".");
        }
    }

    /**
     * Flushes and closes a finished staging file.
     *
     * @param resource $fp Staging file handle; closed on return, whatever happens
     *
     * @throws \Exception
     * @return void
     */
    private static function closeStagingFile($fp): void {
        $flushed = @fflush($fp);
        // Best effort: without it a power loss right after the rename() can leave an empty file on
        // some filesystems, but not every filesystem supports it, so failing here is not fatal.
        @fsync($fp);
        $closed = @fclose($fp);

        if (!$flushed || !$closed) {
            throw new \Exception("Error while writing to the destination file: it could not be flushed to disk.");
        }
    }

    /**
     * Moves a finished staging file over $destination with one rename(): a reader, a crash or a
     * killed process sees either the previous destination or the complete new one — never a
     * partial file and never unauthenticated plaintext.
     *
     * @param string $stagingPath Finished staging file
     * @param string $destination Resolved destination path
     * @param int|null $mode Parsed permission mode
     *
     * @throws \Exception When the destination cannot be replaced; the staging file is left for the
     *                    caller to remove
     * @return void
     */
    private static function commitStagingFile(string $stagingPath, string $destination, ?int $mode): void {
        clearstatcache(true, $destination);
        if ($mode !== null && is_file($destination) && !is_writable($destination)) {
            // Windows cannot rename over a read-only file. Its replacement carries $mode anyway, so
            // granting $mode to the file about to be replaced changes nothing that survives.
            @chmod($destination, $mode);
        }

        for ($attempt = 1; ; $attempt++) {
            if (@rename($stagingPath, $destination)) {
                return;
            }
            // Windows only: a scanner or indexer can hold a freshly closed file for a moment.
            if (DIRECTORY_SEPARATOR !== "\\" || $attempt >= 5) {
                break;
            }
            usleep(20000 * $attempt);
        }

        throw new \Exception(
            "Error while writing to the destination file: the finished output could not be moved into place "
            . "(read-only, open in another process, or not writable?)."
        );
    }

    /**
     * decryptFile's append mode: copies an AUTHENTICATED staging file onto the end of
     * $destination (or moves it into place when $destination does not exist yet).
     *
     * The copy is the only step that writes into the caller's existing file, and it only starts
     * once every block has been verified. If it comes up short, the destination is truncated back
     * to the length it had, so parts appended by earlier calls survive.
     *
     * A destination that is a SYMLINK is refused. Append is the one step that writes into the
     * destination instead of renaming over it, and fopen('ab') follows links: the verified
     * plaintext would be appended to — and $mode applied to — whatever the link points at. ("w"
     * mode replaces a link with a regular file.) After the open, the file actually opened is
     * compared (device + inode) with the directory entry, so a link planted in between is caught
     * too.
     *
     * @param string $stagingPath Finished staging file
     * @param string $destination Resolved destination path
     * @param int|null $mode Parsed permission mode
     *
     * @throws \Exception
     * @return void
     */
    private static function appendStagingFile(string $stagingPath, string $destination, ?int $mode): void {
        clearstatcache(true, $destination);
        if (!is_file($destination)) {
            self::commitStagingFile($stagingPath, $destination, $mode);
            return;
        }

        if (is_link($destination)) {
            throw new \Exception(
                "The destination is a symbolic link: append mode writes into the destination file itself and never through "
                . "a link. Replace the link, or decrypt in \"w\" mode."
            );
        }

        if ($mode !== null) {
            @chmod($destination, $mode);
        }

        $fpDestination = @fopen($destination, 'ab');
        $fpStaging = @fopen($stagingPath, 'rb');
        if ($fpDestination === false || $fpStaging === false) {
            if ($fpDestination !== false) {
                @fclose($fpDestination);
            }
            if ($fpStaging !== false) {
                @fclose($fpStaging);
            }
            throw new \Exception("Error while writing to the destination file.");
        }

        // The file opened must be the directory entry checked above. Skipped when the platform
        // reports no inode (0) rather than guessing.
        clearstatcache(true, $destination);
        $entryStat = @lstat($destination);
        $openStat = @fstat($fpDestination);
        if (
            $entryStat === false || $openStat === false || !empty($entryStat['ino']) && !empty($openStat['ino'])
            && ($entryStat['ino'] !== $openStat['ino'] || $entryStat['dev'] !== $openStat['dev'])
        ) {
            @fclose($fpStaging);
            @fclose($fpDestination);
            throw new \Exception("Error while writing to the destination file: it changed while it was being opened.");
        }

        $entryLength = (int) ($openStat['size'] ?? 0);
        $expected = (int) (fstat($fpStaging)['size'] ?? -1);
        $copied = @stream_copy_to_stream($fpStaging, $fpDestination);
        $complete = ($copied === $expected && @fflush($fpDestination));
        if ($complete) {
            @fsync($fpDestination);
        } else {
            @ftruncate($fpDestination, $entryLength);
        }
        @fclose($fpStaging);
        @fclose($fpDestination);

        if (!$complete) {
            throw new \Exception(
                "Error on writing plaintext: the decrypted part could not be appended in full; the destination was "
                . "truncated back to its previous length."
            );
        }

        @unlink($stagingPath);
    }

    /**
     * Returns the block size (plaintext bytes) read per iteration by encryptFile.
     *
     * When no value is set (initial state, or after setFileEncryptBlocksBytes(null)), the default
     * of 3.200.000 is installed and returned, so this never returns 0.
     *
     * @return int Always >= 1
     */
    public static function getFileEncryptBlocksBytes(): int
    {
        if (empty(self::$fileEncryptBlocksBytes)) {
            self::setFileEncryptBlocksBytes(self::DEFAULT_FILE_ENCRYPT_BLOCK_BYTES);
        }

        return self::$fileEncryptBlocksBytes;
    }

    /**
     * Sets the block size (plaintext bytes) read per iteration during file encryption.
     *
     * encryptFile holds a few copies of one block in memory at a time (plaintext, ciphertext,
     * base64), so this is also what bounds its memory use. The block size is not recorded in the
     * file: decryptFile needs no setting to match it — except that every block, ciphertext plus its
     * 16-byte tag, must fit getFileMaxEncodedBlockBytes() (4*ceil((size+16)/3) <= limit, i.e. at
     * most 12.582.896 bytes under the default limit). That is checked when encryptFile runs, not
     * here, so the two setters can be called in either order.
     *
     * Any size is safe for the cipher: v3 files number their blocks under a key of their own, so a
     * tiny block size costs space and speed, never nonce safety.
     *
     * This is PROCESS-GLOBAL static state: on a long-lived worker (FPM child, queue worker, Swoole)
     * a value set here survives until it is changed or reset, across requests/jobs.
     *
     * @param int|null $fileEncryptBlocksBytes Block size in bytes; must be >= 1. NULL resets to the
     *                                         default (a real reset, not a no-op).
     *
     * @throws \InvalidArgumentException When a non-null value <= 0 is given. It is rejected LOUDLY
     *                                   and the value in effect is kept.
     * @return void
     */
    public static function setFileEncryptBlocksBytes(?int $fileEncryptBlocksBytes): void
    {
        // NULL means "reset": 0 is the sentinel getFileEncryptBlocksBytes() treats as "unset".
        if ($fileEncryptBlocksBytes === null) {
            self::$fileEncryptBlocksBytes = 0;
            return;
        }

        if ($fileEncryptBlocksBytes <= 0) {
            throw new \InvalidArgumentException("Invalid file encryption block size: must be >= 1 byte, or null to reset to the default.");
        }

        self::$fileEncryptBlocksBytes = $fileEncryptBlocksBytes;
    }

    /**
     * Returns the largest length-encoded block (bytes, base64 as written on disk) an encrypted
     * file may contain — see setFileMaxEncodedBlockBytes().
     *
     * When no value is set (initial state, or after setFileMaxEncodedBlockBytes(null)), the default
     * of 16.777.216 (16 MiB) is installed and returned.
     *
     * @return int Always >= 44
     */
    public static function getFileMaxEncodedBlockBytes(): int
    {
        if (empty(self::$fileMaxEncodedBlockBytes)) {
            self::setFileMaxEncodedBlockBytes(self::DEFAULT_FILE_MAX_ENCODED_BLOCK_BYTES);
        }

        return self::$fileMaxEncodedBlockBytes;
    }

    /**
     * Sets the largest length-encoded block (bytes, base64 as written on disk) an encrypted file
     * may contain. It is enforced on BOTH sides:
     *  - decryptFile refuses a block that declares more, BEFORE allocating anything, so a corrupt
     *    or hostile file cannot force a huge allocation ahead of authentication. While it reads a
     *    block that IS within the limit it holds about 1.75x the encoded size (the encoded bytes,
     *    the decoded ciphertext and the plaintext of one block): a file with a block at the limit
     *    needs memory_limit above ~1.75 x limit, or the process dies with a memory fatal that no
     *    catch can see (and the staging file stays behind). The default, 16 MiB, fits a 128M
     *    memory_limit; raise the limit only together with memory_limit.
     *  - encryptFile refuses, before touching the destination, a configuration that could write
     *    a larger block: a plaintext block size (setFileEncryptBlocksBytes) whose block — the
     *    ciphertext plus its 16-byte tag, base64-encoded, 4*ceil((n+16)/3) bytes — or a salt whose
     *    base64 form exceeds it. The largest plaintext block a limit L allows is
     *    3*floor(L/4) - 16 bytes — 12.582.896 under the default.
     *
     * CROSS-PROCESS: the limit is not recorded in the file. A file written under a raised limit
     * must be decrypted under a limit at least as large; decryptFile's error names the size it
     * found and this setter.
     *
     * This is PROCESS-GLOBAL static state, like setFileEncryptBlocksBytes().
     *
     * @param int|null $maxEncodedBlockBytes Limit in bytes, >= 44: the encoded size of the largest
     *                                       fixed-size block every file contains (its 32-char
     *                                       file id). Below that no file — not even an empty one —
     *                                       could be written or read, so such a value is rejected
     *                                       here rather than failing on every call. NULL resets to
     *                                       the default of 16 MiB.
     *
     * @throws \InvalidArgumentException When a non-null value below the minimum is given. The value
     *                                   in effect is kept.
     * @return void
     */
    public static function setFileMaxEncodedBlockBytes(?int $maxEncodedBlockBytes): void
    {
        if ($maxEncodedBlockBytes === null) {
            self::$fileMaxEncodedBlockBytes = 0;
            return;
        }

        $minimum = self::fileMinEncodedBlockBytes();
        if ($maxEncodedBlockBytes < $minimum) {
            throw new \InvalidArgumentException(
                "Invalid max encoded block size {$maxEncodedBlockBytes}: must be >= {$minimum} bytes (the encoded size of the "
                . "file id block every encrypted file contains), or null to reset to the default."
            );
        }

        self::$fileMaxEncodedBlockBytes = $maxEncodedBlockBytes;
    }

    /**
     * Generates a new random master key, base64-encoded for an environment variable or a secrets
     * file. Decode it with keyFromBase64() (or build a Keyring with Keyring::fromBase64()).
     *
     * This is the way to make a key. A passphrase typed by a person is accepted by every method as
     * long as it is 32 bytes, but HKDF is fast and adds no strength, so a guessable passphrase can
     * be brute-forced offline from a single ciphertext.
     *
     * @throws \Exception When no cryptographically strong RNG is available
     * @return string Base64 of 32 random bytes (44 characters)
     */
    public static function generateKey(): string {
        return base64_encode(self::secureRandomBytes(self::MIN_KEY_BYTES));
    }

    /**
     * Decodes a key made by generateKey(). Surrounding whitespace (a trailing newline from a
     * secrets file) is ignored; anything else must be strict base64 of EXACTLY 32 bytes, so a
     * truncated or mistyped variable fails here instead of silently becoming another key.
     *
     * @param string $encoded Base64-encoded key
     *
     * @throws \InvalidArgumentException When the value is not strict base64 of exactly 32 bytes
     * @return string The raw 32-byte key
     */
    public static function keyFromBase64(#[\SensitiveParameter] string $encoded): string {
        $key = base64_decode(trim($encoded), true);
        if ($key === false || strlen($key) !== self::MIN_KEY_BYTES) {
            throw new \InvalidArgumentException(
                "Invalid key: expected base64 of exactly " . self::MIN_KEY_BYTES . " bytes, as Security::generateKey() produces."
            );
        }

        return $key;
    }

    /**
     * The id of a master key: 16 hex characters derived from the key with HKDF (info "key-id").
     * It is written into every DB and local envelope, and it reveals nothing about the key.
     *
     * An id can be all decimal digits (about one key in 2.000): then PHP turns it into an INT when
     * it is used as an array key — in Keyring::all() and generateSearchHashes() — so compare ids
     * as strings ((string) $id === $other), never with === on array keys.
     *
     * @param string|Keyring $key Raw master key (>= 32 bytes), or a keyring (the id of its current key)
     *
     * @throws \InvalidArgumentException For a key shorter than 32 bytes
     * @return string 16 lowercase hex characters
     */
    public static function keyId(#[\SensitiveParameter] string|Keyring $key): string {
        if ($key instanceof Keyring) {
            return $key->currentId();
        }
        self::assertKeyLength($key);

        return bin2hex(hash_hkdf('sha256', $key, self::KEY_ID_BYTES, 'key-id'));
    }

    /**
     * Builds the AAD (context) for encryptDataDB/decryptDataDB from where the value lives, in one
     * canonical, unambiguous form — hand-built strings such as "a.b:c" can collide when a name
     * contains the separator, and two code paths formatting the same cell differently can no
     * longer decrypt each other's values.
     *
     * $version is the defense against REPLAY: without it, an attacker who can write to the
     * database (but has no key) can put back an OLDER genuine value of the same cell — an old
     * balance, an old role — and it decrypts. With a version that the application increments on
     * every write, an old value no longer matches the row's current version. See SECURITY.md for
     * how to keep that version and what it does not cover.
     *
     * ```php
     * $aad = Security::dbContext('wallets', 'balance', $row['id'], $row['balance_version']);
     * ```
     *
     * @param string $table Table name (non-empty)
     * @param string $column Column name (non-empty)
     * @param string|int $rowId Primary key of the row (non-empty). A string or an int ONLY: a
     *                          float is refused rather than coerced (1.5 would silently become
     *                          row "1", and two rows would share one context), and so is a bool.
     * @param int|null $version Version of the value (>= 0), or null for a value that is not versioned
     *
     * @throws \InvalidArgumentException For an empty name or id, a float or bool id, a negative
     *                                   version, or invalid UTF-8
     * @return string The AAD to pass to encryptDataDB/decryptDataDB (a JSON array)
     */
    public static function dbContext(string $table, string $column, string|int|float|bool $rowId, ?int $version = null): string {
        // float|bool are in the signature only so that PHP hands them over unchanged (in coercive
        // mode a float passed to string|int becomes an int, with just a deprecation) — and they
        // are refused here.
        if (!is_string($rowId) && !is_int($rowId)) {
            throw new \InvalidArgumentException(
                "dbContext(): row id must be a string or an int; " . get_debug_type($rowId) . " given (it would be coerced, and two rows could share one context)."
            );
        }
        $rowId = (string) $rowId;
        if ($table === '' || $column === '' || $rowId === '') {
            throw new \InvalidArgumentException("dbContext(): table, column and row id must be non-empty.");
        }
        if ($version !== null && $version < 0) {
            throw new \InvalidArgumentException("dbContext(): version must be >= 0; {$version} given.");
        }

        $parts = ['db', $table, $column, $rowId];
        if ($version !== null) {
            $parts[] = $version;
        }

        try {
            return json_encode($parts, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        } catch (\JsonException $e) {
            throw new \InvalidArgumentException("dbContext(): names and row id must be valid UTF-8.", 0, $e);
        }
    }

    /**
     * Generates a search hash for a given string using HMAC with a derived key.
     * This function is used to create a consistent hash for search purposes, allowing for secure comparisons without exposing the original data.
     *
     * Deterministic by design (that is what makes it searchable): equal inputs give equal hashes,
     * so it reveals equality between rows. Scalars are normalized first — true/1/"1" hash alike,
     * as do false/0/"0" — and null/"" return "" without hashing. Normalize text yourself (case,
     * spaces, masks) before hashing, or equal values will not match.
     *
     * The hash is computed with the CURRENT key of a Keyring. After a key rotation, rows hashed
     * under an old key only match generateSearchHashes() until they are re-hashed.
     *
     * A blind index is not authenticated: someone who can write to the database can copy another
     * row's hash into their own row. After a lookup, decrypt the value and compare it with what
     * was searched (see SECURITY.md).
     *
     * @param mixed $str The value to hash: a string, int, float, bool, Stringable or null
     * @param string|Keyring $key Master key (>= 32 bytes) or keyring
     * @param string|null $salt (Optional) Salt value to add randomness to the derived search hash key.
     *                          NULL and "" are the same salt.
     *
     * @throws \InvalidArgumentException When the key is shorter than 32 bytes; for an array, a
     *                                   non-Stringable object or a resource. These used to be
     *                                   hashed as the literal "Array" — every array shared one
     *                                   blind index — or to raise an \Error.
     * @return string 64 lowercase hex characters, or "" for null/""
     */
    public static function generateSearchHash(#[\SensitiveParameter] mixed $str, #[\SensitiveParameter] string|Keyring $key, ?string $salt = ""): string {
        return self::searchHashUnder($str, self::keyring($key)->currentKey(), $salt, __FUNCTION__);
    }

    /**
     * The search hash of $str under EVERY key of the keyring, current key first — for lookups
     * while a key rotation is in progress: `WHERE email_hash IN (...)` finds a row whether it has
     * been re-hashed under the new key yet or not.
     *
     * @param mixed $str The value to hash (see generateSearchHash())
     * @param string|Keyring $key Master key or keyring
     * @param string|null $salt Salt, as for generateSearchHash()
     *
     * @throws \InvalidArgumentException As generateSearchHash()
     * @return array<int|string, string> Key id => hash; [] for null/"". An all-digit id is an INT
     *                                   key (PHP's array semantics): compare with (string) $id.
     */
    public static function generateSearchHashes(#[\SensitiveParameter] mixed $str, #[\SensitiveParameter] string|Keyring $key, ?string $salt = ""): array {
        $hashes = [];
        foreach (self::keyring($key)->all() as $id => $masterKey) {
            $hash = self::searchHashUnder($str, $masterKey, $salt, __FUNCTION__);
            if ($hash === "") {
                return [];
            }
            $hashes[$id] = $hash;
        }

        return $hashes;
    }

    /**
     * A token for a form, handed to the page when it is rendered and sent back with the form:
     * "{unix time}.{64 hex}", the hex being generateSearchHash() of the time under $key, with
     * $purpose as the salt. verifyFormToken() then tells a submission that came through the page —
     * recently, and not faster than a person — from one posted straight at the endpoint. Nothing
     * is stored on the server.
     *
     * It is NOT a CSRF token bound to a session: anyone may load the page and take a fresh one.
     * What it stops is a script that posts without loading the page, a bot faster than a person,
     * and a page left open for days. Pair it with HTTP::isSameSiteRequest() and a RateLimiter.
     *
     * @param string|Keyring $key Master key (>= 32 bytes) or keyring; the current key signs.
     * @param string $purpose A label per form or per use ("contact", "signup"): a token made for
     *                        one purpose does not verify for another. Not empty; at most 64 bytes,
     *                        no NUL (it is a salt). The default makes the same token as
     *                        `$time . '.' . generateSearchHash($time, $key, 'form-token')`.
     * @param int|null $now The time to sign; NULL is now.
     *
     * @throws \InvalidArgumentException For a key shorter than 32 bytes or an invalid $purpose.
     * @return string "{unix time}.{64 lowercase hex}"
     */
    public static function generateFormToken(#[\SensitiveParameter] string|Keyring $key, string $purpose = 'form-token', ?int $now = null): string {
        self::assertFormTokenPurpose($purpose);
        $time = (string) ($now ?? time());

        return $time . '.' . self::generateSearchHash($time, $key, $purpose);
    }

    /**
     * Whether $token came from generateFormToken() for $purpose, under ANY key of the keyring (a
     * key rotation does not break the pages already open), and is between $minAgeSeconds and
     * $maxAgeSeconds old, both inclusive. FALSE — never an exception — for whatever a client can
     * send: no token, a malformed one, a forged signature, one made for another purpose, one from
     * the future, one too young (faster than a person fills the form), one too old.
     *
     * @param mixed $token What the client sent, as it came.
     * @param string|Keyring $key Master key or keyring.
     * @param int $minAgeSeconds The least time between rendering the page and submitting it.
     * @param int $maxAgeSeconds The longest a page may stay open; at least $minAgeSeconds.
     * @param string $purpose As given to generateFormToken().
     * @param int|null $now The time to judge the age by; NULL is now.
     *
     * @throws \InvalidArgumentException For the caller's mistakes, never the client's: a key
     *                                   shorter than 32 bytes, an invalid $purpose, a negative
     *                                   $minAgeSeconds or a $maxAgeSeconds below it.
     */
    public static function verifyFormToken(mixed $token, #[\SensitiveParameter] string|Keyring $key, int $minAgeSeconds = 3, int $maxAgeSeconds = 86400, string $purpose = 'form-token', ?int $now = null): bool {
        $keyring = self::keyring($key);
        self::assertFormTokenPurpose($purpose);
        if ($minAgeSeconds < 0 || $maxAgeSeconds < $minAgeSeconds) {
            throw new \InvalidArgumentException('$minAgeSeconds must be 0 or more and $maxAgeSeconds at least $minAgeSeconds.');
        }

        if (!is_string($token) || preg_match('/^([0-9]{9,11})\.([0-9a-f]{64})\z/', $token, $match) !== 1) {
            return false;
        }

        // Every key is compared, with no early exit, so the time taken does not tell which key of
        // the keyring (if any) matched.
        $valid = false;
        foreach (self::generateSearchHashes($match[1], $keyring, $purpose) as $expected) {
            $valid = hash_equals($expected, $match[2]) || $valid;
        }
        if (!$valid) {
            return false;
        }

        $age = ($now ?? time()) - (int) $match[1];

        return $age >= $minAgeSeconds && $age <= $maxAgeSeconds;
    }

    /** A form-token purpose is a salt, and must not be the empty one every plain search hash uses. */
    private static function assertFormTokenPurpose(string $purpose): void {
        if ($purpose === '') {
            throw new \InvalidArgumentException('$purpose must not be empty: it would be the salt of every plain search hash.');
        }
        self::assertSalt($purpose);
    }

    /**
     * generateSearchHash() under one given master key.
     *
     * @throws \InvalidArgumentException
     */
    private static function searchHashUnder(#[\SensitiveParameter] mixed $str, #[\SensitiveParameter] string $key, ?string $salt, string $method): string {
        if ($str === null || $str === "") {
            return "";
        }

        $str = self::scalarToString($str, $method);
        if ($str === "") {
            return "";
        }

        // Normalize the salt (null -> "") so a null vs "" caller cannot yield different, unstable
        // blind indexes. The blind index must be perfectly deterministic to match on lookup.
        $keySearch = self::deriveKey($key, 32, $salt, 'search-hash');

        return hash_hmac('sha256', $str, $keySearch);
    }

    /**
     * Encrypts a file with AES-256-GCM into the authenticated, chunked v3 format.
     *
     * Replaces encryptFileV2(), which was removed along with the v2 format it wrote: v3 is the only
     * file format this library writes or reads.
     *
     * FORMAT v3 STAYS READABLE: decryptFile() of every later version of this library reads a v3
     * file written by this or any earlier v3 version; the format below is never changed in place.
     * A regression test decrypts golden v3 files committed with the library
     * (tests/fixtures/file-v3-golden*.enc) to their known content.
     *
     * FORMAT v3 (stable). A sequence of length-encoded blocks, "{decimal length}-{base64}":
     *   header:   "aes-256-gcm", "v3", key id (keyId() of the key used), salt, file id (32 hex
     *             chars of CSPRNG output)
     *   per data block i (0-based): ciphertext || tag (16 bytes), as ONE block
     *   end marker: ciphertext of the decimal block count || tag
     * File key = HKDF-SHA256(master key, salt, info "file-v3|{file id}"): every file has its own key.
     * Nonce of block i = i as a 12-byte big-endian integer (the end marker of an n-block file uses
     * n). AAD = "{fileId}|v3|D|{i}" ("...|F|{n}" for the end marker), so a reordered, duplicated,
     * dropped, truncated or spliced block fails authentication.
     *
     * NO NONCE CAN REPEAT. v2 drew a random nonce per block under a key shared by every file with the
     * same master key and salt, which caps the safe volume at about 2^32 blocks per key (4 GiB of
     * data at 1-byte blocks). v3 gives each file its own key and numbers its blocks, so a (key,
     * nonce) pair is never used twice — by construction, at any block size and any volume. Nothing
     * per block is stored but the tag, which also makes the file smaller.
     *
     * STREAMING: the source is read one block at a time (setFileEncryptBlocksBytes, default
     * 3.200.000 bytes), so memory stays bounded by a few copies of one block whatever the file size.
     *
     * LOUD, AND BEFORE ANY SIDE EFFECT: a configuration that could write a block decryptFile would
     * refuse — see setFileMaxEncodedBlockBytes() — is refused before the destination (or its
     * directory) is touched, as are a short key, a malformed $permissionMode, a missing or
     * non-regular source, an in-place call and a read-only destination with no $permissionMode.
     *
     * ATOMIC: the output is written to a staging file next to $destination and renamed over it only
     * once it is complete. On ANY failure the staging file is removed and an existing $destination
     * is left exactly as it was. A crash leaves at most a stray ".phphelper-*.part" file. An
     * existing destination is REPLACED (a new file, not a rewrite): its permission bits are carried
     * over when $permissionMode is null, but ownership, ACLs and hard links to it are not, and a
     * destination that is a symlink is replaced by a regular file rather than written through.
     *
     * IN-PLACE IS REFUSED: $destination must not resolve to the same file as $source (see
     * assertDestinationIsNotSource): replacing the only plaintext copy with its ciphertext is
     * irreversible if the key is mistyped or lost. Encrypt to another path and rename afterwards.
     *
     * @param string $source Path to the file to be encrypted (use tmp_name if from $_FILES)
     * @param string|Keyring $key Master key (>= 32 bytes) or keyring; a keyring encrypts under its
     *                            current key, whose id goes into the header
     * @param string $destination Path where the encrypted file should be saved. MUST NOT be $source.
     *                            A missing directory is created with File::getDefaultMode().
     * @param string|null $salt Optional salt for key derivation. It is stored in the file header —
     *                          decryptFile needs no salt argument — so it separates keys, it is not
     *                          a secret. NULL and "" are stored as "?". At most 64 bytes and no NUL
     *                          byte (see deriveKey()), so the header names exactly one key.
     * @param string|null $permissionMode Octal mode for the destination file (e.g. "0600"). The
     *                                    output is written owner-only and given this mode once it
     *                                    is complete, just before it replaces the destination. NULL:
     *                                    a new file gets the platform default (0666 & ~umask), a
     *                                    replaced one keeps its previous bits.
     *                                    A malformed mode throws \InvalidArgumentException. It is
     *                                    never used for the directory.
     *
     * @return string Returns the resolved path of the encrypted file
     * @throws \InvalidArgumentException For a short key, a malformed $permissionMode, or a salt
     *                                   with a NUL byte or over 64 bytes
     * @throws \Exception If $destination is the same file as $source, on an over-limit block or
     *                    salt, or if encryption or file handling fails. An \Error raised midway is
     *                    rethrown wrapped in an \Exception, after the cleanup.
     */
    public static function encryptFile(string $source, #[\SensitiveParameter] string|Keyring $key, string $destination, ?string $salt = null, ?string $permissionMode = null): string {
        if (!extension_loaded('openssl')) {
            throw new \Exception("OpenSSL not loaded");
        }

        $mode = self::parseFileMode($permissionMode);

        // "" would be written as the "0-" block the reader rejects, so "no salt" is stored as "?".
        $salt = (($salt ?? "") === "" ? "?" : $salt);
        $keys = self::keyring($key);

        // Random per-file identity: it selects the file's own key and is bound into every block's
        // AAD. Drawn (and the key derived) before any path is resolved, so a missing RNG or a bad
        // key fails before the destination directory can be created.
        $fileId = bin2hex(self::secureRandomBytes(self::FILE_ID_BYTES));
        $fileKey = self::deriveKey($keys->currentKey(), 32, $salt, "file-v3|" . $fileId);

        $blockBytes = self::getFileEncryptBlocksBytes();
        self::assertFileBlocksFitLimit($blockBytes, $salt);

        $source = self::getRealSource($source);
        $destination = self::getRealDestination($destination);
        self::assertDestinationIsNotSource($source, $destination);
        self::assertDestinationReplaceable($destination, $mode);

        // The source is opened BEFORE anything is created: an unreadable source used to be
        // discovered only after the destination had been truncated.
        $fpIn = @fopen($source, 'rb');
        if ($fpIn === false) {
            throw new \Exception("Error on opening source file stream");
        }

        $stagingPath = null;
        $fpOut = false;
        try {
            [$stagingPath, $fpOut] = self::openStagingFile($destination);

            // The header is not MAC'd on its own: the key id selects the master key, and the salt
            // and file id select the file key, so tampering with any of them fails every block.
            self::writeLengthEncodedBlock($fpOut, self::FILE_CIPHER, "cipher type");
            self::writeLengthEncodedBlock($fpOut, self::FILE_VERSION, "cipher version");
            self::writeLengthEncodedBlock($fpOut, $keys->currentId(), "key id");
            self::writeLengthEncodedBlock($fpOut, $salt, "cipher salt");
            self::writeLengthEncodedBlock($fpOut, $fileId, "file id");

            $stat = fstat($fpIn);
            $sizeAtOpen = ($stat === false ? null : $stat['size']);
            $bytesRead = 0;
            $index = 0;
            while (true) {
                // fread() allocates its full length up front: never ask for more than is left, so
                // a large block size costs nothing on a small file. Past the size seen at open,
                // small reads detect the end (or a file that grew meanwhile).
                $remaining = ($sizeAtOpen === null ? $blockBytes : $sizeAtOpen - $bytesRead);
                $plaintext = @fread($fpIn, ($remaining > 0 ? min($blockBytes, $remaining) : min($blockBytes, 8192)));
                if ($plaintext === false) {
                    throw new \Exception("Error on reading plaintext");
                }
                if ($plaintext === "") {
                    break;
                }
                $bytesRead += strlen($plaintext);

                self::writeFileV3Block($fpOut, $fileKey, $fileId, "D", $index, $plaintext);
                $index++;
            }

            // Some read failures look like a plain end of file. Encrypting what was read so far
            // would produce a VALID ciphertext of a truncated file — silent data loss.
            if ($sizeAtOpen !== null && $bytesRead < $sizeAtOpen) {
                throw new \Exception("Error on reading plaintext: only {$bytesRead} of {$sizeAtOpen} bytes could be read.");
            }

            // Authenticated end marker: the block count under AAD "...|F|<count>", so dropping
            // trailing blocks or the marker itself is detected on decrypt.
            self::writeFileV3Block($fpOut, $fileKey, $fileId, "F", $index, (string) $index);

            $handle = $fpOut;
            $fpOut = false;
            self::closeStagingFile($handle);
            self::applyStagingMode($stagingPath, $destination, $mode);

            self::commitStagingFile($stagingPath, $destination, $mode);
            $stagingPath = null;
        } catch (\Throwable $e) {
            if (is_resource($fpOut)) {
                @fclose($fpOut);
            }
            if ($stagingPath !== null) {
                @unlink($stagingPath);
            }

            // One failure channel, as documented: an \Error is wrapped, keeping it as getPrevious().
            throw ($e instanceof \Exception ? $e : new \Exception($e->getMessage(), 0, $e));
        } finally {
            if (is_resource($fpIn)) {
                @fclose($fpIn);
            }
        }

        // Returns the path of the encrypted file
        return $destination;
    }

    /**
     * Decrypts a file produced by encryptFile (format v3), verifying the GCM tag of every block.
     * Replaces decryptFileV2(), which was removed along with encryptFileV2(). Files in the earlier
     * v1/v2 formats are REFUSED (unsupported version) — v3 is the only format read.
     *
     * FORMAT v3 STAYS READABLE: this method, in this and every later version of the library, reads
     * a v3 file written by any v3 version of encryptFile() — files at rest never need re-encrypting
     * after an upgrade. A regression test decrypts golden v3 files committed with the library
     * (tests/fixtures/file-v3-golden*.enc) to their known content.
     *
     * FAILS LOUD — this function NEVER returns false. Every failure mode (unreadable source,
     * unresolvable destination, a key the keyring does not hold, wrong key, tampered/reordered/
     * spliced block, truncated file with no authenticated end marker, trailing data, a block over
     * getFileMaxEncodedBlockBytes(), an unknown format version, missing OpenSSL) throws \Exception;
     * an \Error raised midway is wrapped in one. Callers MUST try/catch.
     *
     * The \Exception messages are raw internal diagnostics ("Encrypted file is truncated ...").
     * They are for logs — do NOT render them to end users.
     *
     * NO UNAUTHENTICATED PLAINTEXT EVER REACHES $destination. The plaintext is written to a staging
     * file next to it and only moved into place ("w") or appended ("a") once the whole file —
     * end marker included — has been verified. On any failure the staging file is removed and
     * $destination is left exactly as it was, in both modes. The one exception: if appending the
     * VERIFIED plaintext itself fails (disk full), the destination is truncated back to its
     * previous length, so parts appended by earlier calls survive. Append mode therefore needs room
     * for the plaintext twice while it runs.
     *
     * An existing destination is REPLACED in "w" mode (a new file, not a rewrite): its permission
     * bits are carried over when $permissionMode is null, but ownership, ACLs and hard links are
     * not, and a destination that is a symlink is replaced rather than written through.
     *
     * CROSS-PROCESS LIMIT: a file written under a raised setFileMaxEncodedBlockBytes() can only be
     * decrypted under a limit at least as large; the error names the size and the setter.
     *
     * IN-PLACE IS REFUSED. $destination must not resolve to the same file as $source (see
     * assertDestinationIsNotSource). Decrypt to a different path and rename afterwards if needed.
     *
     * @param string $source Path to the file to be decrypted (use tmp_name when from $_FILES)
     * @param string|Keyring $key The master key the file was encrypted under, or a keyring holding
     *                            it: the file names its key in the header, and decryption goes
     *                            straight to it. The salt is read from the file header.
     * @param string $destination Path where the decrypted file should be saved. MUST NOT be $source.
     *                            A missing directory is created with File::getDefaultMode().
     * @param string|null $permissionMode Octal mode for the destination file (e.g. "0600"). The
     *                                    plaintext is written owner-only and given this mode once
     *                                    it is verified, just before it reaches the destination.
     *                                    NULL: a new file gets the platform default (0666 & ~umask),
     *                                    a replaced one keeps its previous bits, and a READ-ONLY
     *                                    existing destination is refused. In append mode an
     *                                    existing destination is chmod()ed to the given mode. A
     *                                    malformed mode throws \InvalidArgumentException.
     * @param string $outReadMode How the destination is written. Accepts exactly "w"/"wb" (replace,
     *                            the default) or "a"/"ab" (append — for reassembling a multi-part
     *                            payload into one destination). Any other value THROWS.
     *
     * @return string Returns the resolved path of the decrypted file
     * @throws \Exception If $destination is the same file as $source, on an unknown $outReadMode,
     *                    or on any source/destination resolution, key, authentication, truncation
     *                    or tamper failure.
     */
    public static function decryptFile(string $source, #[\SensitiveParameter] string|Keyring $key, string $destination, ?string $permissionMode = null, string $outReadMode = "w"): string {
        if (!extension_loaded('openssl')) {
            throw new \Exception("OpenSSL not loaded");
        }

        // An unrecognized mode is REJECTED, never silently rewritten: the old code mapped the
        // documented "a" onto "wb" and truncated the destination a caller had asked to append to.
        $appendMode = in_array($outReadMode, array('a', 'ab'), true);
        if (!$appendMode && !in_array($outReadMode, array('w', 'wb'), true)) {
            throw new \Exception("Invalid \$outReadMode '{$outReadMode}': expected 'w'/'wb' (truncate) or 'a'/'ab' (append).");
        }

        // Everything that needs no file is validated first; the destination (whose missing
        // directory getRealDestination() creates) is only resolved once the source has been read
        // far enough to know it is a v3 file under a key the keyring holds. A refused file — not
        // encrypted at all, an earlier format, an unknown key — therefore creates nothing, not
        // even an empty directory.
        $mode = self::parseFileMode($permissionMode);
        $keys = self::keyring($key);

        $source = self::getRealSource($source);

        $fpIn = @fopen($source, 'rb');
        if ($fpIn === false) {
            throw new \Exception("Error while reading the source file.");
        }

        $stagingPath = null;
        $fpOut = false;
        try {
            self::assertFileHeaderIsV3($fpIn);

            // The rest of the header is validated in full, and the key resolved, before anything is
            // created next to the destination.
            $decryptBody = self::fileV3BodyDecryptor($fpIn, $keys);

            $destination = self::getRealDestination($destination);
            self::assertDestinationIsNotSource($source, $destination);
            self::assertDestinationReplaceable($destination, $mode);

            [$stagingPath, $fpOut] = self::openStagingFile($destination);
            $decryptBody($fpOut);

            // The end marker must be the last block: reject any trailing/spliced data. A read error
            // here (false) cannot prove there is none, so it fails closed as well.
            if (@fread($fpIn, 1) !== "") {
                throw new \Exception("Trailing data after end-of-file marker");
            }

            $handle = $fpOut;
            $fpOut = false;
            self::closeStagingFile($handle);
            self::applyStagingMode($stagingPath, $destination, $mode);

            if ($appendMode) {
                self::appendStagingFile($stagingPath, $destination, $mode);
            } else {
                self::commitStagingFile($stagingPath, $destination, $mode);
            }
            $stagingPath = null;
        } catch (\Throwable $e) {
            if (is_resource($fpOut)) {
                @fclose($fpOut);
            }
            if ($stagingPath !== null) {
                @unlink($stagingPath);
            }

            // One failure channel, as documented: an \Error is wrapped, keeping it as getPrevious().
            throw ($e instanceof \Exception ? $e : new \Exception($e->getMessage(), 0, $e));
        } finally {
            if (is_resource($fpIn)) {
                @fclose($fpIn);
            }
        }

        // Returns the path of the decrypted file
        return $destination;
    }

    /**
     * The id (keyId()) of the key an encrypted file was written under, read from its header without
     * decrypting anything — for a key rotation: re-encrypt the files whose id is not the keyring's
     * current one.
     *
     * The header is not authenticated on its own, so this is an index, not a proof: decryptFile
     * still verifies every block under the key the id names.
     *
     * @param string $path Encrypted file
     *
     * @throws \Exception When the file cannot be read or is not an encrypted file (v3)
     * @return string The key id (16 hex characters)
     */
    public static function fileKeyId(string $path): string {
        $source = self::getRealSource($path);
        $fp = @fopen($source, 'rb');
        if ($fp === false) {
            throw new \Exception("Error while reading the source file.");
        }

        try {
            self::assertFileHeaderIsV3($fp);

            $keyId = self::readRequiredLengthEncodedBlock($fp, "key id");
            if (!preg_match('/\A[0-9a-f]{' . (2 * self::KEY_ID_BYTES) . '}\z/', $keyId)) {
                throw new \Exception("Error on reading key id: malformed key id.");
            }

            return $keyId;
        } finally {
            fclose($fp);
        }
    }

    /**
     * Reads the cipher and version blocks and refuses anything but a v3 file. The earlier formats
     * are named: a v1 file (the removed encryptFileV1) is recognized by its cipher block,
     * "aes-128-cbc", a v2 file by its version block.
     *
     * @param resource $fp Source, positioned at its start
     *
     * @throws \Exception
     * @return void
     */
    private static function assertFileHeaderIsV3($fp): void {
        $cipher = self::readRequiredLengthEncodedBlock($fp, "cipher type");
        if ($cipher === self::FILE_V1_CIPHER) {
            throw self::unsupportedFileFormatException("v1");
        }
        if ($cipher !== self::FILE_CIPHER) {
            throw new \Exception("Cipher type does not match with the one used in function");
        }

        $version = self::readRequiredLengthEncodedBlock($fp, "cipher version");
        if ($version !== self::FILE_VERSION) {
            throw self::unsupportedFileFormatException($version);
        }
    }

    /**
     * The error for a file in an earlier format.
     *
     * @param string $found Version found ("v1", "v2", or whatever the version block held)
     *
     * @return \Exception
     */
    private static function unsupportedFileFormatException(string $found): \Exception {
        $found = (preg_match('/\A[a-z][0-9]\z/', $found) === 1 ? "'{$found}'" : "(not a version tag)");

        return new \Exception(
            "Cipher version does not match with the one used in function: only file format v3 is supported, {$found} found "
            . "(files written by the removed encryptFileV1/encryptFileV2 are v1/v2 and can no longer be decrypted: decrypt them "
            . "with the library version that wrote them and encrypt them again)."
        );
    }

    /**
     * Reads the rest of a v3 header (key id, salt, file id) and returns the function that decrypts
     * the blocks that follow into a stream, verifying each one and the end marker.
     *
     * @param resource $fpIn Source, positioned after the version block
     * @param Keyring $keys Keys to resolve the header's key id against
     *
     * @throws \Exception On a malformed header or a key id the keyring does not hold
     * @return \Closure(resource): void
     */
    private static function fileV3BodyDecryptor($fpIn, #[\SensitiveParameter] Keyring $keys): \Closure {
        $keyId = self::readRequiredLengthEncodedBlock($fpIn, "key id");
        if (!preg_match('/\A[0-9a-f]{' . (2 * self::KEY_ID_BYTES) . '}\z/', $keyId)) {
            throw new \Exception("Error on reading key id: malformed key id.");
        }
        $salt = self::readRequiredLengthEncodedBlock($fpIn, "cipher salt");
        $fileId = self::readRequiredLengthEncodedBlock($fpIn, "file id");
        if (!preg_match('/\A[0-9a-f]{' . (2 * self::FILE_ID_BYTES) . '}\z/', $fileId)) {
            throw new \Exception("Error on reading file id: malformed file id.");
        }

        $masterKey = $keys->get($keyId);
        if ($masterKey === null) {
            throw new \Exception(
                "No key with id {$keyId} in the keyring: the file was encrypted under a key that was not passed. "
                . "After a key rotation, pass a Keyring that still holds the old key as a previous key."
            );
        }
        $fileKey = self::deriveKey($masterKey, 32, $salt, "file-v3|" . $fileId);

        return static function ($fpOut) use ($fpIn, $fileKey, $fileId): void {
            for ($index = 0; ; $index++) {
                $block = self::readLengthEncodedBlock($fpIn, "block {$index}");
                if ($block === null) {
                    throw new \Exception("Encrypted file is truncated (missing authenticated end marker)");
                }
                // Every block holds at least one byte of ciphertext (a data block is never empty,
                // the end marker holds at least one digit) followed by its tag.
                if (strlen($block) <= self::GCM_TAG_BYTES) {
                    throw new \Exception("Error on validating block {$index}: shorter than ciphertext plus tag.");
                }

                $ciphertext = substr($block, 0, -self::GCM_TAG_BYTES);
                $tag = substr($block, -self::GCM_TAG_BYTES);
                $nonce = self::fileV3Nonce($index);
                $block = null;

                // Try to authenticate it as the DATA block at the expected position.
                $plaintext = openssl_decrypt($ciphertext, self::FILE_CIPHER, $fileKey, OPENSSL_RAW_DATA, $nonce, $tag, self::fileAad($fileId, "D", $index));
                if ($plaintext !== false) {
                    self::writeAll($fpOut, $plaintext, "plaintext");
                    continue;
                }

                // Otherwise it must be the authenticated end marker for exactly $index blocks.
                $count = openssl_decrypt($ciphertext, self::FILE_CIPHER, $fileKey, OPENSSL_RAW_DATA, $nonce, $tag, self::fileAad($fileId, "F", $index));
                if ($count === false || $count !== (string) $index) {
                    throw new \Exception(
                        "Error on creating plaintext of a ciphertext: block {$index} failed authentication "
                        . "(the file was tampered with, reordered, spliced or truncated)."
                    );
                }

                return;
            }
        };
    }

    /**
     * Encrypts a value for storage with AES-256-GCM, binding it to a caller-supplied context
     * (AAD) so a ciphertext cannot be relocated to another cell/row and still decrypt.
     *
     * Output is a self-describing envelope: "v2:{key id}:" . base64(iv || tag || ciphertext). The
     * version, the key id (see keyId()) AND the caller's $aad are all fed as GCM Additional
     * Authenticated Data, so a value cannot be reinterpreted under another version, key, table,
     * column, or row. The key id is what lets decryptDataDB() pick the right key of a Keyring after
     * a rotation, and what a migration uses to find the values still under an old key.
     *
     * EMPTY IS A VALUE: "" is encrypted like any other string, so a blank column is never a
     * legitimate ciphertext — decryptDataDB("") throws, and a value someone blanked out is
     * detected. Only null means "no value" (null in, null out).
     *
     * @param mixed $str The value to encrypt: a string, int, float, bool (stored as "1"/"0"),
     *                   Stringable or null. Decryption always returns a string — the original type
     *                   is not recorded.
     * @param string|Keyring $key Master key (>= 32 bytes) or keyring; a keyring encrypts under its
     *                            current key
     * @param string $aad Context to bind — build it with dbContext() (table, column, row id and,
     *                    against replay, a version). REQUIRED; an empty AAD is rejected.
     * @param string|null $salt Optional per-subject salt for key derivation
     *
     * @return string|null The envelope, or null for null
     * @throws \InvalidArgumentException For an array, a non-Stringable object or a resource — an
     *                                   array used to be stored as the literal "Array" — or a key
     *                                   shorter than 32 bytes.
     * @throws \Exception For an empty AAD, or when encryption fails
     */
    public static function encryptDataDB(#[\SensitiveParameter] mixed $str, #[\SensitiveParameter] string|Keyring $key, string $aad, ?string $salt = ""): ?string {
        if (!extension_loaded('openssl')) {
            throw new \Exception("OpenSSL not loaded");
        }

        if ($str === null) {
            return null;
        }
        $str = self::scalarToString($str, __FUNCTION__);

        // A missing context defeats the whole point of the AAD binding.
        if ($aad === "") {
            throw new \Exception("A non-empty AAD (value context) is required for encryptDataDB.");
        }

        $keys = self::keyring($key);
        $keyId = $keys->currentId();

        // Domain-separated 256-bit key (distinct from the file/local subsystems).
        $derived = self::deriveKey($keys->currentKey(), 32, $salt, 'db-cell');

        // Fresh CSPRNG nonce; fails closed if no strong RNG is available.
        $iv = self::secureRandomBytes(self::GCM_IV_BYTES);

        $ciphertext = openssl_encrypt(
            $str,
            'aes-256-gcm',
            $derived,
            OPENSSL_RAW_DATA,
            $iv,
            $tag,
            self::dbAad($keyId, $aad),
            self::GCM_TAG_BYTES
        );

        if ($ciphertext === false) {
            throw new \Exception("Encryption failed.");
        }
        if (strlen($tag) !== self::GCM_TAG_BYTES) {
            throw new \Exception("Invalid authentication tag length.");
        }

        return self::DB_ENVELOPE_VERSION . ":" . $keyId . ":" . base64_encode($iv . $tag . $ciphertext);
    }

    /**
     * Decrypts a value produced by encryptDataDB, verifying the GCM tag over the SAME context
     * (AAD). A tampered value, a wrong context (relocated ciphertext), an unknown version, a key id
     * the keyring does not hold, a wrong key or a BLANK value THROWS — it never returns something
     * a caller could mistake for success.
     *
     * @param string|null $str Envelope produced by encryptDataDB, or null
     * @param string|Keyring $key The master key, or a keyring holding the key the value was written
     *                            under (its id is read from the envelope)
     * @param string $aad The identical context passed to encryptDataDB
     * @param string|null $salt The identical salt passed to encryptDataDB
     *
     * @return string|null Decrypted text, or null for null
     * @throws \Exception On an empty value, or a decode / version / key id / authentication failure
     */
    public static function decryptDataDB(?string $str, #[\SensitiveParameter] string|Keyring $key, string $aad, ?string $salt = ""): ?string {
        if (!extension_loaded('openssl')) {
            throw new \Exception("OpenSSL not loaded");
        }

        if ($str === null) {
            return null;
        }
        if ($str === "") {
            throw new \Exception(
                "Empty value: encryptDataDB never produces \"\" (an empty string is encrypted too), so this value was blanked or never encrypted."
            );
        }

        if ($aad === "") {
            throw new \Exception("A non-empty AAD (value context) is required for decryptDataDB.");
        }

        [$keyId, $masterKey, $payload] = self::openEnvelope($str, self::DB_ENVELOPE_VERSION, self::keyring($key));

        // Native strict decode: encryptDataDB emits plain base64 and nothing else, and the GCM tag
        // authenticates the bytes, so no data-URI or other leniency is wanted here. The decode is
        // also required to be CANONICAL (PHP's strict mode still skips whitespace and ignores
        // non-zero padding bits), so exactly one string is the envelope of a given ciphertext —
        // a rewritten-but-equivalent value cannot slip past an equality check on the stored text.
        $decoded = base64_decode($payload, true);
        if ($decoded === false || base64_encode($decoded) !== $payload) {
            throw new \Exception("Failed to decode the secret message. Invalid base64 (not the canonical encoding encryptDataDB emits).");
        }

        // An empty plaintext has an empty ciphertext: IV + tag is the minimum.
        if (strlen($decoded) < self::GCM_IV_BYTES + self::GCM_TAG_BYTES) {
            throw new \Exception("Encrypted payload is too short.");
        }

        $plaintext = openssl_decrypt(
            substr($decoded, self::GCM_IV_BYTES + self::GCM_TAG_BYTES),
            'aes-256-gcm',
            self::deriveKey($masterKey, 32, $salt, 'db-cell'),
            OPENSSL_RAW_DATA,
            substr($decoded, 0, self::GCM_IV_BYTES),
            substr($decoded, self::GCM_IV_BYTES, self::GCM_TAG_BYTES),
            self::dbAad($keyId, $aad)
        );

        // GCM authentication failure (tamper / wrong context / wrong key) => fail LOUD.
        if ($plaintext === false) {
            throw new \Exception("Decryption failed: authentication tag mismatch.");
        }

        return $plaintext;
    }

    /**
     * Decrypts a value and encrypts it again under the CURRENT key and, optionally, a new context.
     * The two jobs it is for:
     *  - a KEY ROTATION: re-encrypt values still written under an old key (their envelope does not
     *    start with "v2:{$keyring->currentId()}:") with a Keyring holding the new and old keys;
     *  - a VERSION BUMP: a value whose AAD includes a version (see dbContext()) must be encrypted
     *    again under the new version when the row is written.
     *
     * @param string|null $str Envelope produced by encryptDataDB, or null
     * @param string|Keyring $key Keyring (or key) that can decrypt it; the result uses its current key
     * @param string $aad Context the value is bound to now
     * @param string|null $newAad Context to bind it to instead (null: keep $aad)
     * @param string|null $salt Salt, as for encryptDataDB
     *
     * @return string|null The new envelope, or null for null
     * @throws \Exception As decryptDataDB()/encryptDataDB()
     */
    public static function reencryptDataDB(?string $str, #[\SensitiveParameter] string|Keyring $key, string $aad, ?string $newAad = null, ?string $salt = ""): ?string {
        $keys = self::keyring($key);

        return self::encryptDataDB(self::decryptDataDB($str, $keys, $aad, $salt), $keys, $newAad ?? $aad, $salt);
    }

    /**
     * GCM AAD of the DB envelope: version, key id and the caller's context. The version and the key
     * id have a fixed format (no "|"), so the concatenation is unambiguous.
     */
    private static function dbAad(string $keyId, string $aad): string {
        return self::DB_ENVELOPE_VERSION . "|" . $keyId . "|" . $aad;
    }

    /**
     * Encrypts a string using AES-256-CTR with authentication (MAC).
     *
     * It derives two keys from the provided master key:
     * - One for encryption (encKey)
     * - One for message authentication (authKey)
     *
     * Output: "l1:{key id}:" . base64(MAC || IV || ciphertext). The HMAC-SHA256 covers the prefix
     * (version and key id) as well as the IV and ciphertext.
     *
     * NOT BOUND TO A CONTEXT: the value decrypts wherever it is pasted under the same key and salt.
     * Use encryptDataDB() with an AAD when a value must not be movable.
     *
     * EMPTY IS A VALUE, as for encryptDataDB(): "" is encrypted, decryptLocal("") throws, and only
     * null means "no value".
     *
     * @param mixed $str The plaintext to encrypt: a string, int, float, bool (as "1"/"0"),
     *                   Stringable or null. Decryption returns a string.
     * @param string|Keyring $key Master key of AT LEAST 32 bytes, or a keyring (its current key is
     *                            used). Shorter keys are REJECTED, including 16..31-byte ones: HKDF
     *                            cannot add entropy, so a sub-32-byte master would never reach real
     *                            256-bit strength.
     * @param string|null $salt Optional salt for key derivation
     *
     * @return string|null The envelope, or null for null
     * @throws \InvalidArgumentException For an array, a non-Stringable object or a resource — an
     *                                   array used to be encrypted as the literal "Array" — or a
     *                                   key shorter than 32 bytes.
     * @throws \Exception If secure random bytes can't be generated or encryption fails
     *
     * @link https://stackoverflow.com/questions/9262109/simplest-two-way-encryption-using-php
     */
    public static function encryptLocal(#[\SensitiveParameter] mixed $str, #[\SensitiveParameter] string|Keyring $key, ?string $salt = ""): ?string {
        if (!extension_loaded('openssl')) {
            throw new \Exception("OpenSSL not loaded");
        }

        if ($str === null) {
            return null;
        }
        $str = self::scalarToString($str, __FUNCTION__);

        $keys = self::keyring($key);
        [$encKey, $authKey] = self::localKeys($keys->currentKey(), $salt);

        // Fresh CSPRNG nonce; fails closed if no strong RNG is available.
        $nonce = self::secureRandomBytes(openssl_cipher_iv_length('aes-256-ctr'));

        $encryptedData = openssl_encrypt($str, 'aes-256-ctr', $encKey, OPENSSL_RAW_DATA, $nonce);
        if ($encryptedData === false) {
            throw new \Exception("Encryption failed.");
        }

        $prefix = self::LOCAL_ENVELOPE_VERSION . ":" . $keys->currentId() . ":";
        $payload = $nonce . $encryptedData;
        $mac = hash_hmac("sha256", $prefix . $payload, $authKey, true);

        return $prefix . base64_encode($mac . $payload);
    }

    /**
     * Decrypts a value produced by encryptLocal, verifying its HMAC (constant-time) before
     * decrypting. Every failure THROWS, including a blank value.
     *
     * @param string|null $str The envelope, or null
     * @param string|Keyring $key The master key passed to encryptLocal, or a keyring holding it (its
     *                            id is read from the envelope). Shorter keys are REJECTED.
     * @param string|null $salt Optional salt for key derivation
     *
     * @return string|null Decrypted string, or null for null
     * @throws \Exception On an empty value, a malformed envelope, an unknown key id, invalid Base64
     *                    or a MAC mismatch
     *
     * @link https://stackoverflow.com/questions/9262109/simplest-two-way-encryption-using-php
     */
    public static function decryptLocal(?string $str, #[\SensitiveParameter] string|Keyring $key, ?string $salt = ""): ?string {
        if (!extension_loaded('openssl')) {
            throw new \Exception("OpenSSL not loaded");
        }

        if ($str === null) {
            return null;
        }
        if ($str === "") {
            throw new \Exception(
                "Empty value: encryptLocal never produces \"\" (an empty string is encrypted too), so this value was blanked or never encrypted."
            );
        }

        [$keyId, $masterKey, $encoded] = self::openEnvelope($str, self::LOCAL_ENVELOPE_VERSION, self::keyring($key));
        [$encKey, $authKey] = self::localKeys($masterKey, $salt);

        // Native strict decode, and CANONICAL (see decryptDataDB): encryptLocal emits plain base64,
        // and the MAC authenticates the bytes.
        $decoded = base64_decode($encoded, true);
        if ($decoded === false || base64_encode($decoded) !== $encoded) {
            throw new \Exception("Failed to decode encrypted message. Invalid Base64 (not the canonical encoding encryptLocal emits).");
        }

        $ivLength = openssl_cipher_iv_length('aes-256-ctr');
        $macSize = 32;

        // An empty plaintext has an empty ciphertext: MAC + IV is the minimum.
        if (strlen($decoded) < $macSize + $ivLength) {
            throw new \Exception("Encrypted payload is too short.");
        }

        $mac = substr($decoded, 0, $macSize);
        $payload = substr($decoded, $macSize);

        $prefix = self::LOCAL_ENVELOPE_VERSION . ":" . $keyId . ":";
        if (!hash_equals(hash_hmac("sha256", $prefix . $payload, $authKey, true), $mac)) {
            throw new \Exception("Provided MAC does not match the calculated MAC.");
        }

        $plaintext = openssl_decrypt(substr($payload, $ivLength), 'aes-256-ctr', $encKey, OPENSSL_RAW_DATA, substr($payload, 0, $ivLength));
        if ($plaintext === false) {
            throw new \Exception("Decryption failed.");
        }

        return $plaintext;
    }

    /**
     * Encryption and MAC keys of the local envelope, both derived from the master key and salt.
     *
     * @return array{0: string, 1: string} [encryption key, authentication key]
     */
    private static function localKeys(#[\SensitiveParameter] string $masterKey, ?string $salt): array {
        // The 32-byte floor is enforced once, by deriveKey (see MIN_KEY_BYTES).
        $key = self::deriveKey($masterKey, 32, $salt, 'local');

        return [
            hash_hkdf("sha256", $key, 32, "local-encryption"),
            hash_hkdf("sha256", $key, 32, "local-authentication"),
        ];
    }

    /**
     * Encrypts a value in the aes-bridge GCM format, so it can be decrypted on other platforms.
     *
     * INTEROPERABILITY — READ THIS, the peer must replicate the key step exactly. The value handed
     * to aes-bridge as its PASSPHRASE is not your master key but
     *     HKDF-SHA256(ikm = master key, salt = $salt ("" if null), info = "derived-key", length = 32)
     * as 32 RAW BYTES (binary — not hex, not UTF-8 text). aes-bridge then runs its own
     * PBKDF2-SHA256 (100.000 iterations, random 16-byte salt) on that passphrase. The output is
     * base64(salt[16] || nonce[12] || ciphertext || tag[16]) — aes-bridge's GCM format — so any
     * aes-bridge GCM implementation that accepts a BINARY passphrase can decrypt it once it has
     * derived the same 32 bytes. Passing the master key to aes-bridge directly will NOT work.
     *
     * The format is aes-bridge's, so it carries NO key id: decryptCrossPlatform() tries each key
     * of a keyring in turn (one PBKDF2 run per key tried).
     *
     * Booleans are encoded as the marker strings "{{!BOOL_TRUE!}}" / "{{!BOOL_FALSE!}}" (a
     * non-PHP peer sees those strings), and decryptCrossPlatform turns those exact strings back
     * into booleans — so encrypting the literal string "{{!BOOL_TRUE!}}" decrypts to true.
     * Ints/floats are encrypted as their string form and come back as strings.
     *
     * EMPTY IS A VALUE: "" is encrypted, and only null means "no value" (null in, null out).
     *
     * @param mixed $var Value to be encrypted: string, int, float, bool, Stringable or null.
     * @param string|Keyring $key Master key of AT LEAST 32 bytes, or a keyring (its current key is
     *                            used). Shorter keys are REJECTED (HKDF cannot add entropy).
     * @param string|null $salt Salt for key derivation. NULL and "" are the same salt.
     *
     * @return string|null The base64 value, or null for null
     * @throws \InvalidArgumentException For an array, a non-Stringable object or a resource (these
     *                                   used to escape as a \TypeError from aes-bridge), or a key
     *                                   shorter than 32 bytes
     * @throws \Exception
     *
     * @ref https://github.com/mervick/aes-bridge-php
     */
    public static function encryptCrossPlatform(#[\SensitiveParameter] mixed $var, #[\SensitiveParameter] string|Keyring $key, ?string $salt = ""): ?string {
        if (!extension_loaded('openssl')) {
            throw new \Exception("OpenSSL not loaded");
        }
        if (!class_exists(\AesBridge\Gcm::class)) {
            throw new \Exception("Class '\AesBridge\Gcm' not found");
        }

        if ($var === null) {
            return null;
        }

        if ($var === true) {
            $var = "{{!BOOL_TRUE!}}";
        } elseif ($var === false) {
            $var = "{{!BOOL_FALSE!}}";
        } else {
            $var = self::scalarToString($var, __FUNCTION__);
        }

        // The 32-byte floor is enforced once, by deriveKey (see MIN_KEY_BYTES).
        $passphrase = self::deriveKey(self::keyring($key)->currentKey(), 32, $salt);

        return \AesBridge\Gcm::encrypt($var, $passphrase);
    }

    /**
     * Decrypts a value in the aes-bridge GCM format — see encryptCrossPlatform() for the exact key
     * derivation a peer must use.
     *
     * FAILS LOUD. aes-bridge's own Gcm::decrypt() returns openssl_decrypt()'s false through a
     * `string` return type, which PHP coerces to "" — so a WRONG KEY or a TAMPERED value used to
     * come back as "" (plus a warning for a short input), indistinguishable from a real empty
     * value. The format is therefore parsed here, with aes-bridge's own key derivation, and every
     * failure throws — including a blank value, which encryptCrossPlatform never produces.
     *
     * @param mixed $encrypted Base64 value produced by encryptCrossPlatform or any aes-bridge GCM
     *                         implementation, or null.
     * @param string|Keyring $key Master key of AT LEAST 32 bytes — the same one passed to
     *                            encryptCrossPlatform — or a keyring holding it; each of its keys is
     *                            tried, as the format carries no key id. Shorter keys are REJECTED.
     * @param string|null $salt Salt for key derivation
     *
     * @return mixed The decrypted string; true/false for the boolean markers; null for null
     * @throws \InvalidArgumentException When $encrypted is not a string (or null)
     * @throws \Exception On an empty value, invalid base64, a too-short value, or authentication
     *                    failure under every key (wrong key/salt, tampered value)
     *
     * @ref https://github.com/mervick/aes-bridge-php
     */
    public static function decryptCrossPlatform(mixed $encrypted, #[\SensitiveParameter] string|Keyring $key, ?string $salt = ""): mixed {
        if (!extension_loaded('openssl')) {
            throw new \Exception("OpenSSL not loaded");
        }
        if (!class_exists(\AesBridge\Gcm::class)) {
            throw new \Exception("Class '\AesBridge\Gcm' not found");
        }

        if ($encrypted === null) {
            return null;
        }
        if (!is_string($encrypted)) {
            throw new \InvalidArgumentException("decryptCrossPlatform() expects a base64 string; " . get_debug_type($encrypted) . " given.");
        }
        if ($encrypted === "") {
            throw new \Exception(
                "Empty value: encryptCrossPlatform never produces \"\" (an empty string is encrypted too), so this value was blanked or never encrypted."
            );
        }

        // The 32-byte floor is enforced once, by deriveKey (see MIN_KEY_BYTES).
        $passphrases = [];
        foreach (self::keyring($key)->all() as $masterKey) {
            $passphrases[] = self::deriveKey($masterKey, 32, $salt);
        }

        $ret = self::aesBridgeGcmDecrypt($encrypted, $passphrases);
        if ($ret === "{{!BOOL_TRUE!}}") {
            return true;
        }
        if ($ret === "{{!BOOL_FALSE!}}") {
            return false;
        }

        return $ret;
    }

    /**
     * Decrypts aes-bridge's GCM format — base64(salt[16] || nonce[12] || ciphertext || tag[16]) —
     * throwing on every failure instead of returning "".
     *
     * The key comes from aes-bridge's own \AesBridge\derive_key() (defined alongside
     * \AesBridge\Gcm), so its PBKDF2 parameters cannot drift from what Gcm::encrypt() used.
     *
     * @param string $encoded Base64 envelope
     * @param string[] $passphrases Passphrases given to aes-bridge (derived keys), tried in order
     *
     * @throws \Exception
     * @return string
     */
    private static function aesBridgeGcmDecrypt(string $encoded, #[\SensitiveParameter] array $passphrases): string {
        $saltBytes = 16;
        $nonceBytes = 12;
        $tagBytes = 16;

        $data = base64_decode($encoded, true);
        if ($data === false) {
            throw new \Exception("Failed to decode the encrypted value. Invalid base64.");
        }
        if (strlen($data) < $saltBytes + $nonceBytes + $tagBytes) {
            throw new \Exception("Encrypted payload is too short.");
        }
        if (!function_exists('AesBridge\derive_key')) {
            throw new \Exception("Function '\AesBridge\derive_key' not found");
        }

        foreach ($passphrases as $passphrase) {
            $aesKey = \AesBridge\derive_key($passphrase, substr($data, 0, $saltBytes));
            $plaintext = openssl_decrypt(
                substr($data, $saltBytes + $nonceBytes, -$tagBytes),
                'aes-256-gcm',
                $aesKey,
                OPENSSL_RAW_DATA,
                substr($data, $saltBytes, $nonceBytes),
                substr($data, -$tagBytes)
            );
            if ($plaintext !== false) {
                return $plaintext;
            }
        }

        throw new \Exception("Decryption failed: authentication tag mismatch.");
    }

    /**
     * Objects applySecurityFunctionArray() is walking, higher up the recursion stack (its cycle
     * guard). Empty between top-level calls.
     *
     * @var \SplObjectStorage<object, null>|null
     */
    private static ?\SplObjectStorage $applyWalkInProgress = null;

    /**
     * Applies a Security encrypt/decrypt/hash method to every scalar leaf of an array or object.
     *
     * NOT a general callable dispatcher. $fnName names a method OF THIS CLASS and nothing else; it
     * is resolved against an ALLOWLIST, and anything outside it throws \Exception. Your own
     * functions and other classes' methods are not reachable by design.
     *
     * The leaf call is `Security::$fnName($value, $key, $salt)`, so only methods accepting
     * (mixed $value, string $key, ?string $salt) can be dispatched. Exactly these five qualify:
     *   encryptLocal · decryptLocal · encryptCrossPlatform · decryptCrossPlatform · generateSearchHash
     *
     * encryptDataDB / decryptDataDB are REJECTED, not merely discouraged. Their third parameter is
     * $aad, not $salt, so dispatching them here would silently bind $salt as the AAD while their own
     * $salt kept its "" default — every value encrypted with an unsalted key and an AAD nobody
     * intended. It would round-trip (both directions wrong identically), so the defect would stay
     * invisible while the per-cell relocation binding those methods exist to provide was gone. They
     * need a per-cell AAD, which is meaningless for a bulk array walk — call them directly.
     *
     * @param mixed $item Value, array or object to walk. Arrays/objects recurse to every scalar
     *                    leaf; an object is converted to an array — `(array)` semantics, so private
     *                    and protected properties are included under their mangled keys — and
     *                    RETURNED AS AN ARRAY. The leaf methods' own conversions apply: e.g.
     *                    encryptLocal keeps null as null but turns ints into strings, so a round
     *                    trip does not restore types.
     * @param string|Keyring $key Master key or keyring, forwarded as the 2nd argument to $fnName
     * @param string|null $salt Optional salt for key derivation, forwarded as the THIRD argument
     * @param string $fnName Name of one of the five allowlisted methods above. A class prefix of
     *                       "self::", "static::", "class::", "Security::" or the fully-qualified
     *                       class name is optional and stripped; any other class prefix is
     *                       refused. An empty name returns $item unchanged.
     *
     * @throws \Exception When $fnName is not one of the five allowlisted methods, or by $fnName
     *                    itself (invalid key, authentication failure, ...).
     * @throws \InvalidArgumentException When an object contains itself (directly or through other
     *                                   objects): a cycle has no array form, and walking it used to
     *                                   recurse until the process died with an uncatchable fatal.
     * @return mixed The walked structure; arrays/objects come back as arrays, a scalar comes back
     *               as $fnName's return value.
     */
    public static function applySecurityFunctionArray(#[\SensitiveParameter] mixed $item, #[\SensitiveParameter] string|Keyring $key, ?string $salt, string $fnName): mixed {
        if(empty($fnName)) {
            return $item;
        }

        // Strip an optional class prefix naming THIS class down to the bare method name. Anything
        // else before "::" is some other class, and is refused by the allowlist below.
        $separator = strrpos($fnName, "::");
        if ($separator !== false) {
            $class = strtolower(ltrim(substr($fnName, 0, $separator), "\\"));
            if (in_array($class, ["self", "static", "class", "security", strtolower(self::class)], true)) {
                $fnName = substr($fnName, $separator + 2);
            }
        }

        // Allowlist: ONLY methods whose 3rd parameter really is $salt. This is what makes the
        // documented contract enforceable instead of advisory — notably it turns a bulk
        // encryptDataDB/decryptDataDB call (whose 3rd parameter is $aad) into a loud failure
        // rather than a silent, symmetric AAD misbinding.
        $allowed = [
            'encryptLocal',
            'decryptLocal',
            'encryptCrossPlatform',
            'decryptCrossPlatform',
            'generateSearchHash',
        ];
        $method = null;
        foreach ($allowed AS $candidate) {
            if (strcasecmp($fnName, $candidate) === 0) {
                $method = $candidate;
                break;
            }
        }
        if ($method === null) {
            throw new \Exception(
                "Unsupported function '{$fnName}' for applySecurityFunctionArray. Allowed: " .
                implode(", ", $allowed) . ". (encryptDataDB/decryptDataDB take an \$aad as their " .
                "third argument, not a \$salt, and must be called directly with a per-cell AAD.)"
            );
        }

        // Bind to THIS class explicitly. A bare "Security::method" string resolves against the
        // GLOBAL namespace and never finds VD\PHPHelper\Security, which made every call fail.
        $callable = [self::class, $method];

        if (is_object($item)) {
            self::$applyWalkInProgress ??= new \SplObjectStorage();
            if (self::$applyWalkInProgress->offsetExists($item)) {
                throw new \InvalidArgumentException(
                    "applySecurityFunctionArray cannot walk a cyclic object graph: " . $item::class . " contains itself."
                );
            }

            // Held while the object's own array form is walked; released on every exit, so a
            // refusal cannot leave an instance marked for the caller's next call.
            self::$applyWalkInProgress->offsetSet($item);
            try {
                return self::applySecurityFunctionArray((array) $item, $key, $salt, $method);
            } finally {
                self::$applyWalkInProgress->offsetUnset($item);
            }
        }
        if (!is_array($item)) {
            return call_user_func($callable, $item, $key, $salt);
        }

        $keyItem = null;
        $valueItem = null;
        foreach ($item AS $keyItem => $valueItem) {
            if (!is_array($valueItem) && !is_object($valueItem)) {
                $item[$keyItem] = call_user_func($callable, $valueItem, $key, $salt);
            } else {
                $item[$keyItem] = self::applySecurityFunctionArray($valueItem, $key, $salt, $fnName);
            }
        }
        $keyItem = null;
        $valueItem = null;

        return $item;
    }

    /**
     * Elements this sanitizer is willing to EMIT, mapped to the attributes allowed on each
     * (on top of XSS_GLOBAL_ATTRIBUTES). Anything absent here is never emitted.
     *
     * Deliberately excluded, and NOT to be added without re-reading xssCleanRecursive's soundness
     * argument — adding any of these breaks it:
     *  - Raw-text / escapable-raw-text elements (script, style, textarea, title, xmp, noembed,
     *    noframes, plaintext): their content is NOT parsed as markup, so escaped text inside them
     *    does not stay inert when the browser re-parses our output.
     *  - Foreign content (svg, math): switches the parser into XML-ish rules mid-document, which is
     *    the engine behind most mutation-XSS (mXSS) vectors.
     *  - id / name-bearing form controls: DOM clobbering.
     *
     * @var array<string, string[]>
     */
    private const XSS_ALLOWED_ELEMENTS = [
        'a' => ['href'], 'abbr' => [], 'b' => [], 'blockquote' => ['cite'], 'br' => [],
        'caption' => [], 'cite' => [], 'code' => [], 'col' => ['span'], 'colgroup' => ['span'],
        'dd' => [], 'del' => ['cite', 'datetime'], 'div' => [], 'dl' => [], 'dt' => [], 'em' => [],
        'figcaption' => [], 'figure' => [], 'h1' => [], 'h2' => [], 'h3' => [], 'h4' => [],
        'h5' => [], 'h6' => [], 'hr' => [], 'i' => [], 'img' => ['src', 'alt', 'width', 'height'],
        'ins' => ['cite', 'datetime'], 'kbd' => [], 'li' => ['value'], 'mark' => [],
        'ol' => ['start', 'reversed'], 'p' => [], 'pre' => [], 'q' => ['cite'], 's' => [],
        'samp' => [], 'small' => [], 'span' => [], 'strong' => [], 'sub' => [], 'sup' => [],
        'table' => [], 'tbody' => [], 'td' => ['colspan', 'rowspan'], 'tfoot' => [],
        'th' => ['colspan', 'rowspan', 'scope'], 'thead' => [], 'tr' => [], 'u' => [], 'ul' => [],
        'var' => [], 'wbr' => [],
    ];

    /**
     * Attributes allowed on every allow-listed element.
     *
     * "style" is deliberately absent: CSS is its own injection context (expression(),
     * url(javascript:), -moz-binding). "id"/"name" are absent to avoid DOM clobbering.
     *
     * @var string[]
     */
    private const XSS_GLOBAL_ATTRIBUTES = ['title', 'lang', 'dir', 'class'];

    /**
     * Allow-listed elements that are void (self-closing, never given a closing tag).
     *
     * @var string[]
     */
    private const XSS_VOID_ELEMENTS = ['br', 'hr', 'img', 'col', 'wbr'];

    /**
     * libxml's XML_ERR_NO_MEMORY error code (PHP defines no constant for error codes).
     *
     * @var int
     */
    private const LIBXML_ERR_NO_MEMORY = 2;

    /**
     * Allow-listed attributes whose value is a URL and therefore needs scheme validation.
     *
     * @var string[]
     */
    private const XSS_URL_ATTRIBUTES = ['href', 'src', 'cite'];

    /**
     * URL schemes permitted in an XSS_URL_ATTRIBUTES value. A scheme-less (relative) URL is also
     * allowed; anything else — javascript:, vbscript:, data:, blob:, file: — is dropped.
     *
     * @var string[]
     */
    private const XSS_ALLOWED_URL_SCHEMES = ['http', 'https', 'mailto', 'tel', 'ftp', 'ftps'];

    /**
     * Elements whose ENTIRE SUBTREE is discarded rather than unwrapped.
     *
     * Soundness does not depend on this list (an unwrapped subtree emits only escaped text and
     * allow-listed elements, which is already inert). It exists so that dropping <script> does not
     * leave its source code behind as visible page text.
     *
     * @var string[]
     */
    private const XSS_DROP_SUBTREE_ELEMENTS = [
        'script', 'style', 'svg', 'math', 'template', 'noscript', 'noembed', 'noframes', 'iframe',
        'object', 'embed', 'applet', 'frame', 'frameset', 'link', 'meta', 'base', 'title', 'head',
        'xml', 'form', 'input', 'button', 'select', 'textarea', 'option', 'optgroup', 'canvas',
        'audio', 'video', 'source', 'track', 'param', 'marquee', 'xmp', 'plaintext', 'listing',
        'portal', 'keygen', 'menuitem', 'bgsound', 'layer', 'ilayer',
    ];

    /**
     * Escapes a string so it is inert in an HTML text or quoted-attribute context.
     *
     * @param string $text Raw text
     * @return string
     */
    private static function xssEscape(string $text): string {
        return htmlspecialchars($text, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }

    /**
     * Validates a URL attribute value against XSS_ALLOWED_URL_SCHEMES.
     *
     * The scheme is matched against a PROBE copy with entities decoded and every control character
     * and every kind of whitespace removed, because browsers ignore those when resolving a scheme:
     * "jav&#x09;ascript:" decodes to "jav\tascript:" and still executes. Testing the raw value
     * would miss it.
     *
     * @param string $value Decoded attribute value
     * @return string|null The ORIGINAL value when the scheme is allowed (or the URL is relative);
     *                     null when the attribute must be dropped.
     */
    private static function xssSafeUrl(string $value): ?string {
        // Entities are decoded (to a fixed point) in the PROBE only. libxml's HTML4 parser leaves
        // HTML5-only references such as "&colon;" and "&Tab;" undecoded, so "javascript&colon;..."
        // reaches us literally. Emitted escaped it is inert to a browser — but one stray
        // html_entity_decode() downstream would turn it into a live javascript: URL.
        $probe = $value;
        for ($i = 0; $i < 3; $i++) {
            $decoded = html_entity_decode($probe, ENT_QUOTES | ENT_HTML5, 'UTF-8');
            if ($decoded === $probe) {
                break;
            }
            $probe = $decoded;
        }

        $probe = preg_replace('/[\p{C}\p{Z}\s]+/u', '', $probe);

        // preg_replace returns null on a malformed-UTF-8 subject: fail CLOSED.
        if ($probe === null || $probe === "") {
            return null;
        }

        if (preg_match('/^([a-z][a-z0-9+.\-]*):/i', $probe, $matches)) {
            if (!in_array(strtolower($matches[1]), self::XSS_ALLOWED_URL_SCHEMES, true)) {
                return null;
            }
        } elseif (str_starts_with($probe, ":")) {
            return null;
        }

        return $value;
    }

    /**
     * Recursively rebuilds one parsed DOM node as sanitized HTML.
     *
     * This is the whole allow-list: it can only ever emit (a) text escaped by xssEscape(), or
     * (b) an element named in XSS_ALLOWED_ELEMENTS carrying only allow-listed, escaped attributes.
     * Comments, CDATA, processing instructions and doctypes are dropped — a comment is an mXSS
     * vector and carries no display value here.
     *
     * @param \DOMNode $node Node to rebuild
     * @return string Sanitized HTML
     */
    private static function xssSanitizeNode(\DOMNode $node): string {
        if ($node instanceof \DOMText || $node instanceof \DOMCdataSection) {
            return self::xssEscape($node->nodeValue ?? "");
        }
        if (!($node instanceof \DOMElement)) {
            // Comment, processing instruction, doctype, ...
            return "";
        }

        $tag = strtolower($node->nodeName);
        if (in_array($tag, self::XSS_DROP_SUBTREE_ELEMENTS, true)) {
            return "";
        }

        $children = "";
        foreach ($node->childNodes as $child) {
            $children .= self::xssSanitizeNode($child);
        }

        // Not allow-listed but not dangerous either: drop the tag, keep the sanitized content.
        if (!array_key_exists($tag, self::XSS_ALLOWED_ELEMENTS)) {
            return $children;
        }

        $allowedAttributes = array_merge(self::XSS_GLOBAL_ATTRIBUTES, self::XSS_ALLOWED_ELEMENTS[$tag]);

        $html = "<" . $tag;
        foreach ($node->attributes as $attribute) {
            $name = strtolower($attribute->nodeName);
            if (!in_array($name, $allowedAttributes, true)) {
                // Every event handler (on*) lands here, whatever separator introduced it.
                continue;
            }

            $value = $attribute->nodeValue ?? "";
            if (in_array($name, self::XSS_URL_ATTRIBUTES, true)) {
                $value = self::xssSafeUrl($value);
                if ($value === null) {
                    continue;
                }
            }

            // $name is a literal from the allow-list, so only the value can carry hostile bytes.
            $html .= " " . $name . '="' . self::xssEscape($value) . '"';
        }

        if (in_array($tag, self::XSS_VOID_ELEMENTS, true)) {
            return $html . " />";
        }

        return $html . ">" . $children . "</" . $tag . ">";
    }

    /**
     * Sanitizes one HTML string by parsing it and rebuilding it against the allow-list.
     *
     * @param string $data Untrusted HTML
     * @return string Sanitized HTML, safe for an HTML body context
     */
    private static function xssSanitizeHtml(string $data): string {
        // Fail CLOSED when we cannot parse: escape everything instead. This destroys markup but can
        // never execute. ext-dom is only a "suggest" of this package, so its absence must be safe.
        if (!class_exists(\DOMDocument::class) || !mb_check_encoding($data, 'UTF-8')) {
            return self::xssEscape($data);
        }

        // libxml works on C strings: a NUL inside an attribute value cut the rest of the DOCUMENT
        // off — '<a href="x\0y">text</a>' came back as '<a href="x"></a>'. U+FFFD is what an HTML5
        // parser substitutes for NUL in most contexts anyway.
        $data = str_replace("\0", "\u{FFFD}", $data);

        // Rebuilt from the ROOT, not from the first <body>: after a literal "</body></html>" libxml
        // nests the rest of the input in a second <html>/<body>, which reading only the first body
        // silently discarded. <html>/<body> are not allow-listed, so they unwrap; <head> (our own
        // wrapper's) is a dropped subtree.
        $root = self::parseHtmlBody($data);

        return $root === null ? self::xssEscape($data) : self::xssSanitizeNode($root);
    }

    /**
     * Parses an HTML fragment with libxml, for the sanitizers to rebuild.
     *
     * @param string $data Valid UTF-8 with no NUL byte
     * @return \DOMElement|null The root (<html>) element, or null when libxml lost part of the
     *                          text: elements nested deeper than it follows (about 250), a text
     *                          node over 10.000.000 bytes, or a quote never closed inside a tag,
     *                          which swallows everything after it
     */
    private static function parseHtmlBody(#[\SensitiveParameter] string $data): ?\DOMElement {
        $document = new \DOMDocument();

        // Hostile input is expected to be malformed; libxml must not emit warnings for it. Restore
        // the caller's error mode rather than clobbering it.
        $previousErrorMode = libxml_use_internal_errors(true);

        // Drain the buffer FIRST. libxml's error queue is process-wide: if the caller already had
        // internal errors enabled and left a fatal queued from their own unrelated parse, the
        // inspection below would attribute it to OUR parse and escape every valid input from here
        // on. Only errors raised by the loadHTML() on the next line may be judged. (The clear that
        // already ran after the parse discarded the caller's queue regardless, so this drains
        // nothing the old code preserved.)
        libxml_clear_errors();

        $loaded = $document->loadHTML(
            '<html><head><meta http-equiv="Content-Type" content="text/html; charset=utf-8"></head>'
            . '<body>' . $data . '</body></html>',
            LIBXML_NONET | LIBXML_NOERROR | LIBXML_NOWARNING
        );

        // A FATAL libxml error does NOT make loadHTML() return false. "Excessive depth in document:
        // 256" is the one that matters: the tree is TRUNCATED at depth 255 and everything deeper is
        // discarded, yet $loaded is true — so the guard below never fired and the sanitizer silently
        // dropped content. Inspect the errors BEFORE clearing them, and fail closed on a fatal.
        //
        // Only level >= LIBXML_ERR_FATAL counts, plus one ERROR-level code: XML_ERR_NO_MEMORY (2),
        // which is how libxml reports "xmlSAX2Characters: huge text node" — it then keeps only the
        // first 10.000.000 bytes of that text, again with $loaded true. Other LIBXML_ERR_ERROR
        // (level 2) errors are the normal response to hostile-but-parseable markup
        // (`<svg/onload=1>`, mismatched tags, a raw `&`); failing closed on those would escape
        // almost every real input and destroy the allow-list.
        $fatalParseError = false;
        foreach (libxml_get_errors() as $parseError) {
            if ($parseError->level >= LIBXML_ERR_FATAL || $parseError->code === self::LIBXML_ERR_NO_MEMORY) {
                $fatalParseError = true;
                break;
            }
        }

        libxml_clear_errors();
        libxml_use_internal_errors($previousErrorMode);

        return $loaded && !$fatalParseError ? $document->documentElement : null;
    }

    /**
     * The objects currently being walked, higher up the recursion stack. Purely the cycle guard's
     * bookkeeping: every walk detaches its own object on the way out (finally), so between
     * top-level calls this is empty.
     *
     * @var \SplObjectStorage<object, null>|null
     */
    private static ?\SplObjectStorage $objectWalkInProgress = null;

    /**
     * Walks a PLAIN object and rewrites its PUBLIC PROPERTIES in place via $sanitize.
     *
     * Shared by xssCleanRecursive() and filterValue() so the two walks cannot drift apart — they
     * did drift, and the drift was the bug.
     *
     * THE CONTRACT IS DELIBERATELY NARROW, AND THE NARROWING IS THE FIX. Three earlier attempts
     * tried to walk arbitrary container objects in place, and each one shipped a different
     * fail-open:
     *  - `$object->$k = ...` — `foreach ($object as $k => $v)` dispatches to the ITERATOR on any
     *    Traversable, so this wrote a PHANTOM DYNAMIC property while the real storage (an
     *    ArrayObject's) kept the live payload; the caller got a "sanitized" copy reachable only
     *    through a property nothing reads.
     *  - `$object->offsetSet($key, ...)` with ITERATION keys — correct only while getIterator()
     *    happens to yield storage offsets. On a container that re-keys (array_values(), a sorted
     *    or paginated view) it writes to INVENTED offsets: the live payload SURVIVES at the real
     *    key and the container silently GROWS an entry, on the success path, with no error.
     *
     * There is no general, correct way to address a foreign container's storage from out here.
     * So this no longer tries. It walks exactly what it can address correctly — public properties,
     * via get_object_vars(), which no custom iterator can steer — and THROWS on everything else.
     * Refusing loudly is the whole point: silently returning an unwalked container IS the
     * fail-open, only quieter.
     *
     * @param object $object   Plain object to walk, mutated in place
     * @param callable $sanitize fn(mixed $value): mixed applied to every public property
     * @return void
     * @throws \InvalidArgumentException When $object is not a plain object whose public properties
     *                                   are its data — see assertWalkablePlainObject() for the
     *                                   refused shapes and what to do instead.
     */
    private static function walkObjectInPlace(object $object, callable $sanitize): void {
        // An enum case is a process-wide singleton whose name/value are compile-time constants
        // written in SOURCE — they are never caller data, so there is genuinely nothing to
        // sanitize and returning it untouched is the CORRECT result, not a slot skipped. (It is
        // also the only thing possible: writing to them is an \Error.) This is the one shape this
        // walk handles completely by doing nothing, which is why it returns instead of throwing.
        if ($object instanceof \UnitEnum) {
            return;
        }

        self::assertWalkablePlainObject($object);

        // Cycle guard. A back-reference ($a->self = $a, or $a->b->a) used to recurse until memory
        // was exhausted and die with an UNCATCHABLE fatal. An object already being walked higher
        // up the stack is skipped: it is the same instance, it is already being sanitized by that
        // frame, and re-entering it could never terminate.
        self::$objectWalkInProgress ??= new \SplObjectStorage();
        if (self::$objectWalkInProgress->offsetExists($object)) {
            return;
        }

        self::$objectWalkInProgress->offsetSet($object);

        try {
            // get_object_vars() is called from this scope, so private/protected properties are
            // invisible here — which IS the documented contract — and, unlike foreach, it cannot
            // be steered by a custom iterator.
            foreach (get_object_vars($object) as $key => $value) {
                $object->$key = $sanitize($value);
            }
        } finally {
            // Detach on every exit, throw included: otherwise a refusal deep in the graph would
            // leave this instance marked forever and the caller's NEXT call would skip it
            // silently unsanitized — a fail-open manufactured by the cycle guard itself.
            self::$objectWalkInProgress->offsetUnset($object);
        }
    }

    /**
     * Enforces walkObjectInPlace's narrow contract: an object is walked only when its public
     * properties ARE its data. Anything else is REFUSED, loudly, rather than handed back looking
     * sanitized.
     *
     * REFUSED, and why each one cannot be done correctly from out here:
     *  - Traversable and/or ArrayAccess — ArrayObject, ArrayIterator, SplObjectStorage, WeakMap,
     *    SplFixedArray, any custom collection. Their payload lives in storage reached through
     *    offsets (or through nothing but a getter), and an iteration key is NOT a storage address:
     *    SplObjectStorage iterates integer positions while its offsets are objects, WeakMap
     *    iterates object keys, and any re-keying view (sorted, paginated, array_values()) hands out
     *    keys that address nothing. Writing by iteration key is a TypeError at best and an invented
     *    entry beside the surviving payload at worst.
     *  - a public readonly property. It cannot be rewritten in place from outside its declaring
     *    scope — the assignment is an \Error — and it is on the object's PUBLIC data surface, so
     *    skipping it would return the object with attacker-controlled data still live in it. What
     *    this walk can SEE it must handle; private/protected state is a different case, outside
     *    the contract by construction and documented as not walked.
     *
     * @param object $object
     * @return void
     * @throws \InvalidArgumentException For the shapes above. Returns silently for a plain object,
     *                                   including one that carries private/protected state or an
     *                                   uninitialized (and therefore invisible) readonly property.
     */
    private static function assertWalkablePlainObject(object $object): void {
        if ($object instanceof \Traversable || $object instanceof \ArrayAccess) {
            throw new \InvalidArgumentException(self::unwalkableObjectMessage(
                $object,
                'its payload lives in container storage, and this walk cannot address that storage '
                . '— iteration keys are not storage offsets, so writing back through them either '
                . 'raises a TypeError or invents an entry while the real value survives',
                'Extract the data where the storage IS addressable — $value->getArrayCopy(), or '
                . 'your container\'s own getter — sanitize that ARRAY, and write it back through '
                . 'the container\'s own API.'
            ));
        }

        foreach (get_object_vars($object) as $key => $_) {
            if (self::isReadOnlyProperty($object, $key)) {
                throw new \InvalidArgumentException(self::unwalkableObjectMessage(
                    $object,
                    sprintf(
                        'its public readonly property $%s cannot be rewritten in place from outside '
                        . 'its declaring scope, and skipping it would hand the object back with '
                        . 'that property still unsanitized',
                        $key
                    ),
                    sprintf(
                        'Sanitize the value BEFORE constructing %s — a readonly property is a '
                        . 'promise that its value was settled at construction, so that is the only '
                        . 'place it can be settled correctly. If the data genuinely arrives '
                        . 'untrusted and must be cleaned afterwards, $%s should not be readonly.',
                        $object::class,
                        $key
                    )
                ));
            }
        }
    }

    /**
     * The refusal message. It must leave the caller with a working alternative, not just a "no" —
     * a refusal the caller cannot act on just moves the problem.
     *
     * @param object $object The object being refused
     * @param string $reason Why this walk cannot handle it correctly
     * @param string $remedy What the caller should do instead
     * @return string
     */
    private static function unwalkableObjectMessage(object $object, string $reason, string $remedy): string {
        return sprintf(
            'Security cannot sanitize %s in place: %s. This walk handles strings, arrays '
            . '(recursively), and the public properties of plain objects only — it refuses what it '
            . 'cannot address rather than hand back an object that merely looks sanitized. %s',
            $object::class,
            $reason,
            $remedy
        );
    }

    /**
     * True when $name is a declared readonly property of $object (so assigning to it would raise
     * an \Error). A dynamic property is never readonly.
     *
     * @param object $object
     * @param string $name
     * @return bool
     */
    private static function isReadOnlyProperty(object $object, string $name): bool {
        if (!property_exists($object, $name)) {
            return false;
        }

        try {
            return (new \ReflectionProperty($object, $name))->isReadOnly();
        } catch (\ReflectionException) {
            return false;
        }
    }

    /**
     * Sanitizes untrusted HTML down to a safe subset, recursively over arrays and objects.
     *
     * This is an ALLOW-LIST sanitizer. The string is PARSED (DOMDocument) and then REBUILT from the
     * parse tree: the output can only contain elements named in XSS_ALLOWED_ELEMENTS, carrying only
     * allow-listed attributes, with every text and attribute value escaped. Everything else — every
     * event handler, every unknown attribute, every javascript:/vbscript:/data: URI, <script>,
     * <svg>, <math>, comments — is dropped. Nothing is pattern-matched, so there is no separator,
     * entity or casing trick to "evade": a novel bypass shape would have to make the PARSER hand us
     * an allow-listed element with an allow-listed attribute, which is exactly the safe subset.
     *
     * This REPLACES a blacklist that had live bypasses (`<svg/onload=alert(1)>` and
     * `<img/onerror=alert(1) src=x>` passed through it unchanged, because its on*-attribute rule
     * required whitespace before "on" and "/" is also a valid attribute separator). Both are now
     * neutralised, along with the wider bypass battery pinned in SecurityTest.
     *
     * Why the output stays inert once the browser re-parses it (the mXSS argument): the allow-list
     * contains no raw-text element (script/style/textarea/title/xmp/...) and no foreign-content
     * element (svg/math). Those are the only constructs whose descendants get parsed under
     * different rules, so our serialized output re-parses to the tree we sanitized. This matters
     * because DOMDocument uses libxml's HTML4 parser, which does NOT implement the HTML5 parsing
     * algorithm — refusing to emit those elements is what makes the divergence unexploitable.
     *
     * HONEST LIMITS — still true, read them:
     *  - Output is safe for an HTML BODY (element content) context ONLY. It is NOT pre-escaped for
     *    an attribute, <script>, <style> or URL context. Interpolating it into any of those is
     *    still an injection.
     *  - It does NOT replace context-correct output encoding + a Content-Security-Policy. Use it to
     *    accept rich text you intend to RENDER as HTML; for input you will render as plain text,
     *    escape at output instead — that is simpler and strictly safer.
     *  - It REWRITES rather than preserves: markup is normalized (tags lowercased, attributes
     *    reordered/quoted, unknown tags unwrapped, `&` escaped). Do not use it on a value you need
     *    back byte-for-byte, and sanitize on OUTPUT (or store both forms) rather than destroying
     *    the original on input.
     *  - If ext-dom is unavailable, the input is not valid UTF-8, or libxml reports a FATAL parse
     *    error (notably "Excessive depth in document: 256" — HTML nested deeper than 255 elements)
     *    or a text node over 10.000.000 bytes ("huge text node"), it falls back to escaping the
     *    whole string (htmlspecialchars, ENT_QUOTES|ENT_SUBSTITUTE): still safe, but it destroys
     *    legitimate markup. This is deliberate: loadHTML() returns TRUE in both cases while
     *    SILENTLY TRUNCATING the tree or the text, so trusting it would discard content without a
     *    word. Escaping keeps the content visible and inert.
     *  - NUL bytes become U+FFFD (libxml would otherwise cut the input off at the first one).
     *  - ARRAY KEYS ARE NOT WALKED — only values are. A key is a structural identifier, and
     *    rewriting it could collide two entries into one and silently drop data, so keys are left
     *    byte-for-byte intact and MAY STILL CONTAIN LIVE MARKUP (the keys of $_POST are
     *    attacker-controlled). If you render keys, escape them at output.
     *  - OBJECTS: ONLY a PLAIN object's PUBLIC PROPERTIES are walked. This does NOT walk container
     *    storage of any kind, and does not pretend to. Two shapes are REFUSED with an
     *    \InvalidArgumentException, rather than returned unwalked — a container that comes back
     *    looking sanitized while still holding the live payload is the bug, not the safe default:
     *      * Traversable or ArrayAccess (ArrayObject, ArrayIterator, SplObjectStorage, WeakMap,
     *        SplFixedArray, any custom collection). Extract the data yourself
     *        (e.g. $ao->getArrayCopy()), sanitize the ARRAY, write it back via the container's API.
     *      * a public READONLY property. It cannot be rewritten from outside its declaring scope,
     *        and it CAN hold attacker data (`new Dto(bio: $_POST['bio'])`), so skipping it would be
     *        a silent fail-open on the object's own public surface. Sanitize before construction —
     *        readonly means the value was settled there — or do not make that property readonly.
     *        NOTE: this refuses the object even when the readonly value needed no change (a
     *        readonly int id). That is deliberate: a predictable refusal beats a rule the caller
     *        has to evaluate per value.
     *  - PRIVATE/PROTECTED state is never walked and is left UNSANITIZED — it is not reachable from
     *    here, and unlike a public readonly property it is not part of the object's public data
     *    surface, so it is outside this contract rather than a slot silently skipped inside it.
     *    Sanitize it before construction, or sanitize on output.
     *  - An object graph is walked only ONCE per instance per cycle: a back-reference ($a->b->a) is
     *    detected and not re-entered, so a cyclic graph terminates instead of exhausting memory.
     *  - If it THROWS partway through an object graph, the objects already visited KEEP their
     *    sanitized values — the walk is in-place and has no rollback. Discard the object on throw;
     *    do not use it half-walked.
     *
     * @param mixed $input The value to sanitize. Strings are sanitized; arrays are copied
     *                     (copy-on-write) and walked recursively; a PLAIN object is walked
     *                     recursively and rewritten IN PLACE, and the same instance is returned.
     *                     An enum case is returned untouched — its cases are compile-time
     *                     constants, not caller data, so there is nothing in one to sanitize.
     *                     Non-string scalars are returned unchanged.
     * @return mixed The sanitized value
     * @throws \InvalidArgumentException When $input contains an object this walk cannot sanitize
     *                                   correctly (Traversable, ArrayAccess, or a public readonly
     *                                   property) — see HONEST LIMITS. The message names the
     *                                   alternative.
     */
    public static function xssCleanRecursive(mixed $input): mixed {
        if ($input === null || $input === "" || is_bool($input) || filter_var($input, FILTER_VALIDATE_INT) || filter_var($input, FILTER_VALIDATE_FLOAT)) {
            return $input;
        }

        if (is_array($input)) {
            // Keys are deliberately NOT sanitized — see HONEST LIMITS.
            foreach ($input as $key => $value) {
                $input[$key] = self::xssCleanRecursive($value);
            }
        } elseif (is_object($input)) {
            self::walkObjectInPlace($input, static fn (mixed $value): mixed => self::xssCleanRecursive($value));
        }

        if (is_string($input)) {
            return self::xssSanitizeHtml($input);
        }

        return $input;
    }

    /**
     * What cleanRichText() keeps by default — and the MOST a caller can ask it to keep, classes
     * apart: every attribute and style here has a check of its own value (richTextAttribute(),
     * RICH_TEXT_STYLES), and no element here is parsed under other rules (see the mXSS argument of
     * xssCleanRecursive()). Adding to it is a change to this class, with its tests.
     *
     *  - elements: element => attributes kept on it. "input" is only ever written as a disabled
     *    checkbox (a task list); "a" only with an address, and always with a safe rel.
     *  - styles: CSS properties kept in a "style" attribute.
     *  - classes: element => class names kept on it. None by default.
     *  - schemes: what the address of a link may start with. A relative address is not kept.
     *
     * @var array{elements: array<string, string[]>, styles: string[], classes: array<string, string[]>, schemes: string[]}
     */
    public const RICH_TEXT_ALLOWED = [
        'elements' => [
            'a' => ['href', 'style'], 'b' => ['style'], 'blockquote' => ['style'], 'br' => [],
            'caption' => ['style'], 'code' => ['style'], 'del' => ['style'],
            'div' => ['align', 'style'], 'em' => ['style'], 'font' => ['color', 'style'],
            'h1' => ['align', 'style'], 'h2' => ['align', 'style'], 'h3' => ['align', 'style'],
            'h4' => ['align', 'style'], 'h5' => ['align', 'style'], 'h6' => ['align', 'style'],
            'hr' => [], 'i' => ['style'], 'input' => [], 'ins' => ['style'], 'li' => ['style'],
            'mark' => ['style'], 'ol' => ['style'], 'p' => ['align', 'style'], 'pre' => ['style'],
            's' => ['style'], 'span' => ['style'], 'strike' => ['style'], 'strong' => ['style'],
            'sub' => ['style'], 'sup' => ['style'], 'table' => ['style'], 'tbody' => [],
            'td' => ['align', 'colspan', 'rowspan', 'style'], 'tfoot' => [],
            'th' => ['align', 'colspan', 'rowspan', 'style'], 'thead' => [], 'tr' => ['style'],
            'u' => ['style'], 'ul' => ['style'],
        ],
        'styles' => [
            'color', 'background-color', 'text-align', 'font-weight', 'margin', 'margin-left',
            'border', 'padding',
        ],
        'classes' => [],
        'schemes' => ['http', 'https', 'mailto', 'tel'],
    ];

    /**
     * A color cleanRichText() accepts: hex, rgb()/hsl() made of numbers only, or a plain word. One
     * that hides the text is not: "transparent", or an opacity under about a tenth.
     *
     * @var string
     */
    private const RICH_TEXT_COLOR = '#[0-9a-f]{3}[2-9a-f]?|#[0-9a-f]{6}(?:[2-9a-f][0-9a-f])?'
        . '|(?:rgb|hsl)a?\( ?\d{1,3}(?:\.\d+)?%?(?:(?: ?, ?| )\d{1,3}(?:\.\d+)?%?){2}'
        . '(?: ?[,/] ?(?:1(?:\.0+)?|0?\.[1-9]\d*|[1-9]\d(?:\.\d+)?%|100%))? ?\)'
        . '|(?!transparent$)[a-z]{3,20}';

    /**
     * An indent cleanRichText() accepts: never negative, and see RICH_TEXT_MAX_INDENT.
     *
     * @var string
     */
    private const RICH_TEXT_INDENT = '0|\d{1,3}(?:\.\d{1,3})?(?:px|pt)|\d{1,2}(?:\.\d{1,3})?(?:em|rem)';

    /**
     * Most indent an element of a rich text may have, in px, the ones it is inside of included: ten
     * times the "indent" command of a browser (40px). An indent past it leaves; the text stays.
     *
     * @var int
     */
    private const RICH_TEXT_MAX_INDENT = 400;

    /**
     * A web address cleanRichText() accepts: "//" and a host, no "\" (browsers read it as "/") and
     * no user in front of the host. "https:/x" is an address INSIDE the page's own site, and
     * "https://bank.example@evil.example/" goes to evil.example.
     *
     * @var string
     */
    private const RICH_TEXT_WEB_ADDRESS = '~^https?://[^/?#\\\\@:\s][^/?#\\\\@\s]*(?:[/?#][^\\\\]*)?$~iuD';

    /**
     * The whole value each CSS property of RICH_TEXT_ALLOWED may have, lowercased and with single
     * spaces. Nothing here can hold a url(), a var(), an escape, a comment or a quote. "margin",
     * "border" and "padding" exist only in the shape browsers write for the "indent" command:
     * <blockquote style="margin: 0 0 0 40px; border: none; padding: 0px;">.
     *
     * @var array<string, string>
     */
    private const RICH_TEXT_STYLES = [
        'color' => self::RICH_TEXT_COLOR,
        'background-color' => self::RICH_TEXT_COLOR,
        'text-align' => 'left|right|center|justify|start|end',
        'font-weight' => 'normal|bold|[1-9]00',
        'margin' => '(?:0(?:px)? ){3}(?:' . self::RICH_TEXT_INDENT . ')',
        'margin-left' => self::RICH_TEXT_INDENT,
        'border' => 'none',
        'padding' => '0(?:px)?',
    ];

    /**
     * Elements cleanRichText() drops WITH their content, because it is not text of the document
     * (code, a drawing, a fallback). Any other element it does not keep leaves its content behind.
     *
     * @var string[]
     */
    private const RICH_TEXT_DROPPED = [
        'script', 'style', 'template', 'noscript', 'noembed', 'noframes', 'iframe', 'object',
        'applet', 'svg', 'audio', 'video', 'canvas', 'select', 'datalist', 'title',
    ];

    /**
     * Cleans the HTML of a rich text editor, keeping its formatting: headings, marks, colors,
     * alignment, indents, lists, task lists, tables, quotes, code and links.
     *
     * An ALLOW-LIST, like xssCleanRecursive(): the text is parsed (DOMDocument) and rebuilt from
     * the tree, so the output holds only what RICH_TEXT_ALLOWED names, each value checked. Use
     * this one for a text that was formatted in an editor (it keeps styles and task lists, and
     * never an image); xssCleanRecursive() stays as it was.
     *
     * ```php
     * $clean = Security::cleanRichText($html);
     * // The class your editor puts on a task list, and no link:
     * $elements = array_diff_key(Security::RICH_TEXT_ALLOWED['elements'], ['a' => 1]);
     * $clean = Security::cleanRichText($html, ['elements' => $elements, 'classes' => ['ul' => ['task-list']]]);
     * ```
     *
     *  - What is not on the list leaves and its text stays, but for the elements whose content is
     *    not text (RICH_TEXT_DROPPED). Comments and the doctype leave.
     *  - One of those (an iframe, an svg …) holding a table that is never closed takes the text
     *    after it too: libxml does not let its end tag close the table.
     *  - A link needs an address with a scheme of the list, and a web one also "//", a host and no
     *    user; without that, only its text stays. A kept link gets rel="noopener noreferrer",
     *    whatever it had.
     *  - A checkbox is written disabled, with its mark: `<input type="checkbox" disabled="" checked="">`.
     *    An editor that lets people tick it must enable it again when it opens the text.
     *  - A style is read as "property: value;" pairs, and one that is not in the list or whose
     *    value is not one the property may have (url(), var(), !important, an escape) leaves alone.
     *    So do a color that hides the text and an indent past RICH_TEXT_MAX_INDENT (400px in all).
     *  - STABLE: cleaning the result again, with the same arguments, returns it unchanged.
     *  - Invalid UTF-8 becomes mbstring's substitute character ("?" unless changed); control
     *    characters other than tab and line breaks leave.
     *  - It refuses instead of cutting: a text over a limit, or with a tag (or a quote inside one)
     *    never closed, which swallows the rest of the text, throws and nothing is returned.
     *  - The output is safe as the CONTENT of an HTML element only — not inside an attribute, a
     *    <script> or a <style>.
     *
     * @param string $html Untrusted HTML
     * @param array $allowed Any of the keys of RICH_TEXT_ALLOWED, each replacing the default of
     *                       that key. "elements", "styles" and "schemes" can only narrow it.
     * @param int $maxBytes Most bytes accepted, for the text received and for the cleaned one. Give
     *                      each field its own: the worst input for libxml (one tag with thousands
     *                      of attributes) costs the square of its size — see SECURITY.md.
     * @param int $maxDepth Most elements inside one another. libxml itself stops at about 250.
     * @return string The cleaned HTML, "" when nothing is left
     * @throws \InvalidArgumentException When $allowed asks for something outside RICH_TEXT_ALLOWED
     * @throws \UnexpectedValueException When the text is refused: over $maxBytes or $maxDepth, or
     *                                   too malformed. The message says which, and quotes nothing
     * @throws \RuntimeException Without ext-dom
     */
    public static function cleanRichText(#[\SensitiveParameter] string $html, array $allowed = [], int $maxBytes = 100000, int $maxDepth = 100): string {
        if (!class_exists(\DOMDocument::class)) {
            throw new \RuntimeException('cleanRichText() needs ext-dom');
        }

        $allowed = self::richTextAllowed($allowed);
        $html = mb_scrub($html, 'UTF-8');

        // Taking an element out can leave a nesting the parser reads differently (a <p> inside a
        // <p>), so the text is cleaned until a pass changes nothing: two passes for nearly all.
        for ($pass = 0; $pass < 10; $pass++) {
            if (strlen($html) > $maxBytes) {
                throw new \UnexpectedValueException(sprintf('The rich text has %d bytes; the limit is %d', strlen($html), $maxBytes));
            }

            $html = preg_replace('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/', '', $html);

            // Whether libxml reports a text it did not read whole depends on its version, and after
            // 100 errors it reports nothing. So a mark goes last, and must be the last thing read.
            $root = self::parseHtmlBody($html . '<!--rich-text-end-->');
            $last = $root?->ownerDocument;
            while ($last?->lastChild !== null) {
                $last = $last->lastChild;
            }
            if ($root === null || !str_contains((string) $last->nodeValue, 'rich-text-end')) {
                throw new \UnexpectedValueException(
                    'The rich text cannot be read whole: a tag, or a quote inside one, is never closed, or elements are nested too deep'
                );
            }

            // + 2: the <html> and <body> parseHtmlBody() wraps the text in.
            $clean = self::richTextNode($root, $allowed, $maxDepth + 2, self::RICH_TEXT_MAX_INDENT);
            if ($clean === $html) {
                return $clean;
            }
            $html = $clean;
        }

        throw new \UnexpectedValueException('The rich text is too malformed to be cleaned');
    }

    /**
     * Completes the caller's list with the defaults, refusing what cleanRichText() cannot check.
     *
     * @param array $allowed
     * @return array{elements: array<string, string[]>, styles: string[], classes: array<string, string[]>, schemes: string[]}
     * @throws \InvalidArgumentException
     */
    private static function richTextAllowed(array $allowed): array {
        $refused = array_keys(array_diff_key($allowed, self::RICH_TEXT_ALLOWED));
        foreach ($allowed['elements'] ?? [] as $tag => $attributes) {
            $known = self::RICH_TEXT_ALLOWED['elements'][$tag] ?? null;
            $refused = [...$refused, ...($known === null ? [$tag] : array_diff($attributes, $known))];
        }
        foreach (['styles', 'schemes'] as $key) {
            $refused = [...$refused, ...array_diff($allowed[$key] ?? [], self::RICH_TEXT_ALLOWED[$key])];
        }
        if ($refused !== []) {
            throw new \InvalidArgumentException('cleanRichText() cannot keep: ' . implode(', ', $refused));
        }

        return $allowed + self::RICH_TEXT_ALLOWED;
    }

    /**
     * Rebuilds one parsed node: escaped text, or an element of the list with checked attributes.
     *
     * @param \DOMNode $node
     * @param array $allowed From richTextAllowed()
     * @param int $depth Levels of elements still accepted, this one included
     * @param float $indent Indent still accepted, in px
     * @return string
     * @throws \UnexpectedValueException When the elements nest deeper than $depth
     */
    private static function richTextNode(#[\SensitiveParameter] \DOMNode $node, array $allowed, int $depth, float $indent): string {
        if ($node instanceof \DOMText) {
            return self::richTextEscape($node->data);
        }
        $tag = strtolower($node->nodeName);
        if (!($node instanceof \DOMElement) || in_array($tag, self::RICH_TEXT_DROPPED, true)) {
            return '';
        }
        if ($depth < 1) {
            throw new \UnexpectedValueException('The rich text has elements nested too deep');
        }

        // Before the children: an indent kept here leaves less for them.
        $kept = isset($allowed['elements'][$tag]);
        $attributes = [];
        foreach ($kept ? $node->attributes : [] as $attribute) {
            $name = strtolower($attribute->nodeName);
            $value = self::richTextAttribute($tag, $name, $attribute->nodeValue ?? '', $allowed, $indent);
            if ($value !== null) {
                $attributes[$name] = " $name=\"" . str_replace('"', '&quot;', self::richTextEscape($value)) . '"';
            }
        }

        $children = '';
        foreach ($node->childNodes as $child) {
            $children .= self::richTextNode($child, $allowed, $depth - 1, $indent);
        }

        if (!$kept) {
            return $children;
        }
        if ($tag === 'input') {
            return strtolower($node->getAttribute('type')) !== 'checkbox' ? $children
                : '<input type="checkbox" disabled=""' . ($node->hasAttribute('checked') ? ' checked=""' : '') . '>';
        }
        if ($tag === 'a') {
            if (!isset($attributes['href'])) {
                return $children;
            }
            $attributes['href'] .= ' rel="noopener noreferrer"';
        }

        $html = "<$tag" . implode('', $attributes) . '>';

        return in_array($tag, self::XSS_VOID_ELEMENTS, true) ? $html : "$html$children</$tag>";
    }

    /**
     * Escapes text for element content the way a browser writes innerHTML, so a text that needed no
     * cleaning comes back as the editor produced it. An attribute value needs its quotes escaped too.
     *
     * @param string $text
     * @return string
     */
    private static function richTextEscape(#[\SensitiveParameter] string $text): string {
        return strtr($text, ['&' => '&amp;', '<' => '&lt;', '>' => '&gt;', "\u{A0}" => '&nbsp;']);
    }

    /**
     * Checks one attribute of an element cleanRichText() keeps.
     *
     * @param string $tag
     * @param string $name Lowercased
     * @param string $value Decoded by the parser
     * @param array $allowed From richTextAllowed()
     * @param float $indent Indent still accepted, in px; a kept one is taken from it
     * @return string|null The value to write; null when the attribute must leave
     */
    private static function richTextAttribute(string $tag, string $name, #[\SensitiveParameter] string $value, array $allowed, float &$indent): ?string {
        if ($name === 'class') {
            $classes = array_intersect(preg_split('/\s+/', $value), $allowed['classes'][$tag] ?? []);

            return $classes === [] ? null : implode(' ', array_unique($classes));
        }
        if (!in_array($name, $allowed['elements'][$tag], true)) {
            return null;
        }

        $value = trim($value);
        $valid = match ($name) {
            // The scheme is the text before the first ":", exactly as written. A browser also reads
            // one hidden behind spaces or control characters, and that spelling is not on any list.
            'href' => in_array(strtolower((string) strstr($value, ':', true)), $allowed['schemes'], true)
                && !preg_match('/[\p{Cc}\p{Zl}\p{Zp}]/u', $value)
                && (stripos($value, 'http') !== 0 || preg_match(self::RICH_TEXT_WEB_ADDRESS, $value)),
            'style' => ($value = self::richTextStyle($value, $allowed['styles'], $indent)) !== '',
            'color' => preg_match('~^(?:' . self::RICH_TEXT_COLOR . ')$~iD', $value) === 1,
            'align' => in_array(strtolower($value), ['left', 'right', 'center', 'justify'], true),
            'colspan', 'rowspan' => preg_match('/^[1-9]\d{0,2}$/D', $value) === 1,
            default => false,
        };

        return $valid ? $value : null;
    }

    /**
     * Keeps, of a style attribute, the allowed properties whose value is one they may have.
     *
     * Splitting on ";" and ":" is enough: whatever CSS syntax this misreads (a string, a comment,
     * an escape) holds characters that no value of RICH_TEXT_STYLES has.
     *
     * @param string $style
     * @param string[] $properties
     * @param float $indent Indent still accepted, in px; a kept one is taken from it
     * @return string "" when nothing is kept
     */
    private static function richTextStyle(#[\SensitiveParameter] string $style, array $properties, float &$indent): string {
        $kept = [];
        foreach (explode(';', strtolower($style)) as $declaration) {
            [$property, $value] = explode(':', $declaration, 2) + [1 => ''];
            $property = trim($property);
            $value = trim(preg_replace('/\s+/', ' ', $value));
            if (!in_array($property, $properties, true)
                || !preg_match('~^(?:' . self::RICH_TEXT_STYLES[$property] . ')$~D', $value)) {
                continue;
            }
            if (str_starts_with($property, 'margin') && preg_match('/([\d.]+)(px|pt|r?em)$/D', $value, $length)) {
                $width = (float) $length[1] * ['px' => 1, 'pt' => 4 / 3, 'em' => 16, 'rem' => 16][$length[2]];
                if ($width > $indent) {
                    continue;
                }
                $indent -= $width;
            }
            $kept[$property] = "$property: $value;";
        }

        return implode(' ', $kept);
    }

    /**
     * Retrieves a value from an array/object/scalar, applying the selected transformations.
     *
     * Arrays and PLAIN objects are walked recursively and the filters are applied to every scalar
     * leaf; the container type is preserved (an object stays an object, its public properties
     * rewritten in place). A scalar is filtered directly.
     *
     * MUTATION ASYMMETRY: an array $source is copied (PHP copy-on-write), so the caller's array is
     * untouched and only the return value is filtered. An OBJECT $source is a shared handle, so it
     * is rewritten IN PLACE — the caller's object is modified and the same instance is returned.
     * Clone before calling if you need the original intact.
     *
     * WHAT THE OBJECT WALK VISITS: the PUBLIC PROPERTIES of a plain object, and nothing else. It
     * does NOT walk container storage. An object that is Traversable or ArrayAccess (ArrayObject,
     * ArrayIterator, SplObjectStorage, WeakMap, any custom collection), or that has a public
     * readonly property, is REFUSED with an \InvalidArgumentException naming what to do instead —
     * it is not returned unfiltered, because a container that comes back looking filtered while
     * still holding the raw value is exactly the bug this narrow contract exists to kill. Filter
     * such a container yourself: extract its data, filter the ARRAY, write it back. An enum case is
     * returned untouched (nothing in one is caller data). PRIVATE/PROTECTED state is never walked
     * and survives UNFILTERED. Array KEYS are never filtered — only values are.
     *
     * @param mixed $source The input array, object, or scalar
     * @param string|null $key If set, extracts a value from $source by key. ARRAYS ONLY: if $source
     *                         is an object (or not an array at all), or the key is absent or null,
     *                         $ifNull is returned. Pass null to filter $source itself.
     * @param mixed $ifNull Default value to return if $source is null, or the key is missing/null
     * @param bool $decodeStr Whether to decode the string using a custom decoder
     * @param bool $xssClean Runs xssCleanRecursive(), an ALLOW-LIST sanitizer that reduces the value
     *                       to a safe HTML subset. Read that method's docblock before enabling this:
     *                       its output is safe for an HTML BODY context only (not an attribute,
     *                       <script>, <style> or URL context), and it REWRITES markup rather than
     *                       preserving it byte-for-byte. Enable it only for rich text you intend to
     *                       RENDER as HTML; for values you render as plain text, escape at output.
     * @param bool $stripTags Whether to strip HTML tags
     * @param bool $htmlEntities Whether to apply htmlentities()
     * @param bool $addSlashes Whether to apply addslashes()
     * @param bool $escapeDB Whether to escape for DB queries using custom method
     * @param bool $trim Whether to apply trim()
     * @param bool $formatDecimal Formats the value with Formatter::formatNumber()'s defaults ("."
     *                            in and out; any other character is discarded first, so "1,5"
     *                            becomes "15" — see that method). The result is a string.
     * @param bool $asInteger Keeps only the ASCII digits (Str::onlyNumbers): the SIGN and the
     *                        decimal separator are dropped too ("-12.5" becomes "125"). The result
     *                        is a digit string, or the int 0 when no digit was left.
     * @param bool $asBoolean !Validator::isCompletelyEmpty(): false for null, "", whitespace-only
     *                        strings, any numeric zero ("0", "0.0", " 0 ") and placeholders such
     *                        as "null", "false", "no", "undefined"; true otherwise.
     * @param bool $base64Encode Whether to base64-encode the result
     * @param bool $base64Decode Whether to base64-decode the result
     * @param bool $base64UrlEncode Whether to base64-URL-encode the result
     * @param bool $base64UrlDecode Whether to base64-URL-decode the result
     * @param bool $urlEncode Whether to URL-encode the result
     * @param bool $urlDecode Whether to URL-decode the result
     * @param bool $jsonEncode Whether to JSON-encode the result
     * @param bool $jsonDecode Whether to JSON-decode the result
     *
     * @return mixed The filtered value
     * @throws \InvalidArgumentException When the walked value contains an object this walk cannot
     *                                   filter correctly (Traversable, ArrayAccess, or a public
     *                                   readonly property) — see WHAT THE OBJECT WALK VISITS. The
     *                                   walk is in-place with no rollback, so an object graph that
     *                                   throws partway keeps the filters already applied: discard
     *                                   it rather than using it half-filtered.
     */
    public static function filterValue(
        mixed $source,
        ?string $key = null,
        mixed $ifNull = null,
        bool $decodeStr = false,
        bool $xssClean = false,
        bool $stripTags = false,
        bool $htmlEntities = false,
        bool $addSlashes = false,
        bool $escapeDB = false,
        bool $trim = false,
        bool $formatDecimal = false,
        bool $asInteger = false,
        bool $asBoolean = false,
        bool $base64Encode = false,
        bool $base64Decode = false,
        bool $base64UrlEncode = false,
        bool $base64UrlDecode = false,
        bool $urlEncode = false,
        bool $urlDecode = false,
        bool $jsonEncode = false,
        bool $jsonDecode = false
    ): mixed {
        if (
            $source === null ||
            ($key !== null && (!is_array($source) || !array_key_exists($key, $source) || $source[$key] === null))
        ) {
            return $ifNull;
        }

        $value = ($key !== null) ? $source[$key] : $source;

        $applyFilters = function ($val) use (
            $decodeStr, $xssClean, $stripTags, $htmlEntities, $addSlashes, $escapeDB, $trim,
            $formatDecimal, $asInteger, $asBoolean,
            $base64Encode, $base64Decode, $base64UrlEncode, $base64UrlDecode,
            $urlEncode, $urlDecode,
            $jsonEncode, $jsonDecode
        ) {
            if ($decodeStr) {
                $val = Str::decodeText($val);
            }
            if ($xssClean) {
                $val = self::xssCleanRecursive($val);
            }
            if ($stripTags) {
                $val = strip_tags($val);
            }
            if ($htmlEntities) {
                $val = htmlentities($val);
            }
            if ($addSlashes) {
                $val = addslashes($val);
            }
            if ($escapeDB) {
                $val = SQL::escapeString($val);
            }
            if ($trim) {
                $val = trim($val);
            }

            if ($formatDecimal) {
                $val = Formatter::formatNumber($val);
                if ($val === "") $val = 0;
            } elseif ($asInteger) {
                $val = Str::onlyNumbers($val);
                if ($val === "") $val = 0;
            } elseif ($asBoolean) {
                $val = !Validator::isCompletelyEmpty($val);
            }

            if ($base64Encode) {
                $val = base64_encode($val);
            } elseif ($base64Decode) {
                $val = Parser::base64Decode($val);
            } elseif ($base64UrlEncode) {
                $val = Parser::base64UrlEncode($val);
            } elseif ($base64UrlDecode) {
                $val = Parser::base64UrlDecode($val);
            }

            if ($urlEncode) {
                $val = urlencode($val);
            } elseif ($urlDecode) {
                $val = urldecode($val);
            }

            if ($jsonEncode) {
                // json_encode()'s 2nd parameter is $flags, not json_decode()'s $assoc: the `true`
                // written here always meant flags = 1 = JSON_HEX_TAG. Spelled out, same output.
                $val = json_encode($val, JSON_HEX_TAG);
            } elseif ($jsonDecode) {
                $val = json_decode(Str::decodeText($val), true);
            }

            return $val;
        };

        $recurse = function (mixed $v) use (
            $ifNull,
            $decodeStr, $xssClean, $stripTags, $htmlEntities, $addSlashes, $escapeDB, $trim,
            $formatDecimal, $asInteger, $asBoolean,
            $base64Encode, $base64Decode, $base64UrlEncode, $base64UrlDecode,
            $urlEncode, $urlDecode,
            $jsonEncode, $jsonDecode
        ): mixed {
            return self::filterValue(
                $v, null, $ifNull,
                $decodeStr, $xssClean, $stripTags, $htmlEntities, $addSlashes, $escapeDB, $trim,
                $formatDecimal, $asInteger, $asBoolean,
                $base64Encode, $base64Decode, $base64UrlEncode, $base64UrlDecode,
                $urlEncode, $urlDecode,
                $jsonEncode, $jsonDecode
            );
        };

        if (is_array($value)) {
            // Keys are not walked, matching xssCleanRecursive.
            foreach ($value as $k => $v) {
                $value[$k] = $recurse($v);
            }
        } elseif (is_object($value)) {
            // Route every write through the SAME walk xssCleanRecursive uses, so the two cannot
            // drift apart and offer different contracts for the same object. That walk is narrow
            // on purpose and REFUSES what it cannot address correctly — see walkObjectInPlace().
            self::walkObjectInPlace($value, $recurse);
        } else {
            $value = $applyFilters($value);
        }

        return $value;
    }

    /**
     * Lowest Argon2id memory_cost accepted, in KiB: 7168 (7 MiB), the least memory of the OWASP
     * Password Storage Cheat Sheet's Argon2id profiles (with time_cost 5).
     */
    private const ARGON2_MIN_MEMORY_KIB = 7168;

    /**
     * Hashes a password with Argon2id, for storage.
     *
     * Rejects an empty password LOUDLY. It previously returned "" — which is not a hash — for any
     * empty()-y password, so a caller following the "@return string Encrypted password" contract
     * persisted "" into the password column and permanently locked the account out (verifyPassword
     * against "" is always false). That also swallowed the literal password "0", which empty()
     * reports as empty. Both are now impossible: this either returns a real hash or throws.
     *
     * The returned hash is self-describing (algorithm, cost and salt are embedded), so no salt or
     * algorithm needs to be stored alongside it. Store it as-is; it is never "" and never null.
     *
     * COSTS. Without $options, PHP's defaults apply (today memory_cost 65536 KiB = 64 MiB,
     * time_cost 4, threads 1) — exactly what this method always did. To raise or tune them, pass
     * the same $options here and to passwordNeedsRehash(), which then tells which stored hashes to
     * upgrade at the next login. memory_cost is in KiB, not MiB: 65536 is 64 MiB, and 64 would be
     * 64 KiB — far too weak.
     *
     * OWASP's Password Storage Cheat Sheet gives five Argon2id profiles of equal strength, all with
     * threads 1: memory_cost 47104 (46 MiB) with time_cost 1, 19456 (19 MiB) with 2, 12288 (12 MiB)
     * with 3, 9216 (9 MiB) with 4, and 7168 (7 MiB) with 5. A memory_cost below 7168 KiB, the
     * lowest of them, is REFUSED: it is almost always MiB written where KiB is meant
     * (memory_cost 64 for 64 MiB). Above that floor, pair less memory with more passes as the
     * profiles do; only Argon2's own limits are checked for time_cost and threads.
     *
     * BEHAVIOR CHANGE: the second parameter is new. A second argument used to be silently ignored
     * (PHP drops extra arguments to a userland function), so a password_hash()-style call such as
     * encryptPassword($pw, PASSWORD_DEFAULT) hashed with PHP's defaults; now the second argument
     * must be an options array, and anything else is a \TypeError. Drop the argument (or pass [])
     * for the former behavior.
     *
     * @param string|null $password Password to hash. Must be a non-empty string. NULL and "" are
     *                              rejected; "0" is a perfectly valid password and IS hashed.
     * @param array{memory_cost?: int, time_cost?: int, threads?: int} $options Argon2id costs; a
     *        missing key keeps PHP's default. memory_cost in KiB, at least 7168 (and at least
     *        8 x threads) and at most 2^32 - 1; time_cost 1..2^32 - 1; threads 1..16777215 (a build
     *        whose Argon2 comes from libsodium accepts only 1). [] = PHP's defaults.
     *
     * @throws \Exception When $password is null or "". An empty password is a validation failure
     *                    the caller must handle — it is never silently turned into a stored value.
     *                    Also when this PHP build has no Argon2 support.
     * @throws \InvalidArgumentException For an unknown option, a value that is not an int, or one
     *                                   out of range — memory_cost below 7168 KiB included, and
     *                                   what this PHP build's Argon2 refuses (its \ValueError is
     *                                   converted, never leaked).
     * @return string Argon2id hash, always non-empty
     */
    public static function encryptPassword(#[\SensitiveParameter] ?string $password, array $options = []): string {
        // Strict test, matching this file's null/"" idiom elsewhere: empty() would also swallow the
        // legitimate password "0".
        if ($password === null || $password === "") {
            throw new \Exception("Cannot hash an empty password.");
        }

        // PASSWORD_ARGON2ID only exists on builds with Argon2; referencing it elsewhere is an \Error.
        if (!defined('PASSWORD_ARGON2ID')) {
            throw new \Exception("Argon2id is not available in this PHP build.");
        }

        if ($options === []) {
            return password_hash($password, PASSWORD_ARGON2ID);
        }

        $options = self::argon2Options($options, __FUNCTION__);
        try {
            return password_hash($password, PASSWORD_ARGON2ID, $options);
        } catch (\ValueError $e) {
            throw new \InvalidArgumentException("encryptPassword(): this PHP build refuses these Argon2id costs: " . $e->getMessage(), 0, $e);
        }
    }

    /**
     * Whether a stored password hash should be replaced: TRUE when it is not Argon2id (a legacy
     * bcrypt or Argon2i hash, or anything that is not a hash at all), or when its costs differ from
     * $options — from PHP's defaults when $options is [] (the costs encryptPassword() uses then).
     *
     * Call it after a SUCCESSFUL verifyPassword(), when the plain password is at hand, and store a
     * fresh encryptPassword($password, $options) when it says so:
     *
     * ```php
     * if (Security::verifyPassword($password, $row['hash'])) {
     *     if (Security::passwordNeedsRehash($row['hash'], $costs)) {
     *         $db->execute('UPDATE users SET hash = ? WHERE id = ?', [Security::encryptPassword($password, $costs), $row['id']]);
     *     }
     *     // ... log in
     * }
     * ```
     *
     * Lowered costs count as a difference too: the hash is rewritten to match $options either way.
     *
     * @param string $hash The stored hash
     * @param array{memory_cost?: int, time_cost?: int, threads?: int} $options As for encryptPassword()
     *
     * @throws \Exception When this PHP build has no Argon2 support
     * @throws \InvalidArgumentException For invalid $options, as encryptPassword() (memory_cost
     *                                   below 7168 KiB included)
     * @return bool
     */
    public static function passwordNeedsRehash(#[\SensitiveParameter] string $hash, array $options = []): bool {
        if (!defined('PASSWORD_ARGON2ID')) {
            throw new \Exception("Argon2id is not available in this PHP build.");
        }

        return password_needs_rehash($hash, PASSWORD_ARGON2ID, ($options === [] ? [] : self::argon2Options($options, __FUNCTION__)));
    }

    /**
     * Validates Argon2id cost options before PHP sees them: password_hash() would raise a
     * \ValueError for a bad value and silently ignore an unknown key (a typo such as "memory" would
     * hash with the default cost), and password_needs_rehash() checks nothing at all. On top of
     * Argon2's own limits, memory_cost must be at least ARGON2_MIN_MEMORY_KIB.
     *
     * @param array $options memory_cost / time_cost / threads
     * @param string $method Calling method, for the message
     *
     * @throws \InvalidArgumentException
     * @return array<string, int> The options, unchanged
     */
    private static function argon2Options(array $options, string $method): array {
        $unknown = array_diff(array_map('strval', array_keys($options)), ['memory_cost', 'time_cost', 'threads']);
        if ($unknown !== []) {
            throw new \InvalidArgumentException(
                "{$method}(): unknown option(s) " . json_encode(array_values($unknown)) . "; the Argon2id options are memory_cost, time_cost and threads."
            );
        }
        foreach ($options as $name => $value) {
            if (!is_int($value)) {
                throw new \InvalidArgumentException("{$method}(): option '{$name}' must be an int; " . get_debug_type($value) . " given.");
            }
        }

        $threads = $options['threads'] ?? PASSWORD_ARGON2_DEFAULT_THREADS;
        $time = $options['time_cost'] ?? PASSWORD_ARGON2_DEFAULT_TIME_COST;
        $memory = $options['memory_cost'] ?? PASSWORD_ARGON2_DEFAULT_MEMORY_COST;
        if ($threads < 1 || $threads > 0xFFFFFF) {
            throw new \InvalidArgumentException("{$method}(): threads must be between 1 and 16777215; {$threads} given.");
        }
        if ($time < 1 || $time > 0xFFFFFFFF) {
            throw new \InvalidArgumentException("{$method}(): time_cost must be between 1 and 4294967295; {$time} given.");
        }
        if ($memory < self::ARGON2_MIN_MEMORY_KIB) {
            throw new \InvalidArgumentException(
                "{$method}(): memory_cost is in KiB and must be at least " . self::ARGON2_MIN_MEMORY_KIB
                . " (7 MiB, the lowest OWASP Argon2id profile); {$memory} given. 64 MiB is 65536."
            );
        }
        if ($memory < 8 * $threads || $memory > 0xFFFFFFFF) {
            throw new \InvalidArgumentException(
                "{$method}(): memory_cost (KiB) must be at least 8 x threads (" . (8 * $threads) . ") and at most 4294967295; {$memory} given."
            );
        }

        return $options;
    }

    /**
     * Verifies a password against a hash produced by encryptPassword, in constant time.
     *
     * @param string $password Password to be verified. NOT nullable: passing null raises a
     *                         \TypeError. Null-coalesce at the call site (`$input ?? ''`) rather
     *                         than forwarding a missing form field straight in — a null password is
     *                         a caller bug, not a failed login.
     * @param string $hash Hash produced by encryptPassword. REQUIRED and NOT nullable: a NULL
     *                     column (SSO-only, invited, or not-yet-activated user) raises a
     *                     \TypeError, so check for it before calling. A non-hash value such as ""
     *                     simply returns false.
     *
     * @throws \TypeError When $password or $hash is null. NOTE: \TypeError is an \Error, NOT an
     *                    \Exception — `catch (\Exception $e)` will NOT stop it.
     * @return bool True only if $password matches $hash. False for a wrong password AND for any
     *              malformed/empty $hash — a false is never proof the hash was valid.
     */
    public static function verifyPassword(#[\SensitiveParameter] string $password, #[\SensitiveParameter] string $hash): bool {
        return password_verify($password, $hash);
    }

    // =============================================================================================
    // Subkeys
    // =============================================================================================

    /**
     * Prefix of the HKDF info of every deriveSubkey() key, and of nothing else: deriveSubkey() is
     * the only place it is used. No internal derivation of this class (key-id, search-hash,
     * db-cell, local, derived-key, file-v3|…, signed-token|…, csrf-token|…) has an info that starts
     * with it, so no $purpose can ever reproduce an internal key. tests/SecuritySignedTokenTest.php
     * reads every derivation of this file to check both.
     */
    private const SUBKEY_INFO_PREFIX = 'subkey|';

    /** Longest deriveSubkey() purpose, in bytes. */
    private const SUBKEY_MAX_PURPOSE_BYTES = 128;

    /**
     * A key of its own for another component or service, derived from the master key, so that the
     * master key itself is never handed out: a webhook signer, a cache that encrypts its entries,
     * a service that authenticates its own messages. Whoever holds a subkey learns nothing about
     * the master key, any other subkey or any internal key. (A service that verifies signToken()
     * tokens is given signedTokenKeys(), not a subkey.)
     *
     * DERIVATION (stable): HKDF-SHA256 (RFC 5869) with IKM = the master key, an empty salt and
     * info = "subkey|{length}|{purpose}", e.g. "subkey|32|edge-worker", output $length bytes.
     * The length is part of the info, so a 16-byte and a 32-byte subkey of one purpose are
     * unrelated (plain HKDF would make the first a prefix of the second).
     *
     * DOMAIN SEPARATION: no derivation this class does internally (key ids, DB cells, local
     * values, file keys, blind indexes, form tokens, cross-platform passphrases, the keys of
     * signToken() and of CSRF tokens) has an info that starts with "subkey|", so no $purpose — any
     * text at all — can reproduce an internal key. A subkey is never the key of signToken(): to let
     * another service verify signed tokens, hand it signedTokenKeys() instead.
     *
     * KEY ROTATION: the subkey comes from the CURRENT key of a Keyring. For the subkey under a
     * previous key, pass that key: `Security::deriveSubkey($keys->get($oldId), $purpose)`.
     *
     * @param string|Keyring $key Master key (>= 32 bytes) or keyring (its current key)
     * @param string $purpose What the subkey is for: not empty, at most 128 bytes, no NUL byte. Used
     *                        as raw bytes; keep it ASCII if another language must derive it too.
     * @param int $length Subkey length in bytes, 16..64
     *
     * @throws \InvalidArgumentException For a key shorter than 32 bytes, an invalid $purpose or $length
     * @return string Raw bytes (base64- or hex-encode them to hand them over)
     */
    public static function deriveSubkey(#[\SensitiveParameter] string|Keyring $key, string $purpose, int $length = 32): string {
        $keyring = self::keyring($key);
        if ($purpose === '' || strlen($purpose) > self::SUBKEY_MAX_PURPOSE_BYTES || str_contains($purpose, "\0")) {
            throw new \InvalidArgumentException(
                "deriveSubkey(): \$purpose must be 1 to " . self::SUBKEY_MAX_PURPOSE_BYTES . " bytes with no NUL byte."
            );
        }
        if ($length < 16 || $length > 64) {
            throw new \InvalidArgumentException("deriveSubkey(): \$length must be between 16 and 64 bytes; {$length} given.");
        }

        // The only use of SUBKEY_INFO_PREFIX: no internal key may be derived through this method.
        return hash_hkdf('sha256', $keyring->currentKey(), $length, self::SUBKEY_INFO_PREFIX . $length . '|' . $purpose, '');
    }

    /**
     * RFC 4648 section 5 base64url, without padding.
     */
    private static function base64UrlNoPad(#[\SensitiveParameter] string $bytes): string {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }

    /**
     * Refuses an invalid purpose for signToken()/verifyToken(): the rules of generateFormToken()'s
     * purpose (not empty, at most 64 bytes, no NUL byte).
     *
     * @throws \InvalidArgumentException
     */
    private static function assertTokenPurpose(string $purpose, string $method): void {
        if ($purpose === '' || strlen($purpose) > self::MAX_SALT_BYTES || str_contains($purpose, "\0")) {
            throw new \InvalidArgumentException("{$method}(): \$purpose must be 1 to " . self::MAX_SALT_BYTES . " bytes with no NUL byte.");
        }
    }

    // =============================================================================================
    // Opaque tokens
    // =============================================================================================

    /** Base62 digits in ASCII order, so equal-length base62 strings compare like the numbers. */
    private const BASE62_ALPHABET = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';

    /** Random bytes of a generateToken() token: 16 (128 bits) to 64. */
    private const TOKEN_MIN_BYTES = 16;
    private const TOKEN_MAX_BYTES = 64;

    /** Longest generateToken() prefix. */
    private const TOKEN_MAX_PREFIX = 32;

    /** Base62 characters of the CRC32 checksum: 62^6 > 2^32. */
    private const TOKEN_CHECKSUM_CHARS = 6;

    /**
     * Largest base62 random part per byte count (cached; its length is the random part's length).
     *
     * @var array<int, string>
     */
    private static array $tokenMaxRandom = [];

    /**
     * A random opaque token — an API key, a personal access token, a password-reset or e-mail
     * confirmation link token — in the style of GitHub's token format, so that secret scanners can
     * recognize it and a typo can be refused before any database lookup:
     *
     *     {prefix}{random}{checksum}
     *
     * - random: $bytes bytes from the CSPRNG as a base62 number (digits 0-9 A-Z a-z, in that
     *   order), left-padded with '0' to a FIXED length for a given $bytes: 43 characters for 32
     *   bytes, 22 for 16, 86 for 64. All $bytes x 8 bits are random.
     * - checksum: CRC-32 (IEEE, as PHP's crc32() and zlib) of "{prefix}{random}", as 6 base62
     *   characters, left-padded with '0'.
     *
     * The checksum is a TYPO AND GARBAGE FILTER, NOT A SECURITY CONTROL: anyone can compute it, so
     * it proves nothing about who made the token. It lets isWellFormedToken() refuse a mistyped or
     * random string without touching the database, and lets a scanner tell a real token from noise.
     *
     * STORAGE: never store the token itself. Store its keyed hash, one salt per kind of token:
     *
     * ```php
     * $token = Security::generateToken('pat_');                         // shown to the user once
     * $hash  = Security::generateSearchHash($token, $keys, 'api-token'); // stored, UNIQUE column
     * // on each request:
     * if (!Security::isWellFormedToken($given, 'pat_')) { ... 401 }
     * $row = $db->fetch('SELECT ... WHERE token_hash IN (...)', Security::generateSearchHashes($given, $keys, 'api-token'));
     * ```
     *
     * generateSearchHash() is an HMAC under a subkey of your master key: a leaked database does not
     * give the tokens, and cannot be brute-forced without the key. During a key rotation look up
     * with generateSearchHashes() (one hash per key of the keyring), and re-hash a row under the
     * current key when it is found under an old one.
     *
     * @param string $prefix Identifies the kind of token (e.g. "pat_", "app_live_"): 0 to 32
     *                       characters of [A-Za-z0-9_]. End it with "_" for readability.
     * @param int $bytes Random bytes, 16 (128 bits) to 64
     *
     * @throws \InvalidArgumentException For an invalid $prefix or $bytes
     * @throws \Exception When no cryptographically strong RNG is available
     * @return string
     */
    public static function generateToken(string $prefix = '', int $bytes = 32): string {
        $length = strlen(self::tokenMaxRandom($prefix, $bytes, __FUNCTION__));
        $random = str_pad(self::base62Encode(self::secureRandomBytes($bytes)), $length, '0', STR_PAD_LEFT);

        return $prefix . $random . self::tokenChecksum($prefix . $random);
    }

    /**
     * Whether $token has the exact shape generateToken($prefix, $bytes) gives — prefix, alphabet,
     * length, a random part within range and a matching checksum — so that garbage and typos are
     * refused before a database lookup. TRUE does NOT mean the token exists or is valid: only the
     * lookup of its hash says that (see generateToken()). Never throws for what a client sends.
     *
     * @param mixed $token What the client sent
     * @param string $prefix The prefix it was generated with
     * @param int $bytes The byte count it was generated with (default 32, as generateToken())
     *
     * @throws \InvalidArgumentException For an invalid $prefix or $bytes (the caller's mistake)
     * @return bool
     */
    public static function isWellFormedToken(#[\SensitiveParameter] mixed $token, string $prefix = '', int $bytes = 32): bool {
        $max = self::tokenMaxRandom($prefix, $bytes, __FUNCTION__);
        $length = strlen($max);

        if (!is_string($token) || strlen($token) !== strlen($prefix) + $length + self::TOKEN_CHECKSUM_CHARS
            || !str_starts_with($token, $prefix)) {
            return false;
        }
        $body = substr($token, strlen($prefix));
        if (strspn($body, self::BASE62_ALPHABET) !== strlen($body)) {
            return false;
        }
        $random = substr($body, 0, $length);

        // Equal-length base62 strings compare like their numbers (the alphabet is in ASCII order).
        return strcmp($random, $max) <= 0
            && hash_equals(self::tokenChecksum($prefix . $random), substr($body, $length));
    }

    /**
     * Validates a token prefix and byte count, and returns the largest random part for $bytes
     * (the base62 of $bytes 0xFF bytes), whose length is the random part's length.
     *
     * @throws \InvalidArgumentException
     */
    private static function tokenMaxRandom(string $prefix, int $bytes, string $method): string {
        if (preg_match('/\A[A-Za-z0-9_]{0,' . self::TOKEN_MAX_PREFIX . '}\z/', $prefix) !== 1) {
            throw new \InvalidArgumentException("{$method}(): \$prefix must be 0 to " . self::TOKEN_MAX_PREFIX . " characters of [A-Za-z0-9_].");
        }
        if ($bytes < self::TOKEN_MIN_BYTES || $bytes > self::TOKEN_MAX_BYTES) {
            throw new \InvalidArgumentException(
                "{$method}(): \$bytes must be between " . self::TOKEN_MIN_BYTES . " and " . self::TOKEN_MAX_BYTES . "; {$bytes} given."
            );
        }

        return self::$tokenMaxRandom[$bytes] ??= self::base62Encode(str_repeat("\xFF", $bytes));
    }

    /** The 6-character base62 CRC-32 of $text. */
    private static function tokenChecksum(#[\SensitiveParameter] string $text): string {
        $crc = crc32($text);
        $out = '';
        for ($i = 0; $i < self::TOKEN_CHECKSUM_CHARS; $i++) {
            $out = self::BASE62_ALPHABET[$crc % 62] . $out;
            $crc = intdiv($crc, 62);
        }

        return $out;
    }

    /**
     * Bytes as a base62 number (big-endian), without leading zeros ("0" for all-zero bytes).
     */
    private static function base62Encode(#[\SensitiveParameter] string $bytes): string {
        $digits = array_values(unpack('C*', $bytes));
        $out = '';
        while ($digits !== []) {
            $remainder = 0;
            $quotient = [];
            foreach ($digits as $digit) {
                $accumulator = $remainder * 256 + $digit;
                $q = intdiv($accumulator, 62);
                $remainder = $accumulator % 62;
                if ($quotient !== [] || $q !== 0) {
                    $quotient[] = $q;
                }
            }
            $out .= self::BASE62_ALPHABET[$remainder];
            $digits = $quotient;
        }

        return ($out === '' ? '0' : strrev($out));
    }

    // =============================================================================================
    // Short codes
    // =============================================================================================

    /** Crockford's base32 alphabet: no I, L, O or U, so no letter is mistaken for a digit. */
    private const CROCKFORD_ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';

    /** Longest input normalizeCode() looks at, in bytes; anything longer gives "". */
    private const CODE_MAX_INPUT_BYTES = 256;

    /**
     * A random numeric code — e-mail or SMS verification, a sign-in confirmation — uniform over
     * 0 .. 10^$digits - 1 (random_int(), no modulo bias) and zero-padded: "004217" is as likely as
     * "999999".
     *
     * Such a code is LOW-ENTROPY (6 digits = 1,000,000 values): store it keyed,
     * `Security::generateSearchHash(Security::normalizeCode($code), $keys, 'email-code')`, never as
     * plain SHA-256 — a plain hash of a 6-digit code is reversed from a leaked database in
     * milliseconds by hashing all million values. Also give it a short expiry, a small number of
     * attempts (RateLimiter) and use it once.
     *
     * @param int $digits 4 to 10
     *
     * @throws \InvalidArgumentException For $digits outside 4..10
     * @throws \Exception When no cryptographically strong RNG is available
     * @return string Exactly $digits ASCII digits
     */
    public static function generateNumericCode(int $digits = 6): string {
        if ($digits < 4 || $digits > 10) {
            throw new \InvalidArgumentException("generateNumericCode(): \$digits must be between 4 and 10; {$digits} given.");
        }

        return str_pad((string) random_int(0, 10 ** $digits - 1), $digits, '0', STR_PAD_LEFT);
    }

    /**
     * A batch of one-time recovery codes (2FA backup codes), shown to the user once: characters
     * drawn uniformly from Crockford's base32 alphabet 0123456789ABCDEFGHJKMNPQRSTVWXYZ (5 bits
     * each; no I, L, O or U), in groups joined by "-" — "7KQ2-MZ9F" by default (40 bits). The codes
     * of one batch are all different.
     *
     * Store each one keyed, as for generateNumericCode():
     * `Security::generateSearchHash(Security::normalizeCode($code), $keys, 'recovery-code')`, and
     * delete it once used. normalizeCode() makes "7kq2 mz9f" and "7KQ2-MZ9F" the same code.
     *
     * @param int $count Codes in the batch, 1 to 100
     * @param int $length Characters per code, without the hyphens: 8 (40 bits) to 32
     * @param int $groupSize Characters per group; 0, or $length or more, for no hyphen
     *
     * @throws \InvalidArgumentException For a bound outside its range
     * @throws \Exception When no cryptographically strong RNG is available
     * @return string[] A list of $count distinct codes
     */
    public static function generateRecoveryCodes(int $count = 10, int $length = 8, int $groupSize = 4): array {
        if ($count < 1 || $count > 100) {
            throw new \InvalidArgumentException("generateRecoveryCodes(): \$count must be between 1 and 100; {$count} given.");
        }
        if ($length < 8 || $length > 32) {
            throw new \InvalidArgumentException("generateRecoveryCodes(): \$length must be between 8 and 32; {$length} given.");
        }
        if ($groupSize < 0) {
            throw new \InvalidArgumentException("generateRecoveryCodes(): \$groupSize must be 0 (no grouping) or more; {$groupSize} given.");
        }

        $codes = [];
        while (count($codes) < $count) {
            $code = '';
            for ($i = 0; $i < $length; $i++) {
                $code .= self::CROCKFORD_ALPHABET[random_int(0, 31)];
            }
            if ($groupSize > 0 && $groupSize < $length) {
                $code = implode('-', str_split($code, $groupSize));
            }
            $codes[$code] = true;
        }

        return array_map('strval', array_keys($codes));
    }

    /**
     * What to apply to a code the user typed before hashing and comparing it: removes whitespace
     * (ASCII whitespace and the no-break space) and hyphens (ASCII and the Unicode hyphens, dashes
     * and minus sign a copy-paste brings in), uppercases ASCII letters, and maps Crockford's
     * confusables O to 0, I and L to 1. So " 7kq2-mz9f\n" gives "7KQ2MZ9F" and "123 456" gives
     * "123456" — a numeric code passes through unchanged.
     *
     * Apply it on both sides: hash `normalizeCode($code)` when storing a generated code too.
     * Never throws. GARBAGE GIVES "": a non-string, anything longer than 256 bytes, and anything
     * left with a character other than 0-9 and A-Z after the steps above — punctuation, markup, a
     * NUL byte, a non-ASCII letter or digit, invalid UTF-8. "" matches no stored code
     * (generateSearchHash("") is ""): refuse an empty normalized code before looking it up.
     *
     * @param mixed $input What the user typed
     *
     * @return string The normalized code (only 0-9 and A-Z), or ""
     */
    public static function normalizeCode(#[\SensitiveParameter] mixed $input): string {
        if (!is_string($input) || strlen($input) > self::CODE_MAX_INPUT_BYTES) {
            return '';
        }

        $code = str_replace(
            [' ', "\t", "\n", "\r", "\v", "\f", "\u{00A0}", '-', "\u{2010}", "\u{2011}", "\u{2012}", "\u{2013}", "\u{2014}", "\u{2015}", "\u{2212}"],
            '',
            $input
        );

        // strtoupper() is ASCII-only since PHP 8.2 (no locale), which is what is wanted here.
        $code = strtr(strtoupper($code), 'OIL', '011');

        return (strspn($code, '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ') === strlen($code) ? $code : '');
    }

    // =============================================================================================
    // TOTP (RFC 6238)
    // =============================================================================================

    /** TOTP secrets: RFC 4226 requires at least 128 bits; 64 bytes is RFC 6238's SHA-512 seed. */
    private const TOTP_MIN_SECRET_BYTES = 16;
    private const TOTP_MAX_SECRET_BYTES = 64;

    /** Widest verifyTotp() window, in steps on each side. */
    private const TOTP_MAX_WINDOW = 10;

    /**
     * Latest $now verifyTotp() accepts: 999999999999 (12 digits, the year 33658), as webhook
     * timestamps. It keeps the time step plus the window far from PHP_INT_MAX, where the step
     * arithmetic would turn into floats.
     */
    private const TOTP_MAX_NOW = 999999999999;

    /**
     * A new TOTP secret: $bytes from the CSPRNG in RFC 4648 base32 without padding, as
     * authenticator apps take it (20 bytes = 32 characters). Store it ENCRYPTED
     * (encryptDataDB with its own dbContext), never in clear: it is a shared secret, and whoever
     * reads it can make every future code.
     *
     * @param int $bytes 16 (RFC 4226's minimum, 128 bits) to 64; RFC 4226 recommends 20 (160 bits)
     *
     * @throws \InvalidArgumentException For $bytes outside 16..64
     * @throws \Exception When no cryptographically strong RNG is available
     * @return string Base32, uppercase, unpadded
     */
    public static function generateTotpSecret(int $bytes = 20): string {
        if ($bytes < self::TOTP_MIN_SECRET_BYTES || $bytes > self::TOTP_MAX_SECRET_BYTES) {
            throw new \InvalidArgumentException(
                "generateTotpSecret(): \$bytes must be between " . self::TOTP_MIN_SECRET_BYTES . " and " . self::TOTP_MAX_SECRET_BYTES . "; {$bytes} given."
            );
        }

        return Parser::base32Encode(self::secureRandomBytes($bytes));
    }

    /**
     * The otpauth:// Key URI an authenticator app reads (usually from a QR code):
     *
     *     otpauth://totp/{issuer}:{account}?secret={secret}&issuer={issuer}[&algorithm=…][&digits=…][&period=…]
     *
     * The label parts and the issuer parameter are percent-encoded per RFC 3986 (rawurlencode: a
     * space is %20, never "+"), the colon between issuer and account is literal, the secret is
     * written in canonical uppercase unpadded base32, and algorithm (SHA256/SHA512), digits and
     * period appear only when they are not the defaults (SHA1, 6, 30) — many apps ignore them, so
     * prefer the defaults for codes people type.
     *
     * The URI holds the secret: render the QR code on the server or in the page, never through a
     * third-party QR service, and do not log it.
     *
     * @param string $secret Base32 secret (generateTotpSecret())
     * @param string $account The user's account name, e.g. an e-mail address
     * @param string $issuer Who the account is with, e.g. the site's name
     * @param array{algorithm?: string, digits?: int, period?: int} $options As for totpCode()
     *
     * @throws \InvalidArgumentException For an invalid secret or option, or an $account/$issuer
     *                                   that is empty, contains ":" (the label separator), a
     *                                   control character or invalid UTF-8
     * @return string
     */
    public static function totpUri(#[\SensitiveParameter] string $secret, string $account, string $issuer, array $options = []): string {
        $key = self::totpKey($secret, __FUNCTION__);
        [$algorithm, $digits, $period] = self::totpOptions($options, __FUNCTION__);
        foreach (['$account' => $account, '$issuer' => $issuer] as $name => $value) {
            if ($value === '' || str_contains($value, ':') || !mb_check_encoding($value, 'UTF-8') || preg_match('/[\x00-\x1F\x7F]/', $value) === 1) {
                throw new \InvalidArgumentException("totpUri(): {$name} must be non-empty valid UTF-8 with no ':' and no control character.");
            }
        }

        $uri = 'otpauth://totp/' . rawurlencode($issuer) . ':' . rawurlencode($account)
            . '?secret=' . Parser::base32Encode($key) . '&issuer=' . rawurlencode($issuer);
        if ($algorithm !== 'sha1') {
            $uri .= '&algorithm=' . strtoupper($algorithm);
        }
        if ($digits !== 6) {
            $uri .= '&digits=' . $digits;
        }
        if ($period !== 30) {
            $uri .= '&period=' . $period;
        }

        return $uri;
    }

    /**
     * The TOTP code (RFC 6238) of $secret at time $now: HOTP (RFC 4226) of the time step
     * floor($now / period), T0 = 0.
     *
     * Options:
     * - algorithm: "sha1" (default), "sha256" or "sha512" (case-insensitive);
     * - digits: 6 (default) to 8;
     * - period: the time step in seconds, 30 (default); 1 to 3600.
     *
     * @param string $secret Base32 secret (case-insensitive, padding optional), 16 to 64 bytes decoded
     * @param int|null $now Unix time (>= 0); NULL is now
     * @param array{algorithm?: string, digits?: int, period?: int} $options
     *
     * @throws \InvalidArgumentException For an invalid secret, option or $now
     * @return string Exactly `digits` ASCII digits
     */
    public static function totpCode(#[\SensitiveParameter] string $secret, ?int $now = null, array $options = []): string {
        $key = self::totpKey($secret, __FUNCTION__);
        [$algorithm, $digits, $period] = self::totpOptions($options, __FUNCTION__);
        $now ??= time();
        if ($now < 0) {
            throw new \InvalidArgumentException("totpCode(): \$now must be 0 or more; {$now} given.");
        }

        // A division only: any $now >= 0 is safe here. verifyTotp() adds the window, hence its bound.
        return self::hotp($key, intdiv($now, $period), $digits, $algorithm);
    }

    /**
     * Checks a TOTP code the user typed and returns the TIME STEP it matched, or FALSE.
     *
     * The codes of the current step and of $window steps before and after it are accepted (clock
     * drift, the seconds the user took). Each one is compared in constant time, all of them always.
     *
     * REPLAY: a code stays valid for its whole step (and the window), so an observed code could be
     * sent again. Store the returned step with the user and pass it back as $lastUsedStep: any step
     * <= $lastUsedStep is refused, so each code works once and an older one never works again.
     *
     * ```php
     * $step = Security::verifyTotp($input, $secret, 1, $user['totp_last_step']);
     * if ($step === false) { ... refuse, count the attempt (RateLimiter) }
     * $db->execute('UPDATE users SET totp_last_step = ? WHERE id = ? AND (totp_last_step IS NULL OR totp_last_step < ?)', [$step, $user['id'], $step]);
     * // 0 rows affected: a concurrent request used this code first — refuse
     * ```
     *
     * Rate-limit attempts: a 6-digit code is 1 in a million per try, times the 3 steps of the
     * default window.
     *
     * @param mixed $code What the user sent. A string of exactly `digits` ASCII digits, spaces and
     *                    other ASCII whitespace ignored ("123 456"); an int is accepted as the
     *                    number it is (a JSON number has lost its leading zeros: 12345 is "012345").
     *                    Anything else — another type, other characters, the wrong length — is FALSE.
     * @param string $secret Base32 secret, as for totpCode()
     * @param int $window Steps accepted on each side of the current one, 0 to 10. RFC 6238 advises
     *                    at most one step of network delay: the default 1 accepts 3 codes.
     * @param int|null $lastUsedStep The step returned by the last successful verification, or NULL
     * @param int|null $now Unix time, 0 to 999999999999 (the year 33658); NULL is now
     * @param array{algorithm?: string, digits?: int, period?: int} $options As for totpCode()
     *
     * @throws \InvalidArgumentException For the caller's mistakes only: an invalid secret, option,
     *                                   $window or $now (outside 0..999999999999). Never for the code.
     * @return int|false The matched time step (> $lastUsedStep), or FALSE
     */
    public static function verifyTotp(#[\SensitiveParameter] mixed $code, #[\SensitiveParameter] string $secret, int $window = 1, ?int $lastUsedStep = null, ?int $now = null, array $options = []): int|false {
        $key = self::totpKey($secret, __FUNCTION__);
        [$algorithm, $digits, $period] = self::totpOptions($options, __FUNCTION__);
        if ($window < 0 || $window > self::TOTP_MAX_WINDOW) {
            throw new \InvalidArgumentException("verifyTotp(): \$window must be between 0 and " . self::TOTP_MAX_WINDOW . "; {$window} given.");
        }
        $now ??= time();
        if ($now < 0 || $now > self::TOTP_MAX_NOW) {
            throw new \InvalidArgumentException("verifyTotp(): \$now must be between 0 and " . self::TOTP_MAX_NOW . "; {$now} given.");
        }

        if (is_int($code)) {
            if ($code < 0 || $code >= 10 ** $digits) {
                return false;
            }
            $code = str_pad((string) $code, $digits, '0', STR_PAD_LEFT);
        } elseif (is_string($code) && strlen($code) <= 64) {
            $code = str_replace([' ', "\t", "\n", "\r", "\v", "\f"], '', $code);
        } else {
            return false;
        }
        if (strlen($code) !== $digits || strspn($code, '0123456789') !== $digits) {
            return false;
        }

        $current = intdiv($now, $period);
        $matched = false;
        for ($step = $current - $window; $step <= $current + $window; $step++) {
            if ($step < 0) {
                continue;
            }
            // Every candidate is computed and compared: no early exit.
            if (hash_equals(self::hotp($key, $step, $digits, $algorithm), $code)
                && ($lastUsedStep === null || $step > $lastUsedStep)) {
                $matched = $step;
            }
        }

        return $matched;
    }

    /**
     * Decodes and checks a TOTP secret.
     *
     * @throws \InvalidArgumentException
     */
    private static function totpKey(#[\SensitiveParameter] string $secret, string $method): string {
        try {
            $key = Parser::base32Decode($secret);
        } catch (\InvalidArgumentException $e) {
            throw new \InvalidArgumentException("{$method}(): the secret is not valid RFC 4648 base32.", 0, $e);
        }
        if (strlen($key) < self::TOTP_MIN_SECRET_BYTES || strlen($key) > self::TOTP_MAX_SECRET_BYTES) {
            throw new \InvalidArgumentException(
                "{$method}(): the secret must decode to " . self::TOTP_MIN_SECRET_BYTES . " to " . self::TOTP_MAX_SECRET_BYTES
                . " bytes (RFC 4226 requires at least 128 bits); " . strlen($key) . " given."
            );
        }

        return $key;
    }

    /**
     * Validates TOTP options.
     *
     * @throws \InvalidArgumentException
     * @return array{0: string, 1: int, 2: int} [algorithm (lowercase), digits, period]
     */
    private static function totpOptions(array $options, string $method): array {
        $unknown = array_diff(array_map('strval', array_keys($options)), ['algorithm', 'digits', 'period']);
        if ($unknown !== []) {
            throw new \InvalidArgumentException("{$method}(): unknown option(s) " . json_encode(array_values($unknown)) . "; the TOTP options are algorithm, digits and period.");
        }

        $algorithm = $options['algorithm'] ?? 'sha1';
        if (!is_string($algorithm) || !in_array(strtolower($algorithm), ['sha1', 'sha256', 'sha512'], true)) {
            throw new \InvalidArgumentException("{$method}(): algorithm must be 'sha1', 'sha256' or 'sha512'.");
        }
        $digits = $options['digits'] ?? 6;
        if (!is_int($digits) || $digits < 6 || $digits > 8) {
            throw new \InvalidArgumentException("{$method}(): digits must be an int between 6 and 8.");
        }
        $period = $options['period'] ?? 30;
        if (!is_int($period) || $period < 1 || $period > 3600) {
            throw new \InvalidArgumentException("{$method}(): period must be an int between 1 and 3600 seconds.");
        }

        return [strtolower($algorithm), $digits, $period];
    }

    /**
     * HOTP (RFC 4226 section 5.3): HMAC of the 8-byte big-endian counter, dynamic truncation, the
     * last $digits decimal digits.
     */
    private static function hotp(#[\SensitiveParameter] string $key, int $counter, int $digits, string $algorithm): string {
        $mac = hash_hmac($algorithm, pack('J', $counter), $key, true);
        $offset = ord($mac[strlen($mac) - 1]) & 0x0F;
        $binary = ((ord($mac[$offset]) & 0x7F) << 24)
            | (ord($mac[$offset + 1]) << 16)
            | (ord($mac[$offset + 2]) << 8)
            | ord($mac[$offset + 3]);

        return str_pad((string) ($binary % (10 ** $digits)), $digits, '0', STR_PAD_LEFT);
    }

    // =============================================================================================
    // Signed tokens and CSRF tokens
    // =============================================================================================

    /** Longest token verifyToken() looks at, in bytes; signToken() refuses to make a longer one. */
    private const SIGNED_TOKEN_MAX_BYTES = 4096;

    /** Number.MAX_SAFE_INTEGER: exp must stay exact for a JavaScript verifier. */
    private const JS_MAX_SAFE_INTEGER = 9007199254740991;

    /**
     * json_decode() depth for a token payload. Parser::canonicalJson() writes at most 512 nested
     * arrays/objects, and json_decode() counts one level more than there are containers ("[]"
     * needs depth 2): 513 reads back every payload signToken() can issue, and nothing deeper.
     */
    private const SIGNED_TOKEN_JSON_DEPTH = 513;

    /**
     * HKDF info prefix of the signToken()/verifyToken() key: "signed-token|{purpose}" (empty salt,
     * 32 bytes). Outside deriveSubkey()'s "subkey|" namespace, so no subkey is ever this key.
     */
    private const SIGNED_TOKEN_INFO = 'signed-token|';

    /**
     * HKDF info prefix of the CSRF key: "csrf-token|{sha256 hex of the session id}" (empty salt,
     * 32 bytes). Outside deriveSubkey()'s "subkey|" namespace; never handed out.
     */
    private const CSRF_TOKEN_INFO = 'csrf-token|';

    /** Lifetime written into every CSRF token (one week): the most verifyCsrfToken() accepts. */
    private const CSRF_TOKEN_LIFETIME = 604800;

    /**
     * A signed, expiring token carrying claims — stateless and verifiable by another service that
     * holds only the token key of $purpose (signedTokenKeys(); e.g. an edge worker in JavaScript),
     * never the master key:
     *
     *     v1.{kid}.{payload}.{sig}
     *
     * - kid: keyId() of the master key that signed (16 hex), so verifyToken() with a Keyring finds
     *   the key after a rotation;
     * - payload: base64url (RFC 4648 section 5, no padding) of Parser::canonicalJson() of the claims
     *   plus "iat" (issued at, = $now) and "exp" (expiry, = $now + $ttlSeconds), unix seconds;
     * - sig: base64url (no padding) of HMAC-SHA256 over the ASCII text "v1.{kid}.{payload}", keyed
     *   with the token key HKDF-SHA256(IKM = the master key, salt "", info
     *   "signed-token|{$purpose}", 32 bytes) — what signedTokenKeys() hands out. It is not a
     *   deriveSubkey() subkey, and no subkey ever equals it.
     *
     * SECURITY.md gives the verification recipe for JavaScript (WebCrypto) and a fixed test vector.
     *
     * The claims are SIGNED, NOT ENCRYPTED: anyone holding the token can read them. Put identifiers
     * in them, never secrets or personal data you would not show the holder. It is not a JWT (no
     * header, no algorithm choice to attack), and it cannot be revoked before exp: keep TTLs short
     * and keep server-side state for what must be revocable.
     *
     * @param array<string, mixed> $claims Claim name => value; values as Parser::canonicalJson()
     *                                     takes them (no floats, integers within ±(2^53 − 1)). Not
     *                                     "iat" nor "exp", which the library sets. [] is allowed.
     * @param string|Keyring $key Master key (>= 32 bytes) or keyring; the current key signs
     * @param string $purpose What the token is for ("session", "download", "invite"): a token made
     *                        for one purpose never verifies for another. Same rules as
     *                        generateFormToken()'s purpose: not empty, at most 64 bytes, no NUL.
     * @param int $ttlSeconds Lifetime, at least 1; exp must not pass 2^53 − 1
     * @param int|null $now Issue time, unix seconds (>= 0); NULL is now
     *
     * @throws \InvalidArgumentException For a short key, an invalid purpose, a TTL out of range, a
     *                                   negative $now, claims that are a non-empty list or carry
     *                                   iat/exp, claims canonicalJson() refuses, or a token that
     *                                   would be longer than 4096 bytes
     * @return string
     */
    public static function signToken(array $claims, #[\SensitiveParameter] string|Keyring $key, string $purpose, int $ttlSeconds, ?int $now = null): string {
        $keyring = self::keyring($key);
        self::assertTokenPurpose($purpose, __FUNCTION__);

        return self::signTokenWith(
            $claims,
            $keyring->currentId(),
            self::signedTokenKey($keyring->currentKey(), $purpose),
            $ttlSeconds,
            $now,
            __FUNCTION__
        );
    }

    /**
     * The claims of a token made by signToken() for $purpose, or NULL — never an exception — for
     * whatever a client can send: not a string, longer than 4096 bytes, malformed, a key id the
     * keyring does not hold, a wrong signature (forged, tampered, another purpose, another key),
     * issued in the future, or expired.
     *
     * The signature is checked (hash_equals on its canonical text) BEFORE the payload is decoded,
     * so a forged token never reaches the JSON parser. A token is valid while
     * iat - $leewaySeconds <= $now < exp + $leewaySeconds. Every token signToken() issues is read
     * back (its JSON nests at most 512 levels, as Parser::canonicalJson() writes it); an authentic
     * payload that is not such JSON, signed by a holder of the token key, is NULL too.
     *
     * @param mixed $token What the client sent
     * @param string|Keyring $key Master key or keyring: the key named by the token's kid verifies,
     *                            so tokens signed before a rotation verify while the old key is in
     *                            the keyring
     * @param string $purpose As given to signToken()
     * @param int|null $now Unix time (>= 0); NULL is now
     * @param int $leewaySeconds Clock skew tolerated on iat and exp between signer and verifier, >= 0
     *
     * @throws \InvalidArgumentException For the caller's mistakes only: a short key, an invalid
     *                                   purpose, a negative leeway or $now
     * @return array<string, mixed>|null The claims, "iat" and "exp" (ints) included
     */
    public static function verifyToken(#[\SensitiveParameter] mixed $token, #[\SensitiveParameter] string|Keyring $key, string $purpose, ?int $now = null, int $leewaySeconds = 0): ?array {
        $keyring = self::keyring($key);
        self::assertTokenPurpose($purpose, __FUNCTION__);
        if ($leewaySeconds < 0) {
            throw new \InvalidArgumentException("verifyToken(): \$leewaySeconds must be 0 or more; {$leewaySeconds} given.");
        }
        $now ??= time();
        if ($now < 0) {
            throw new \InvalidArgumentException("verifyToken(): \$now must be 0 or more; {$now} given.");
        }

        return self::verifyTokenWith(
            $token,
            $keyring,
            static fn (#[\SensitiveParameter] string $masterKey): string => self::signedTokenKey($masterKey, $purpose),
            $now,
            $leewaySeconds
        );
    }

    /**
     * The keys another service needs to verify signToken() tokens of $purpose without the master
     * key — an edge worker, another backend — one per key of the keyring, so tokens signed before
     * a key rotation keep verifying there too:
     *
     *     kid => HKDF-SHA256(IKM = master key, salt "", info "signed-token|{$purpose}", 32 bytes)
     *
     * kid is the keyId() of that master key: the second part of every token it signed. Hand the
     * map over hex-encoded, e.g. `json_encode(array_map('bin2hex', Security::signedTokenKeys($keys,
     * 'session')))`, and refresh it after every rotation: SECURITY.md has the JavaScript (WebCrypto)
     * verifier that takes exactly that JSON.
     *
     * A TOKEN KEY ALSO SIGNS. The MAC is symmetric: whoever holds the key of a kid can issue tokens
     * of $purpose that verifyToken() accepts. Treat the map as a secret, hand each service only the
     * purposes it must verify, and never put it in code sent to a browser. A key of one purpose
     * says nothing about the token key of another purpose, the CSRF keys, the master key or any
     * deriveSubkey() subkey.
     *
     * @param string|Keyring $key Master key (>= 32 bytes) or keyring
     * @param string $purpose As given to signToken()
     *
     * @throws \InvalidArgumentException For a short key or an invalid purpose (signToken()'s rules)
     * @return array<int|string, string> Key id => raw 32-byte key, for every key of the keyring,
     *                                   the current key first. An all-digit id is an INT key (PHP's
     *                                   array semantics, see keyId()): compare with (string) $kid.
     *                                   json_encode() writes every id back as a string.
     */
    public static function signedTokenKeys(#[\SensitiveParameter] string|Keyring $key, string $purpose): array {
        $keyring = self::keyring($key);
        self::assertTokenPurpose($purpose, __FUNCTION__);

        $keys = [];
        foreach ($keyring->all() as $kid => $masterKey) {
            $keys[$kid] = self::signedTokenKey($masterKey, $purpose);
        }

        return $keys;
    }

    /** The signToken() key of $purpose under one master key (see SIGNED_TOKEN_INFO). */
    private static function signedTokenKey(#[\SensitiveParameter] string $masterKey, string $purpose): string {
        return self::deriveKey($masterKey, 32, '', self::SIGNED_TOKEN_INFO . $purpose);
    }

    /**
     * A CSRF token bound to the user's session — OWASP's "signed double-submit cookie" pattern,
     * without the cookie: put it in the page (a hidden field, a meta tag for fetch()) and check the
     * submitted copy with verifyCsrfToken() against the same session.
     *
     * It is a signToken()-format token ("v1.{kid}.{payload}.{sig}") whose claims are only iat, exp
     * (iat + one week) and a random nonce, signed with a key derived from the master key AND the
     * session id — HKDF-SHA256(master key, salt "", info "csrf-token|{sha256 hex of the session
     * id}", 32 bytes), an internal key that is never handed out and that no deriveSubkey() purpose
     * reproduces. So:
     * - it does NOT reveal the session id (which must never appear in HTML): the id is only an
     *   input of the key derivation;
     * - it fails for any other session: another session id is another key;
     * - every call gives a different token (the nonce), which also defeats BREACH-style
     *   compression attacks on a page that reflects input.
     *
     * Contrast with generateFormToken(): ANYONE can load the page and obtain a valid form token,
     * so a form token only proves "came through the page, not too fast, not too old". A CSRF token
     * proves the request was made by a page rendered for THIS session, which a foreign site cannot
     * obtain. Regenerating the session id (as you should at login) invalidates the tokens issued
     * before it: render fresh ones.
     *
     * @param string $sessionId The current session id (session_id()), not empty
     * @param string|Keyring $key Master key (>= 32 bytes) or keyring; the current key signs
     * @param int|null $now Issue time, unix seconds (>= 0); NULL is now
     *
     * @throws \InvalidArgumentException For an empty session id, a short key or a negative $now
     * @throws \Exception When no cryptographically strong RNG is available
     * @return string
     */
    public static function generateCsrfToken(#[\SensitiveParameter] string $sessionId, #[\SensitiveParameter] string|Keyring $key, ?int $now = null): string {
        $keyring = self::keyring($key);
        self::assertSessionId($sessionId, __FUNCTION__);

        return self::signTokenWith(
            ['n' => self::base64UrlNoPad(self::secureRandomBytes(16))],
            $keyring->currentId(),
            self::csrfKey($keyring->currentKey(), $sessionId),
            self::CSRF_TOKEN_LIFETIME,
            $now,
            __FUNCTION__
        );
    }

    /**
     * Whether $token was made by generateCsrfToken() for THIS session, under any key of the keyring,
     * and is at most $maxAgeSeconds old (and not from the future). FALSE — never an exception —
     * for whatever a client can send: no token, a malformed or forged one, one made for another
     * session or before the session id was regenerated, one too old.
     *
     * Check it on every state-changing request (POST/PUT/PATCH/DELETE), together with
     * HTTP::isSameSiteRequest().
     *
     * @param mixed $token What the client sent
     * @param string $sessionId The current session id, not empty
     * @param string|Keyring $key Master key or keyring
     * @param int $maxAgeSeconds The oldest token accepted, 1 to 604800 (one week, the lifetime
     *                           written into every token, which is itself exclusive: a token is
     *                           never accepted 604800 seconds or more after it was made)
     * @param int|null $now Unix time (>= 0); NULL is now
     *
     * @throws \InvalidArgumentException For the caller's mistakes only: an empty session id, a short
     *                                   key, $maxAgeSeconds out of range or a negative $now
     * @return bool
     */
    public static function verifyCsrfToken(#[\SensitiveParameter] mixed $token, #[\SensitiveParameter] string $sessionId, #[\SensitiveParameter] string|Keyring $key, int $maxAgeSeconds = 43200, ?int $now = null): bool {
        $keyring = self::keyring($key);
        self::assertSessionId($sessionId, __FUNCTION__);
        if ($maxAgeSeconds < 1 || $maxAgeSeconds > self::CSRF_TOKEN_LIFETIME) {
            throw new \InvalidArgumentException("verifyCsrfToken(): \$maxAgeSeconds must be between 1 and " . self::CSRF_TOKEN_LIFETIME . "; {$maxAgeSeconds} given.");
        }
        $now ??= time();
        if ($now < 0) {
            throw new \InvalidArgumentException("verifyCsrfToken(): \$now must be 0 or more; {$now} given.");
        }

        $claims = self::verifyTokenWith(
            $token,
            $keyring,
            static fn (#[\SensitiveParameter] string $masterKey): string => self::csrfKey($masterKey, $sessionId),
            $now,
            0
        );

        return $claims !== null && $now - $claims['iat'] <= $maxAgeSeconds;
    }

    /** The CSRF key of one session under one master key (see CSRF_TOKEN_INFO). */
    private static function csrfKey(#[\SensitiveParameter] string $masterKey, #[\SensitiveParameter] string $sessionId): string {
        return self::deriveKey($masterKey, 32, '', self::CSRF_TOKEN_INFO . hash('sha256', $sessionId));
    }

    /** @throws \InvalidArgumentException For an empty session id (no session was started). */
    private static function assertSessionId(#[\SensitiveParameter] string $sessionId, string $method): void {
        if ($sessionId === '') {
            throw new \InvalidArgumentException("{$method}(): the session id is empty (was the session started?).");
        }
    }

    /**
     * Builds a "v1.{kid}.{payload}.{sig}" token under the given MAC key.
     *
     * @throws \InvalidArgumentException
     */
    private static function signTokenWith(array $claims, string $kid, #[\SensitiveParameter] string $macKey, int $ttlSeconds, ?int $now, string $method): string {
        if (array_key_exists('iat', $claims) || array_key_exists('exp', $claims)) {
            throw new \InvalidArgumentException("{$method}(): the claims must not carry 'iat' or 'exp': the library sets them.");
        }
        if ($claims !== [] && array_is_list($claims)) {
            throw new \InvalidArgumentException("{$method}(): the claims must be an associative array (claim name => value), not a list.");
        }
        $now ??= time();
        if ($now < 0) {
            throw new \InvalidArgumentException("{$method}(): \$now must be 0 or more; {$now} given.");
        }
        if ($ttlSeconds < 1 || $ttlSeconds > self::JS_MAX_SAFE_INTEGER - $now) {
            throw new \InvalidArgumentException("{$method}(): \$ttlSeconds must be at least 1, and exp (now + TTL) at most 2^53 - 1; {$ttlSeconds} given.");
        }

        $claims['iat'] = $now;
        $claims['exp'] = $now + $ttlSeconds;
        try {
            $json = Parser::canonicalJson($claims);
        } catch (\InvalidArgumentException $e) {
            throw new \InvalidArgumentException("{$method}(): the claims cannot be serialized: " . $e->getMessage(), 0, $e);
        }

        $signed = 'v1.' . $kid . '.' . self::base64UrlNoPad($json);
        $token = $signed . '.' . self::base64UrlNoPad(hash_hmac('sha256', $signed, $macKey, true));
        if (strlen($token) > self::SIGNED_TOKEN_MAX_BYTES) {
            throw new \InvalidArgumentException(
                "{$method}(): the token would be " . strlen($token) . " bytes, over the " . self::SIGNED_TOKEN_MAX_BYTES . " a verifier accepts; carry fewer claims."
            );
        }

        return $token;
    }

    /**
     * Verifies a "v1.{kid}.{payload}.{sig}" token: MAC first, then the JSON, then the times.
     *
     * @param \Closure(string): string $macKeyFor Master key => the key that signs this kind of token
     *
     * @return array<string, mixed>|null
     */
    private static function verifyTokenWith(#[\SensitiveParameter] mixed $token, #[\SensitiveParameter] Keyring $keyring, \Closure $macKeyFor, int $now, int $leeway): ?array {
        if (!is_string($token) || strlen($token) > self::SIGNED_TOKEN_MAX_BYTES
            || preg_match('/\Av1\.([0-9a-f]{16})\.([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]{43})\z/', $token, $match) !== 1) {
            return null;
        }
        $masterKey = $keyring->get($match[1]);
        if ($masterKey === null) {
            return null;
        }

        // The signature's canonical text is compared: a re-spelled signature (other trailing bits
        // in its last character) is refused, so one token has exactly one accepted spelling.
        $signed = 'v1.' . $match[1] . '.' . $match[2];
        if (!hash_equals(self::base64UrlNoPad(hash_hmac('sha256', $signed, $macKeyFor($masterKey), true)), $match[3])) {
            return null;
        }

        // Authentic from here on: only now is the payload decoded.
        $json = base64_decode(strtr($match[2], '-_', '+/'), true);
        if ($json === false) {
            return null;
        }
        try {
            $claims = json_decode($json, true, self::SIGNED_TOKEN_JSON_DEPTH, JSON_THROW_ON_ERROR | JSON_BIGINT_AS_STRING);
        } catch (\JsonException) {
            return null;
        }
        if (!is_array($claims) || !isset($claims['iat'], $claims['exp']) || !is_int($claims['iat']) || !is_int($claims['exp'])) {
            return null;
        }
        if ($claims['iat'] > $now + $leeway || $now >= $claims['exp'] + $leeway) {
            return null;
        }

        return $claims;
    }

    // =============================================================================================
    // Webhook signatures (Standard Webhooks)
    // =============================================================================================

    /** Prefix of a Standard Webhooks symmetric secret. */
    private const WEBHOOK_SECRET_PREFIX = 'whsec_';

    /** Standard Webhooks: a symmetric key is 24 (192 bits) to 64 bytes (512 bits). */
    private const WEBHOOK_MIN_KEY_BYTES = 24;
    private const WEBHOOK_MAX_KEY_BYTES = 64;

    /** Longest webhook-signature header verifyWebhook() looks at, in bytes. */
    private const WEBHOOK_MAX_SIGNATURE_HEADER_BYTES = 4096;

    /** Largest webhook timestamp accepted: 12 digits (year 33658). */
    private const WEBHOOK_MAX_TIMESTAMP = 999999999999;

    /**
     * A new webhook signing secret in the Standard Webhooks format: "whsec_" + base64 of $bytes
     * random bytes. Give it to the receiver once; both sides sign/verify with signWebhook() /
     * verifyWebhook() (or any Standard Webhooks library).
     *
     * @param int $bytes Key bytes, 24 to 64 (the spec's range)
     *
     * @throws \InvalidArgumentException For $bytes outside 24..64
     * @throws \Exception When no cryptographically strong RNG is available
     * @return string
     */
    public static function generateWebhookSecret(int $bytes = 32): string {
        if ($bytes < self::WEBHOOK_MIN_KEY_BYTES || $bytes > self::WEBHOOK_MAX_KEY_BYTES) {
            throw new \InvalidArgumentException(
                "generateWebhookSecret(): \$bytes must be between " . self::WEBHOOK_MIN_KEY_BYTES . " and " . self::WEBHOOK_MAX_KEY_BYTES . "; {$bytes} given."
            );
        }

        return self::WEBHOOK_SECRET_PREFIX . base64_encode(self::secureRandomBytes($bytes));
    }

    /**
     * The webhook-signature header value for one message, per the Standard Webhooks spec
     * (https://www.standardwebhooks.com): "v1," + base64 of HMAC-SHA256 over
     * "{msgId}.{timestamp}.{payload}", keyed with the base64-decoded part of the secret.
     *
     * Send it with the headers webhook-id: {msgId} and webhook-timestamp: {timestamp}, and the
     * payload as the exact body. During a secret rotation, send one signature per secret joined by
     * a space: `signWebhook(…, $new) . ' ' . signWebhook(…, $old)`.
     *
     * @param string $msgId Unique message id, the same on every retry of the message: 1 to 256
     *                      printable ASCII characters, no "." (the spec forbids it: the signed
     *                      content is dot-separated)
     * @param int $timestamp Unix time of this attempt, 0 to 999999999999
     * @param string $payload The exact body bytes sent
     * @param string $secret "whsec_" + base64 of a 24..64-byte key
     *
     * @throws \InvalidArgumentException For an invalid $msgId, $timestamp or $secret
     * @return string "v1,{base64}"
     */
    public static function signWebhook(string $msgId, int $timestamp, string $payload, #[\SensitiveParameter] string $secret): string {
        $key = self::webhookKey($secret, __FUNCTION__);
        if (!self::isWebhookMsgId($msgId)) {
            throw new \InvalidArgumentException("signWebhook(): \$msgId must be 1 to 256 printable ASCII characters with no '.'.");
        }
        if ($timestamp < 0 || $timestamp > self::WEBHOOK_MAX_TIMESTAMP) {
            throw new \InvalidArgumentException("signWebhook(): \$timestamp must be between 0 and " . self::WEBHOOK_MAX_TIMESTAMP . "; {$timestamp} given.");
        }

        return 'v1,' . base64_encode(hash_hmac('sha256', "{$msgId}.{$timestamp}.{$payload}", $key, true));
    }

    /**
     * Whether a received webhook is authentic and fresh, per the Standard Webhooks spec: TRUE when
     * any "v1," signature of the space-separated webhook-signature header matches any of $secrets
     * (several secrets: a rotation in progress) and the timestamp is within $toleranceSeconds of
     * $now. Other signature versions in the header (e.g. "v1a," asymmetric) are skipped.
     *
     * FALSE — never an exception — for anything the sender controls: a missing or malformed
     * header, id or timestamp, a stale or future timestamp, a wrong signature. Pass the RAW body,
     * exactly as received (`file_get_contents('php://input')`): a body parsed and re-encoded as
     * JSON no longer matches.
     *
     * The tolerance stops REPLAY of an old message only; within it, deduplicate on the
     * webhook-id (process each id once).
     *
     * @param mixed $msgId The webhook-id header
     * @param mixed $timestamp The webhook-timestamp header (decimal unix seconds, or an int)
     * @param string $payload The raw request body
     * @param mixed $signatureHeader The webhook-signature header
     * @param string|string[] $secrets One "whsec_…" secret or a non-empty list of them
     * @param int $toleranceSeconds Largest difference between the timestamp and $now, >= 0
     *                              (default 5 minutes)
     * @param int|null $now Unix time (>= 0); NULL is now
     *
     * @throws \InvalidArgumentException For the receiver's own mistakes only: an invalid or missing
     *                                   secret, a negative tolerance or $now
     * @return bool
     */
    public static function verifyWebhook(mixed $msgId, mixed $timestamp, string $payload, mixed $signatureHeader, #[\SensitiveParameter] string|array $secrets, int $toleranceSeconds = 300, ?int $now = null): bool {
        $secrets = (is_array($secrets) ? $secrets : [$secrets]);
        if ($secrets === []) {
            throw new \InvalidArgumentException("verifyWebhook(): at least one secret is required.");
        }
        $keys = [];
        foreach ($secrets as $secret) {
            if (!is_string($secret)) {
                throw new \InvalidArgumentException("verifyWebhook(): every secret must be a string; " . get_debug_type($secret) . " given.");
            }
            $keys[] = self::webhookKey($secret, __FUNCTION__);
        }
        if ($toleranceSeconds < 0) {
            throw new \InvalidArgumentException("verifyWebhook(): \$toleranceSeconds must be 0 or more; {$toleranceSeconds} given.");
        }
        $now ??= time();
        if ($now < 0) {
            throw new \InvalidArgumentException("verifyWebhook(): \$now must be 0 or more; {$now} given.");
        }

        if (!is_string($msgId) || !self::isWebhookMsgId($msgId)) {
            return false;
        }
        if (is_string($timestamp) && preg_match('/\A(?:0|[1-9][0-9]{0,11})\z/', $timestamp) === 1) {
            $timestamp = (int) $timestamp;
        }
        if (!is_int($timestamp) || $timestamp < 0 || $timestamp > self::WEBHOOK_MAX_TIMESTAMP || abs($now - $timestamp) > $toleranceSeconds) {
            return false;
        }
        if (!is_string($signatureHeader) || strlen($signatureHeader) > self::WEBHOOK_MAX_SIGNATURE_HEADER_BYTES) {
            return false;
        }

        $content = "{$msgId}.{$timestamp}.{$payload}";
        $expected = [];
        foreach ($keys as $key) {
            $expected[] = base64_encode(hash_hmac('sha256', $content, $key, true));
        }

        // Every signature is compared with every expected value: no early exit.
        $valid = false;
        foreach (explode(' ', $signatureHeader) as $entry) {
            if (!str_starts_with($entry, 'v1,')) {
                continue;
            }
            $signature = substr($entry, 3);
            foreach ($expected as $candidate) {
                $valid = hash_equals($candidate, $signature) || $valid;
            }
        }

        return $valid;
    }

    /**
     * The key bytes of a "whsec_{base64}" secret. Surrounding whitespace (a newline from a secrets
     * file) is ignored; the base64 must be canonical (padding optional).
     *
     * @throws \InvalidArgumentException
     */
    private static function webhookKey(#[\SensitiveParameter] string $secret, string $method): string {
        $secret = trim($secret);
        $encoded = substr($secret, strlen(self::WEBHOOK_SECRET_PREFIX));
        $key = (str_starts_with($secret, self::WEBHOOK_SECRET_PREFIX) ? base64_decode($encoded, true) : false);
        if ($key === false || ($encoded !== base64_encode($key) && $encoded !== rtrim(base64_encode($key), '='))) {
            throw new \InvalidArgumentException("{$method}(): a webhook secret is 'whsec_' followed by base64, as generateWebhookSecret() makes it.");
        }
        if (strlen($key) < self::WEBHOOK_MIN_KEY_BYTES || strlen($key) > self::WEBHOOK_MAX_KEY_BYTES) {
            throw new \InvalidArgumentException(
                "{$method}(): a webhook key must be " . self::WEBHOOK_MIN_KEY_BYTES . " to " . self::WEBHOOK_MAX_KEY_BYTES . " bytes; " . strlen($key) . " given."
            );
        }

        return $key;
    }

    /** A webhook-id: 1 to 256 printable ASCII characters, no "." (Standard Webhooks forbids it). */
    private static function isWebhookMsgId(string $msgId): bool {
        return preg_match('/\A[\x21-\x2D\x2F-\x7E]{1,256}\z/', $msgId) === 1;
    }

    // =============================================================================================
    // PKCE (RFC 7636)
    // =============================================================================================

    /**
     * A PKCE code_verifier (RFC 7636 section 4.1): base64url, without padding, of $bytes random
     * bytes — 43 characters for the default 32 bytes, 128 for 96. Keep it (session) until the token
     * request; send pkceChallenge($verifier) in the authorization request.
     *
     * @param int $bytes 32 to 96, so that the verifier is 43 to 128 characters as the RFC requires
     *
     * @throws \InvalidArgumentException For $bytes outside 32..96
     * @throws \Exception When no cryptographically strong RNG is available
     * @return string
     */
    public static function generatePkceVerifier(int $bytes = 32): string {
        if ($bytes < 32 || $bytes > 96) {
            throw new \InvalidArgumentException("generatePkceVerifier(): \$bytes must be between 32 and 96 (a 43- to 128-character verifier); {$bytes} given.");
        }

        return self::base64UrlNoPad(self::secureRandomBytes($bytes));
    }

    /**
     * The S256 code_challenge of a verifier: BASE64URL(SHA256(ASCII(verifier))), no padding
     * (RFC 7636 section 4.2). The "plain" method is not offered: it protects nothing once the
     * authorization request is seen.
     *
     * @param string $verifier A code_verifier: 43 to 128 characters of [A-Za-z0-9-._~]
     *
     * @throws \InvalidArgumentException For a verifier the RFC does not allow
     * @return string 43 base64url characters
     */
    public static function pkceChallenge(#[\SensitiveParameter] string $verifier): string {
        if (!self::isPkceVerifier($verifier)) {
            throw new \InvalidArgumentException("pkceChallenge(): a code_verifier is 43 to 128 characters of [A-Za-z0-9-._~] (RFC 7636 section 4.1).");
        }

        return self::base64UrlNoPad(hash('sha256', $verifier, true));
    }

    /**
     * The server side of PKCE: whether the code_verifier of a token request matches the S256
     * code_challenge stored with the authorization code, compared in constant time. FALSE — never
     * an exception — for a verifier of the wrong charset or length, a non-string, or a stored
     * challenge that is not a string of 43 base64url characters (it came from the client too):
     * NULL when the client sent none, an array from "code_challenge[]=", anything else.
     *
     * @param mixed $verifier The code_verifier the client sent
     * @param mixed $challenge The code_challenge stored at the authorization request (S256), as it
     *                         was stored
     *
     * @return bool
     */
    public static function verifyPkce(#[\SensitiveParameter] mixed $verifier, mixed $challenge): bool {
        if (!is_string($verifier) || !self::isPkceVerifier($verifier)
            || !is_string($challenge) || preg_match('/\A[A-Za-z0-9_-]{43}\z/', $challenge) !== 1) {
            return false;
        }

        return hash_equals(self::base64UrlNoPad(hash('sha256', $verifier, true)), $challenge);
    }

    /** RFC 7636 section 4.1: code-verifier = 43*128unreserved. */
    private static function isPkceVerifier(#[\SensitiveParameter] string $verifier): bool {
        return preg_match('/\A[A-Za-z0-9\-._~]{43,128}\z/', $verifier) === 1;
    }
}
