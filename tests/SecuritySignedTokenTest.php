<?php

namespace VD\PHPHelper\Tests;

use InvalidArgumentException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use VD\PHPHelper\Keyring;
use VD\PHPHelper\Parser;
use VD\PHPHelper\Security;

/**
 * deriveSubkey(), signToken()/verifyToken() — a format verified by JavaScript elsewhere, so the
 * fixed vector below is a contract (it is also printed in SECURITY.md) — signedTokenKeys(), which
 * hands a verifier its keys, and the session-bound CSRF tokens built on the same format.
 */
final class SecuritySignedTokenTest extends TestCase
{
    private const KEY_K = 'kkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkk';
    private const KEY_Z = 'zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz';
    private const KEY_K_ID = '0735d1be7e009715';
    private const NOW = 1_700_000_000;
    private const SID = 'k5t1f0q3ap9ldm2u7c8rj6vb4n';

    /**
     * THE TEST VECTOR (SECURITY.md): key = 32 x ASCII "k", claims {"sub":"user-42","role":"editor"},
     * purpose "session", now 1700000000, TTL 3600.
     */
    private const VECTOR_TOKEN = 'v1.0735d1be7e009715.eyJleHAiOjE3MDAwMDM2MDAsImlhdCI6MTcwMDAwMDAwMCwicm9sZSI6ImVkaXRvciIsInN1YiI6InVzZXItNDIifQ.TzrN8SImVDbAwRKKsEKbUVv5uQ92I2Ae7AEFl6TkO6g';
    private const VECTOR_PAYLOAD_JSON = '{"exp":1700003600,"iat":1700000000,"role":"editor","sub":"user-42"}';
    /** signedTokenKeys(KEY_K, "session")[KEY_K_ID], hex: what the JavaScript verifier is given. */
    private const VECTOR_TOKEN_KEY_HEX = '56069a7daee9a47c242b9353851227bfe2a191278f8bf61ee38c414bf985afec';

    private static function b64url(string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }

    /** A token as a holder of a MAC key alone would sign it (any payload). */
    private static function signWithKey(string $payloadJson, string $macKey, string $kid = self::KEY_K_ID): string
    {
        $signed = 'v1.' . $kid . '.' . self::b64url($payloadJson);

        return $signed . '.' . self::b64url(hash_hmac('sha256', $signed, $macKey, true));
    }

    // ---------------------------------------------------------------------------------------
    // deriveSubkey
    // ---------------------------------------------------------------------------------------

    public function testTheSubkeyIsHkdfWithTheDocumentedInfo(): void
    {
        foreach (['edge-worker', 'signed-token|session', "\u{00E9}t\u{00E9}", str_repeat('p', 128)] as $purpose) {
            foreach ([16, 32, 64] as $length) {
                self::assertSame(
                    hash_hkdf('sha256', self::KEY_K, $length, "subkey|{$length}|{$purpose}", ''),
                    Security::deriveSubkey(self::KEY_K, $purpose, $length),
                    "{$purpose}, {$length} bytes"
                );
            }
        }
        self::assertSame(32, strlen(Security::deriveSubkey(self::KEY_K, 'x')));
    }

    public function testSubkeysOfDifferentPurposesKeysAndLengthsAreUnrelated(): void
    {
        $a = Security::deriveSubkey(self::KEY_K, 'a');

        self::assertSame($a, Security::deriveSubkey(self::KEY_K, 'a'), 'deterministic');
        self::assertNotSame($a, Security::deriveSubkey(self::KEY_K, 'b'));
        self::assertNotSame($a, Security::deriveSubkey(self::KEY_Z, 'a'));
        self::assertNotSame(substr($a, 0, 16), Security::deriveSubkey(self::KEY_K, 'a', 16), 'not a prefix of the longer one');
        self::assertNotSame(self::KEY_K, $a);
    }

    public function testAKeyringDerivesFromItsCurrentKey(): void
    {
        $keys = new Keyring(self::KEY_Z, self::KEY_K);

        self::assertSame(Security::deriveSubkey(self::KEY_Z, 'edge'), Security::deriveSubkey($keys, 'edge'));
        self::assertSame(Security::deriveSubkey(self::KEY_K, 'edge'), Security::deriveSubkey($keys->get(self::KEY_K_ID), 'edge'), 'an old key by its id');
    }

    /** @return array<string, array{0: callable(): mixed}> */
    public static function subkeyMistakes(): array
    {
        return [
            'short key'           => [static fn () => Security::deriveSubkey('short', 'x')],
            'empty purpose'       => [static fn () => Security::deriveSubkey(self::KEY_K, '')],
            'purpose of 129'      => [static fn () => Security::deriveSubkey(self::KEY_K, str_repeat('p', 129))],
            'NUL in purpose'      => [static fn () => Security::deriveSubkey(self::KEY_K, "a\0b")],
            '15 bytes'            => [static fn () => Security::deriveSubkey(self::KEY_K, 'x', 15)],
            '65 bytes'            => [static fn () => Security::deriveSubkey(self::KEY_K, 'x', 65)],
        ];
    }

    #[DataProvider('subkeyMistakes')]
    public function testSubkeyMistakesThrow(callable $call): void
    {
        $this->expectException(InvalidArgumentException::class);
        $call();
    }

    /**
     * EVERY key derivation of src/Security.php, as "{method it is in}: {HKDF info}" — the info's
     * constant parts resolved (literals and class constants), each variable part written "…" (a
     * file id, a length, a purpose, a session hash). deriveKey() is the internal helper; its own
     * hash_hkdf() forwards the info its callers give ("deriveKey: …"). deriveSubkey() is the one
     * public derivation, and the only one in the "subkey|" namespace; no other code of the file
     * calls it.
     *
     * Adding, moving or relabelling a derivation fails testEveryDerivationOfTheSourceIsEnumerated()
     * until this list — and the reasoning of testNoInternalInfoIsInTheSubkeyNamespace() — has been
     * checked for it. What "a derivation" covers is scanDerivations()'s to say.
     */
    private const DERIVATIONS = [
        'csrfKey: csrf-token|…',
        'decryptCrossPlatform: derived-key',
        'decryptDataDB: db-cell',
        'deriveKey: …',
        'deriveSubkey: subkey|…|…',
        'encryptCrossPlatform: derived-key',
        'encryptDataDB: db-cell',
        'encryptFile: file-v3|…',
        'fileV3BodyDecryptor: file-v3|…',
        'keyId: key-id',
        'localKeys: local',
        'localKeys: local-authentication',
        'localKeys: local-encryption',
        'searchHashUnder: search-hash',
        'signedTokenKey: signed-token|…',
    ];

    /** The names that reach HKDF, lowercased: hash_hkdf() and deriveKey(), its private wrapper. */
    private const HKDF_NAMES = ['hash_hkdf', 'derivekey'];

    /**
     * The other primitives that turn key material into a key — an HMAC keyed with the master key is
     * a KDF of its own, outside HKDF's info namespace; so is a plain hash of it, a password hash,
     * PBKDF2 or a libsodium KDF — lowercased, with the position of the argument that carries the
     * key (the data, for a plain hash).
     */
    private const KEYED_PRIMITIVES = [
        'hash' => 1, 'hash_file' => 1, 'hash_init' => 2, 'hash_hmac' => 2, 'hash_hmac_file' => 2,
        'hash_pbkdf2' => 1, 'openssl_pbkdf2' => 0, 'openssl_pkey_derive' => 1, 'openssl_dh_compute_key' => 1,
        'password_hash' => 0, 'crypt' => 0, 'mhash' => 2, 'mhash_keygen_s2k' => 1,
        'sodium_crypto_auth' => 1, 'sodium_crypto_generichash' => 1, 'sodium_crypto_generichash_init' => 0,
        'sodium_crypto_kdf_derive_from_key' => 3, 'sodium_crypto_shorthash' => 1,
        'sodium_crypto_pwhash' => 1, 'sodium_crypto_pwhash_str' => 0,
        'sodium_crypto_pwhash_scryptsalsa208sha256' => 1, 'sodium_crypto_pwhash_scryptsalsa208sha256_str' => 0,
        'sodium_crypto_kx_client_session_keys' => 0, 'sodium_crypto_kx_server_session_keys' => 0,
        'sodium_crypto_kx_seed_keypair' => 0, 'sodium_crypto_box_seed_keypair' => 0,
        'sodium_crypto_sign_seed_keypair' => 0, 'sodium_crypto_scalarmult' => 0,
    ];

    /**
     * EVERY call of src/Security.php to a KEYED_PRIMITIVES function, as "{method it is in}:
     * {function}, {the argument that carries the key}". None is given the master key: each HMAC is
     * keyed with an HKDF output (search hash, local MAC, token MAC) or with a secret that is not the
     * master key (TOTP, webhooks); the hashes are of a session id and of a PKCE verifier. A new one
     * fails testEveryDerivationOfTheSourceIsEnumerated() until what it is keyed with has been checked.
     */
    private const KEYED_CALLS = [
        'csrfKey: hash, $sessionId',
        'decryptLocal: hash_hmac, $authKey',
        'encryptLocal: hash_hmac, $authKey',
        'encryptPassword: password_hash, $password',
        'encryptPassword: password_hash, $password',
        'hotp: hash_hmac, $key',
        'pkceChallenge: hash, $verifier',
        'searchHashUnder: hash_hmac, $keySearch',
        'signTokenWith: hash_hmac, $macKey',
        'signWebhook: hash_hmac, $key',
        'verifyPkce: hash, $verifier',
        'verifyTokenWith: hash_hmac, $macKeyFor($masterKey)',
        'verifyWebhook: hash_hmac, $key',
    ];

    /**
     * Every internal key, as HKDF info => what derives it, with the variable parts filled in as a
     * real call fills them. Empty salt (with any other salt HKDF-Extract already gives another
     * PRK). RateLimiter's label is included: it may be given the master key.
     *
     * @return array<string, string>
     */
    private static function internalInfos(): array
    {
        $infos = [
            'key-id' => 'keyId()', 'search-hash' => 'generateSearchHash()', 'db-cell' => 'encryptDataDB()',
            'local' => 'encryptLocal()', 'derived-key' => 'encryptCrossPlatform()',
            'file-v3|' . str_repeat('0', 32) => 'encryptFile()', 'file-v3|' => 'encryptFile(), no file id',
            'vd-phphelper/rate-limiter' => 'RateLimiter',
            'csrf-token|' . hash('sha256', self::SID) => 'generateCsrfToken()', 'csrf-token|' => 'CSRF prefix',
        ];
        foreach (['session', 'download', 'csrf', 'a|b', 'subkey|32|x'] as $purpose) {
            $infos["signed-token|{$purpose}"] = "signToken({$purpose})";
        }

        return $infos;
    }

    /**
     * DOMAIN SEPARATION, part 1 — the argument. deriveSubkey()'s info is always
     * "subkey|{length}|{purpose}" (testTheSubkeyIsHkdfWithTheDocumentedInfo()); no other info of
     * DERIVATIONS starts with "subkey|", and each starts with a constant (only deriveKey()'s own
     * forwarding call is variable, and its callers are all enumerated). Distinct infos are distinct
     * HKDF outputs, so no purpose — any text — and no length gives an internal key.
     */
    public function testNoInternalInfoIsInTheSubkeyNamespace(): void
    {
        foreach (self::DERIVATIONS as $derivation) {
            [$method, $info] = explode(': ', $derivation, 2);
            if ($method === 'deriveSubkey') {
                self::assertStringStartsWith('subkey|', $info);
                continue;
            }
            self::assertStringStartsNotWith('subkey|', $info, $derivation);
            if ($method !== 'deriveKey') {
                self::assertStringStartsNotWith('…', $info, "{$derivation}: an internal info must start with a constant");
            }
        }
        foreach (array_keys(self::internalInfos()) as $info) {
            self::assertStringStartsNotWith('subkey|', $info);
        }
    }

    /**
     * DOMAIN SEPARATION, part 2 — shown directly: the purpose spelled like each internal info, at
     * every length, gives another key; so do random purposes. And the internal keys computed from
     * their documented formula are what the library really uses (signedTokenKeys(), a CSRF token
     * signed with the formula's key verifies, keyId()).
     */
    public function testNoPurposeReproducesAnInternalKey(): void
    {
        $purposes = array_keys(self::internalInfos());
        for ($i = 0; $i < 50; $i++) {
            $purposes[] = bin2hex(random_bytes(random_int(1, 64)));
        }
        $collisions = [];
        foreach (self::internalInfos() as $info => $what) {
            for ($length = 16; $length <= 64; $length++) {
                $internal = hash_hkdf('sha256', self::KEY_K, $length, $info, '');
                foreach ([$info, ...array_slice($purposes, -50)] as $purpose) {
                    if (substr($internal, 0, 16) === substr(Security::deriveSubkey(self::KEY_K, $purpose, $length), 0, 16)) {
                        $collisions[] = "{$what}: purpose {$purpose}, {$length} bytes";
                    }
                }
            }
        }
        self::assertSame([], $collisions, 'a subkey sharing its first 16 bytes with an internal key');

        self::assertSame(self::KEY_K_ID, bin2hex(hash_hkdf('sha256', self::KEY_K, 8, 'key-id', '')), 'the key id is one of these derivations');
        self::assertSame([self::KEY_K_ID => hash_hkdf('sha256', self::KEY_K, 32, 'signed-token|session', '')], Security::signedTokenKeys(self::KEY_K, 'session'));
        $csrfKey = hash_hkdf('sha256', self::KEY_K, 32, 'csrf-token|' . hash('sha256', self::SID), '');
        self::assertTrue(Security::verifyCsrfToken(self::signWithKey('{"exp":1700604800,"iat":1700000000,"n":"x"}', $csrfKey), self::SID, self::KEY_K, now: self::NOW + 1));
    }

    /**
     * Regression (review finding F01): deriveSubkey() used to derive the token and CSRF keys
     * itself, under "subkey|32|signed-token|…" and "subkey|32|csrf-token|…" — so whoever was given
     * the subkey of such a purpose could mint session tokens and the CSRF token of any session.
     */
    public function testASubkeyOfAnyPurposeCannotForgeASignedOrCsrfToken(): void
    {
        $claims = '{"exp":1700000600,"iat":1700000000,"sub":"admin"}';
        $csrf = '{"exp":1700604800,"iat":1700000000,"n":"forged"}';
        $purposes = ['signed-token|session', 'session', 'csrf-token|' . hash('sha256', self::SID), 'csrf-token|' . self::SID, self::SID];

        foreach ($purposes as $purpose) {
            $subkey = Security::deriveSubkey(self::KEY_K, $purpose);
            self::assertNull(Security::verifyToken(self::signWithKey($claims, $subkey), self::KEY_K, 'session', self::NOW + 1), $purpose);
            self::assertFalse(Security::verifyCsrfToken(self::signWithKey($csrf, $subkey), self::SID, self::KEY_K, now: self::NOW + 1), $purpose);
            self::assertNotContains($subkey, Security::signedTokenKeys(self::KEY_K, 'session'));
        }

        // The control: the token key itself does sign (it is symmetric — see signedTokenKeys()).
        $tokenKey = Security::signedTokenKeys(self::KEY_K, 'session')[self::KEY_K_ID];
        self::assertNotNull(Security::verifyToken(self::signWithKey($claims, $tokenKey), self::KEY_K, 'session', self::NOW + 1));
    }

    /**
     * Reads, from PHP source, every way it reaches a KDF BY NAME — names compared case-insensitively
     * and by their last segment, so hash_hkdf, \hash_hkdf, namespace\hash_hkdf, self::DeriveKey and
     * \VD\PHPHelper\Security::deriveKey are all seen:
     *  - each call to hash_hkdf() or deriveKey(), as "{method it is in}: {its HKDF info}" (the
     *    info's literals and self:: constants resolved, any other part written "…");
     *  - each call to a KEYED_PRIMITIVES function, as "{method}: {function}, {its key argument}";
     *  - as refused, what these two lists could not vouch for: any reference to deriveSubkey() but
     *    its definition (a key of the library derived through the public namespace is a key any
     *    deriveSubkey() caller reproduces), a KDF named in a string (a callable: 'hash_hkdf',
     *    [self::class, 'deriveKey']) or aliased (use … as), and an HKDF call whose info cannot be
     *    read (no info, named arguments, "..." unpacking, a first-class callable).
     * A name assembled at run time ('hash_' . 'hkdf') is not seen.
     *
     * @return array{0: list<string>, 1: list<string>, 2: list<string>, 3: int} the derivations and
     *         the keyed calls (both sorted), the refused references, the uses of SUBKEY_INFO_PREFIX
     */
    private static function scanDerivations(string $source, ?\ReflectionClass $class): array
    {
        $tokens = token_get_all($source);
        $significant = array_values(array_filter($tokens, static fn ($t) => !is_array($t) || !in_array($t[0], [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], true)));
        $is = static fn ($t, int $id): bool => is_array($t) && $t[0] === $id;
        $text = static fn ($t): string => is_array($t) ? $t[1] : (string) $t;
        $depthOf = static fn ($t): int => in_array($text($t), ['(', '[', '{', '${', '#['], true) ? 1 : (in_array($text($t), [')', ']', '}'], true) ? -1 : 0);
        // "\VD\PHPHelper\hash_hkdf", "namespace\hash_hkdf", "Security::deriveKey": the name they end with.
        $baseName = static fn (string $name): string => strtolower((string) preg_replace('/^.*[\\\\:]/s', '', $name));
        $watched = [...self::HKDF_NAMES, 'derivesubkey', ...array_keys(self::KEYED_PRIMITIVES)];
        // Too common as plain words (an array key 'hash') to be refused when they appear in a string.
        $stringWatched = array_diff($watched, ['hash', 'crypt']);

        $found = [];
        $keyed = [];
        $refused = [];
        $method = null;
        $prefixUses = 0;
        foreach ($significant as $i => $token) {
            if (!is_array($token)) {
                continue;
            }
            if ($token[0] === T_CONSTANT_ENCAPSED_STRING) {
                $literal = stripcslashes(substr($token[1], 1, -1));
                if (in_array($baseName($literal), $stringWatched, true)) {
                    $refused[] = "{$method}: names {$literal} in a string";
                }
                continue;
            }
            if (!in_array($token[0], [T_STRING, T_NAME_QUALIFIED, T_NAME_FULLY_QUALIFIED, T_NAME_RELATIVE], true)) {
                continue;
            }
            $previous = $significant[$i - 1] ?? null;
            $next = $significant[$i + 1] ?? null;
            $isDefinition = ($is($previous, T_FUNCTION) && !$is($significant[$i - 2] ?? null, T_USE))   // not "use function x"
                || ($text($previous) === '&' && $is($significant[$i - 2] ?? null, T_FUNCTION));      // function &x()
            if ($isDefinition) {
                $method = $token[1];   // a named function: closures and arrow functions keep the method
                continue;
            }
            if ($token[1] === 'SUBKEY_INFO_PREFIX' && $is($previous, T_DOUBLE_COLON)) {
                $prefixUses++;
            }
            $name = $baseName($token[1]);
            if (!in_array($name, $watched, true)) {
                continue;
            }
            if ($is($next, T_AS)) {
                $refused[] = "{$method}: aliases {$token[1]}";
                continue;
            }
            if ($name === 'derivesubkey') {
                $refused[] = "{$method}: reaches deriveSubkey()";
                continue;
            }
            if ($next !== '(') {
                continue;
            }

            // The arguments, split at the commas of this call's own parentheses.
            $arguments = [[]];
            for ($j = $i + 2, $depth = 0; $j < count($significant); $j++) {
                $t = $significant[$j];
                if ($depth === 0 && $t === ')') {
                    break;
                }
                if ($depth === 0 && $t === ',') {
                    $arguments[] = [];
                    continue;
                }
                $depth += $depthOf($t);
                $arguments[count($arguments) - 1][] = $t;
            }

            if (array_key_exists($name, self::KEYED_PRIMITIVES)) {
                $keyArgument = $arguments[self::KEYED_PRIMITIVES[$name]] ?? null;
                $keyed[] = "{$method}: {$name}, " . ($keyArgument === null ? '(none)' : implode('', array_map($text, $keyArgument)));
                continue;
            }

            foreach ($arguments as $argument) {
                if ($is($argument[0] ?? null, T_ELLIPSIS) || ($is($argument[0] ?? null, T_STRING) && ($argument[1] ?? null) === ':')) {
                    $refused[] = "{$method}: {$token[1]}() with arguments this test cannot read";
                    continue 2;
                }
            }

            // The info (4th argument), its operands of "." resolved: literal, self::CONSTANT, or "…".
            if (!isset($arguments[3])) {
                if ($name !== 'derivekey' || $class === null || !$class->hasMethod('deriveKey')) {
                    $refused[] = "{$method}: {$token[1]}() without an info";
                    continue;
                }
                $info = (string) $class->getMethod('deriveKey')->getParameters()[3]->getDefaultValue();
            } else {
                $operands = [[]];
                $depth = 0;
                foreach ($arguments[3] as $t) {
                    if ($depth === 0 && $t === '.') {
                        $operands[] = [];
                        continue;
                    }
                    $depth += $depthOf($t);
                    $operands[count($operands) - 1][] = $t;
                }
                $info = '';
                foreach ($operands as $operand) {
                    if (count($operand) === 1 && $is($operand[0], T_CONSTANT_ENCAPSED_STRING)) {
                        $info .= stripcslashes(substr($operand[0][1], 1, -1));
                    } elseif (count($operand) === 3 && is_array($operand[0]) && $operand[0][1] === 'self' && is_array($operand[2]) && $class?->hasConstant($operand[2][1])) {
                        $info .= (string) $class->getConstant($operand[2][1]);
                    } else {
                        $info .= '…';
                    }
                }
            }
            $found[] = "{$method}: {$info}";
        }

        sort($found);
        sort($keyed);

        return [$found, $keyed, $refused, $prefixUses];
    }

    /**
     * DOMAIN SEPARATION, part 3 — the tripwire: every derivation of Security.php read from its
     * source (scanDerivations()) must be exactly DERIVATIONS, and every HMAC, hash or other KDF
     * primitive exactly KEYED_CALLS; nothing may be refused — in particular no code of the file but
     * deriveSubkey() itself reaches deriveSubkey(). A call that goes through a helper this test does
     * not know (as subkeyUnder() once carried the token and CSRF keys into the "subkey|" namespace)
     * shows up here, as does a new KDF primitive.
     */
    public function testEveryDerivationOfTheSourceIsEnumerated(): void
    {
        $class = new \ReflectionClass(Security::class);
        [$found, $keyed, $refused, $prefixUses] = self::scanDerivations((string) file_get_contents(dirname(__DIR__) . '/src/Security.php'), $class);

        self::assertSame([], $refused, 'a derivation this test cannot enumerate: derive internal keys with deriveKey(), called by name, its info positional');
        self::assertSame(self::DERIVATIONS, $found);
        self::assertSame(self::KEYED_CALLS, $keyed, 'an HMAC, hash or KDF primitive: check what it is keyed with, then enumerate it');
        self::assertSame(1, $prefixUses, 'SUBKEY_INFO_PREFIX is used by deriveSubkey() alone');
        self::assertSame('subkey|', $class->getConstant('SUBKEY_INFO_PREFIX'));
    }

    /**
     * Regression (second review, R01): the first tripwire matched the exact, unqualified tokens
     * "hash_hkdf" and "deriveKey" alone, so a later key derived through deriveSubkey() (the bug
     * class this test exists for), \hash_hkdf() or self::DeriveKey() kept it green. Each way is
     * injected here into a copy of the source, as a new method, with what the scan reports for it.
     *
     * @return array<string, array{0: string, 1: string}>
     */
    public static function waysToReachAKdf(): array
    {
        $method = static fn (string $body): string => "\n    private static function laterKey(string \$masterKey): string {\n        {$body}\n    }\n";

        return [
            'control: hash_hkdf'            => [$method("return hash_hkdf('sha256', \$masterKey, 32, 'subkey|32|x', '');"), 'laterKey: subkey|32|x'],
            'through deriveSubkey()'        => [$method("return self::deriveSubkey(\$masterKey, 'remember-me');"), 'laterKey: reaches deriveSubkey()'],
            'deriveSubkey(), qualified'     => [$method("return \\VD\\PHPHelper\\Security::DERIVESUBKEY(\$masterKey, 'x');"), 'laterKey: reaches deriveSubkey()'],
            'deriveSubkey(), first-class'   => [$method("return (static::deriveSubkey(...))(\$masterKey, 'x');"), 'laterKey: reaches deriveSubkey()'],
            'fully qualified \hash_hkdf'    => [$method("return \\hash_hkdf('sha256', \$masterKey, 32, 'subkey|32|session-cookie', '');"), 'laterKey: subkey|32|session-cookie'],
            'namespace-relative'            => [$method("return namespace\\hash_hkdf('sha256', \$masterKey, 32, 'x');"), 'laterKey: x'],
            'self::DeriveKey'               => [$method("return self::DeriveKey(\$masterKey, 32, '', 'subkey|32|invite');"), 'laterKey: subkey|32|invite'],
            'HASH_HKDF'                     => [$method("return HASH_HKDF('sha256', \$masterKey, 32, 'x');"), 'laterKey: x'],
            'named arguments'               => [$method("return self::deriveKey(\$masterKey, 32, info: 'subkey|32|x');"), 'laterKey: deriveKey() with arguments this test cannot read'],
            'unpacked arguments'            => [$method("return hash_hkdf(...['sha256', \$masterKey, 32, 'x']);"), 'laterKey: hash_hkdf() with arguments this test cannot read'],
            'first-class callable'          => [$method("return (self::deriveKey(...))(\$masterKey, 32, '', 'x');"), 'laterKey: deriveKey() with arguments this test cannot read'],
            'no info'                       => [$method("return hash_hkdf('sha256', \$masterKey);"), 'laterKey: hash_hkdf() without an info'],
            'named in a string'             => [$method("return call_user_func('\\\\hash_hkdf', 'sha256', \$masterKey, 32, 'x');"), 'laterKey: names \\hash_hkdf in a string'],
            'a callable array'              => [$method("return call_user_func([self::class, 'deriveSubkey'], \$masterKey, 'x');"), 'laterKey: names deriveSubkey in a string'],
            'aliased'                       => [$method('return "";') . "    use LaterTrait { hash_hkdf as kdf; }\n", 'laterKey: aliases hash_hkdf'],
            'HMAC as a KDF'                 => [$method("return hash_hmac('sha256', 'remember-me', \$masterKey, true);"), 'laterKey: hash_hmac, $masterKey'],
            'HMAC, qualified, other case'   => [$method("return \\Hash_Hmac('sha256', 'x', \$masterKey, true);"), 'laterKey: hash_hmac, $masterKey'],
            'a plain hash of the key'       => [$method("return hash('sha256', \$masterKey, true);"), 'laterKey: hash, $masterKey'],
            'PBKDF2'                        => [$method("return hash_pbkdf2('sha256', \$masterKey, 'salt', 1, 32, true);"), 'laterKey: hash_pbkdf2, $masterKey'],
            'libsodium'                     => [$method("return sodium_crypto_generichash('x', \$masterKey);"), 'laterKey: sodium_crypto_generichash, $masterKey'],
        ];
    }

    #[DataProvider('waysToReachAKdf')]
    public function testTheTripwireSeesEveryWayToReachAKdf(string $injected, string $reported): void
    {
        $source = (string) file_get_contents(dirname(__DIR__) . '/src/Security.php');
        $source = substr($source, 0, (int) strrpos($source, '}')) . $injected . "}\n";
        [$found, $keyed, $refused] = self::scanDerivations($source, new \ReflectionClass(Security::class));

        self::assertSame([$reported], [...array_diff($found, self::DERIVATIONS), ...array_diff($keyed, self::KEYED_CALLS), ...$refused]);
    }

    /**
     * The same scan over every other file of src/: none reaches deriveSubkey() — a key of the
     * library derived through the public namespace is reproducible by any deriveSubkey() caller —
     * and their HKDF derivations are the one internalInfos() checks against the subkey namespace.
     */
    public function testNoOtherSourceFileDerivesThroughTheSubkeyNamespace(): void
    {
        $derivations = [];
        foreach (glob(dirname(__DIR__) . '/src/*.php') ?: [] as $path) {
            if (basename($path) === 'Security.php') {
                continue;
            }
            $name = 'VD\\PHPHelper\\' . basename($path, '.php');
            $class = class_exists($name) || interface_exists($name) ? new \ReflectionClass($name) : null;
            [$found, , $refused] = self::scanDerivations((string) file_get_contents($path), $class);

            self::assertSame([], $refused, basename($path));
            foreach ($found as $derivation) {
                $derivations[] = basename($path, '.php') . '::' . $derivation;
            }
        }

        self::assertSame(['RateLimiter::deriveHashKey: vd-phphelper/rate-limiter'], $derivations);
        self::assertArrayHasKey('vd-phphelper/rate-limiter', self::internalInfos());
    }

    // ---------------------------------------------------------------------------------------
    // signToken / verifyToken: the contract
    // ---------------------------------------------------------------------------------------

    public function testTheFixedTestVector(): void
    {
        $token = Security::signToken(['sub' => 'user-42', 'role' => 'editor'], self::KEY_K, 'session', 3600, self::NOW);

        self::assertSame(self::VECTOR_TOKEN, $token);
        self::assertSame([self::KEY_K_ID => self::VECTOR_TOKEN_KEY_HEX], array_map('bin2hex', Security::signedTokenKeys(self::KEY_K, 'session')));
        self::assertSame(self::VECTOR_TOKEN_KEY_HEX, bin2hex(hash_hkdf('sha256', self::KEY_K, 32, 'signed-token|session', '')), 'the documented formula');
        [$version, $kid, $payload, $sig] = explode('.', $token);
        self::assertSame(['v1', self::KEY_K_ID], [$version, $kid]);
        self::assertSame(self::KEY_K_ID, Security::keyId(self::KEY_K));
        self::assertSame(self::VECTOR_PAYLOAD_JSON, base64_decode(strtr($payload, '-_', '+/'), true));
        self::assertSame(self::VECTOR_PAYLOAD_JSON, Parser::canonicalJson(['sub' => 'user-42', 'role' => 'editor', 'iat' => self::NOW, 'exp' => self::NOW + 3600]));
        self::assertSame(self::b64url(hash_hmac('sha256', "v1.{$kid}.{$payload}", hex2bin(self::VECTOR_TOKEN_KEY_HEX), true)), $sig);
    }

    /** The table of SECURITY.md carries the same vector as this test. */
    public function testSecurityMdPrintsTheVector(): void
    {
        $md = (string) file_get_contents(dirname(__DIR__) . '/SECURITY.md');

        self::assertStringContainsString('| token | `' . self::VECTOR_TOKEN . '` |', $md);
        self::assertStringContainsString('| token key (hex) | `' . self::VECTOR_TOKEN_KEY_HEX . '` |', $md);
        self::assertStringContainsString('| handed-over map | `' . json_encode([self::KEY_K_ID => self::VECTOR_TOKEN_KEY_HEX]) . '` |', $md);
        self::assertStringContainsString('| payload JSON | `' . self::VECTOR_PAYLOAD_JSON . '` |', $md);
    }

    /** What a service holding ONLY the token keys does — no master key, no library. */
    private static function verifyWithTokenKeysOnly(string $token, array $keysByKid, int $now): ?array
    {
        if (strlen($token) > 4096 || preg_match('/\Av1\.([0-9a-f]{16})\.([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]{43})\z/', $token, $m) !== 1
            || !isset($keysByKid[$m[1]])) {
            return null;
        }
        $expected = self::b64url(hash_hmac('sha256', "v1.{$m[1]}.{$m[2]}", $keysByKid[$m[1]], true));
        if (!hash_equals($expected, $m[3])) {
            return null;
        }
        $claims = json_decode((string) base64_decode(strtr($m[2], '-_', '+/'), true), true);

        return (is_array($claims) && $claims['iat'] <= $now && $now < $claims['exp']) ? $claims : null;
    }

    public function testAVerifierHoldingOnlyTheTokenKeysVerifies(): void
    {
        $keys = Security::signedTokenKeys(self::KEY_K, 'session');

        self::assertSame(
            ['exp' => 1700003600, 'iat' => 1700000000, 'role' => 'editor', 'sub' => 'user-42'],
            self::verifyWithTokenKeysOnly(self::VECTOR_TOKEN, $keys, self::NOW + 100)
        );
        self::assertNull(self::verifyWithTokenKeysOnly(self::VECTOR_TOKEN, $keys, self::NOW + 3600), 'expired');
        $other = Security::signToken(['sub' => 'user-42', 'role' => 'editor'], self::KEY_K, 'download', 3600, self::NOW);
        self::assertNull(self::verifyWithTokenKeysOnly($other, $keys, self::NOW + 100), 'another purpose is another key');

        // And the other way round: what the key holder signs, the library verifies (it is symmetric).
        $fromEdge = self::signWithKey('{"exp":1700000600,"iat":1700000000,"sub":"x"}', hex2bin(self::VECTOR_TOKEN_KEY_HEX));
        self::assertSame(['exp' => 1700000600, 'iat' => 1700000000, 'sub' => 'x'], Security::verifyToken($fromEdge, self::KEY_K, 'session', self::NOW + 1));
    }

    // ---------------------------------------------------------------------------------------
    // signedTokenKeys
    // ---------------------------------------------------------------------------------------

    /** One key per key of the keyring, current first, keyed by kid: tokens from before a rotation verify too. */
    public function testSignedTokenKeysCoverEveryKeyOfTheKeyringCurrentFirst(): void
    {
        $keys = new Keyring(self::KEY_Z, self::KEY_K);
        $handedOut = Security::signedTokenKeys($keys, 'session');
        $old = Security::signToken(['sub' => 'u'], self::KEY_K, 'session', 60, self::NOW);
        $new = Security::signToken(['sub' => 'u'], $keys, 'session', 60, self::NOW);

        self::assertSame([Security::keyId(self::KEY_Z), self::KEY_K_ID], array_map('strval', array_keys($handedOut)));
        self::assertSame(Security::signedTokenKeys(self::KEY_K, 'session')[self::KEY_K_ID], $handedOut[self::KEY_K_ID]);
        self::assertSame(32, strlen($handedOut[Security::keyId(self::KEY_Z)]));
        self::assertSame('u', self::verifyWithTokenKeysOnly($old, $handedOut, self::NOW)['sub'], 'signed before the rotation');
        self::assertSame('u', self::verifyWithTokenKeysOnly($new, $handedOut, self::NOW)['sub'], 'signed after it');
        self::assertNotSame($handedOut, Security::signedTokenKeys($keys, 'download'), 'another purpose, other keys');
        self::assertNotContains(self::KEY_K, $handedOut, 'never the master key');
        self::assertNotContains(self::KEY_Z, $handedOut);
    }

    /** An all-digit kid is an int array key (as for Keyring::all()); json_encode() gives it back as a string. */
    public function testSignedTokenKeysOfAnAllDigitKid(): void
    {
        for ($i = 0; ; $i++) {
            $master = str_pad((string) $i, 32, 'd');
            if (ctype_digit(Security::keyId($master)) && Security::keyId($master)[0] !== '0') {
                break;
            }
        }
        $kid = Security::keyId($master);
        $handedOut = Security::signedTokenKeys(new Keyring(self::KEY_K, $master), 'session');

        self::assertSame([self::KEY_K_ID, (int) $kid], array_keys($handedOut));
        self::assertSame('{"' . self::KEY_K_ID . '":"' . self::VECTOR_TOKEN_KEY_HEX . '","' . $kid . '":"' . bin2hex($handedOut[$kid]) . '"}', json_encode(array_map('bin2hex', $handedOut)));
        self::assertSame('u', self::verifyWithTokenKeysOnly(Security::signToken(['sub' => 'u'], $master, 'session', 60, self::NOW), $handedOut, self::NOW)['sub']);
    }

    /** @return array<string, array{0: callable(): mixed}> */
    public static function signedTokenKeysMistakes(): array
    {
        return [
            'short key'          => [static fn () => Security::signedTokenKeys('short', 'session')],
            'empty purpose'      => [static fn () => Security::signedTokenKeys(self::KEY_K, '')],
            'purpose of 65'      => [static fn () => Security::signedTokenKeys(self::KEY_K, str_repeat('p', 65))],
            'NUL in purpose'     => [static fn () => Security::signedTokenKeys(self::KEY_K, "a\0b")],
        ];
    }

    #[DataProvider('signedTokenKeysMistakes')]
    public function testSignedTokenKeysMistakesThrow(callable $call): void
    {
        $this->expectException(InvalidArgumentException::class);
        $call();
    }

    // ---------------------------------------------------------------------------------------
    // The recipe of SECURITY.md, run as written
    // ---------------------------------------------------------------------------------------

    /**
     * The fenced $language block that follows $marker in SECURITY.md, verbatim. The marker must be
     * unique, so the test cannot pick up another block.
     */
    private static function securityMdBlock(string $marker, string $language): string
    {
        $md = str_replace("\r\n", "\n", (string) file_get_contents(dirname(__DIR__) . '/SECURITY.md'));
        self::assertSame(1, substr_count($md, $marker), "SECURITY.md must contain '{$marker}' exactly once");
        self::assertSame(1, preg_match('/\G.*?^```' . preg_quote($language, '/') . '\n(.*?)^```$/ms', $md, $match, 0, strpos($md, $marker)), "no {$language} block after '{$marker}'");

        return $match[1];
    }

    /** The PHP handover block of SECURITY.md, run as written with $keys in scope: its $edgeKeys. */
    private static function runDocumentedHandover(string|Keyring $keys): string
    {
        $block = self::securityMdBlock('**Handing a verifier its keys.**', 'php');

        return (static function (string|Keyring $keys) use ($block): string {
            eval($block);

            return $edgeKeys;
        })($keys);
    }

    public function testTheDocumentedHandoverGivesTheVectorMap(): void
    {
        self::assertSame(json_encode([self::KEY_K_ID => self::VECTOR_TOKEN_KEY_HEX]), self::runDocumentedHandover(self::KEY_K));
        self::assertSame(
            json_encode(array_map('bin2hex', Security::signedTokenKeys(new Keyring(self::KEY_Z, self::KEY_K), 'session'))),
            self::runDocumentedHandover(new Keyring(self::KEY_Z, self::KEY_K))
        );
    }

    /**
     * Regression (review finding F06): the JavaScript recipe of SECURITY.md, extracted from the
     * file and run EXACTLY as written under Node.js (WebCrypto, as an edge worker runs it), fed the
     * map the documented PHP handover produces — no helper of the test's own. The recipe used to
     * pass the handed-over hex straight to importKey() and throw. Also derives the token key with
     * WebCrypto's HKDF from the documented formula.
     */
    public function testTheDocumentedJavaScriptVerifierAgrees(): void
    {
        $recipe = self::securityMdBlock('**Verifying in JavaScript (WebCrypto)**', 'js');
        $harness = <<<'JS'

            const input = JSON.parse(await new Promise((resolve) => { let d = ''; process.stdin.on('data', (c) => d += c); process.stdin.on('end', () => resolve(d)); }));
            const ikm = await crypto.subtle.importKey('raw', new TextEncoder().encode(input.master), 'HKDF', false, ['deriveBits']);
            const derived = new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: new TextEncoder().encode('signed-token|session') }, ikm, 256));
            const out = [Buffer.from(derived).toString('hex')];
            for (const [token, now, edgeKeys] of input.cases) out.push(await verifyToken(token, JSON.parse(edgeKeys), now));
            out.push(await verifyToken(input.cases[0][0], { [input.kid]: 'not hex' }, input.cases[0][1]).then(() => 'resolved', (e) => 'threw: ' + e.message));
            process.stdout.write(JSON.stringify(out));
            JS;

        $version = self::runNode(['--version'], '');
        if ($version === null || !str_starts_with($version, 'v')) {
            self::markTestSkipped('Node.js is not installed: the JavaScript cross-check is skipped.');
        }
        if ((int) substr($version, 1) < 18) {
            self::markTestSkipped("Node.js {$version} has no global WebCrypto (18+ needed).");
        }

        $map = self::runDocumentedHandover(self::KEY_K);
        $rotated = self::runDocumentedHandover(new Keyring(self::KEY_Z, self::KEY_K));
        $unicode = Security::signToken(['name' => "Zo\u{00EB} \u{1F600}", 'n' => -5, 'list' => [true, null]], self::KEY_K, 'session', 60, self::NOW);
        $deepest = self::deepestNesting();
        $input = json_encode([
            'master' => self::KEY_K,
            'kid'    => self::KEY_K_ID,
            'cases'  => [
                [self::VECTOR_TOKEN, self::NOW + 100, $map],
                [self::VECTOR_TOKEN, self::NOW + 3600, $map],
                [substr(self::VECTOR_TOKEN, 0, -1) . 'h', self::NOW + 100, $map],
                [$unicode, self::NOW, $map],
                [Security::signToken(['sub' => 'u'], self::KEY_K, 'download', 60, self::NOW), self::NOW, $map],
                [Security::signToken(['sub' => 'u'], new Keyring(self::KEY_Z, self::KEY_K), 'session', 60, self::NOW), self::NOW, $map],
                [Security::signToken(['sub' => 'u'], new Keyring(self::KEY_Z, self::KEY_K), 'session', 60, self::NOW), self::NOW, $rotated],
                [self::VECTOR_TOKEN, self::NOW + 100, $rotated],
                [self::signWithKey('{"exp":1700000600,"iat":1700000000,"sub":"admin"}', Security::deriveSubkey(self::KEY_K, 'signed-token|session')), self::NOW + 1, $map],
                [Security::signToken(['a' => $deepest], self::KEY_K, 'session', 60, self::NOW), self::NOW, $map],
            ],
        ], JSON_THROW_ON_ERROR);

        $output = self::runNode(['--input-type=module', '-e', $recipe . $harness], $input);
        self::assertNotNull($output, 'node ran');
        $results = json_decode($output, true, 1024, JSON_THROW_ON_ERROR);
        self::assertSame(
            [
                self::VECTOR_TOKEN_KEY_HEX,
                ['exp' => 1700003600, 'iat' => 1700000000, 'role' => 'editor', 'sub' => 'user-42'],
                null,
                null,
                ['exp' => self::NOW + 60, 'iat' => self::NOW, 'list' => [true, null], 'n' => -5, 'name' => "Zo\u{00EB} \u{1F600}"],
                null,
                null,
                ['exp' => self::NOW + 60, 'iat' => self::NOW, 'sub' => 'u'],
                ['exp' => 1700003600, 'iat' => 1700000000, 'role' => 'editor', 'sub' => 'user-42'],
                null,
                ['a' => $deepest, 'exp' => self::NOW + 60, 'iat' => self::NOW],
                'threw: a token key is 64 lowercase hex characters',
            ],
            $results,
            'vector, expired, respelled, Unicode, other purpose, new key unknown to the old map, new key, old key after a rotation, forged with a subkey (F01), deepest nesting (F02), bad configured key'
        );
    }

    /** Runs node with $args and $stdin; NULL when it cannot be started or fails. */
    private static function runNode(array $args, string $stdin): ?string
    {
        $process = @proc_open(['node', ...$args], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
        if (!is_resource($process)) {
            return null;
        }
        fwrite($pipes[0], $stdin);
        fclose($pipes[0]);
        $out = stream_get_contents($pipes[1]);
        stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);

        return (proc_close($process) === 0 && $out !== false) ? trim($out) : null;
    }

    // ---------------------------------------------------------------------------------------
    // signToken / verifyToken: behavior
    // ---------------------------------------------------------------------------------------

    public function testClaimsRoundTripWithIatAndExp(): void
    {
        $claims = ['sub' => 'u1', 'scopes' => ['read', 'write'], 'admin' => false, 'org' => null, 'n' => 9007199254740991, 'meta' => ['a' => ['b' => 'c']]];
        $token = Security::signToken($claims, self::KEY_K, 'api', 600, self::NOW);

        self::assertSame(
            ['admin' => false, 'exp' => self::NOW + 600, 'iat' => self::NOW, 'meta' => ['a' => ['b' => 'c']], 'n' => 9007199254740991, 'org' => null, 'scopes' => ['read', 'write'], 'sub' => 'u1'],
            Security::verifyToken($token, self::KEY_K, 'api', self::NOW)
        );
        self::assertSame(['exp' => self::NOW + 5, 'iat' => self::NOW], Security::verifyToken(Security::signToken([], self::KEY_K, 'api', 5, self::NOW), self::KEY_K, 'api', self::NOW), 'no claims');
    }

    public function testATokenIsValidFromIatUntilJustBeforeExp(): void
    {
        $token = Security::signToken(['sub' => 'u'], self::KEY_K, 'api', 60, self::NOW);

        self::assertNotNull(Security::verifyToken($token, self::KEY_K, 'api', self::NOW));
        self::assertNotNull(Security::verifyToken($token, self::KEY_K, 'api', self::NOW + 59));
        self::assertNull(Security::verifyToken($token, self::KEY_K, 'api', self::NOW + 60), 'exp itself is expired');
        self::assertNull(Security::verifyToken($token, self::KEY_K, 'api', self::NOW - 1), 'issued in the future');
        self::assertNotNull(Security::verifyToken($token, self::KEY_K, 'api', self::NOW - 5, 5), 'clock skew within the leeway');
        self::assertNull(Security::verifyToken($token, self::KEY_K, 'api', self::NOW - 6, 5));
        self::assertNotNull(Security::verifyToken($token, self::KEY_K, 'api', self::NOW + 64, 5));
        self::assertNull(Security::verifyToken($token, self::KEY_K, 'api', self::NOW + 65, 5));
        self::assertNotNull(Security::verifyToken(Security::signToken([], self::KEY_K, 'api', 60), self::KEY_K, 'api'), 'now by default');
    }

    public function testAnotherPurposeOrKeyDoesNotVerify(): void
    {
        $token = Security::signToken(['sub' => 'u'], self::KEY_K, 'session', 60, self::NOW);

        self::assertNull(Security::verifyToken($token, self::KEY_K, 'download', self::NOW));
        self::assertNull(Security::verifyToken($token, self::KEY_Z, 'session', self::NOW));
        self::assertNull(Security::verifyToken($token, new Keyring(self::KEY_Z), 'session', self::NOW), 'a keyring without its kid');
        self::assertFalse(Security::verifyFormToken($token, self::KEY_K, 0, PHP_INT_MAX, 'session', self::NOW), 'nor is it a form token');
    }

    public function testATokenSignedBeforeARotationVerifiesThroughItsKid(): void
    {
        $old = Security::signToken(['sub' => 'u'], self::KEY_K, 'session', 60, self::NOW);
        $keys = new Keyring(self::KEY_Z, self::KEY_K);
        $new = Security::signToken(['sub' => 'u'], $keys, 'session', 60, self::NOW);

        self::assertSame('u', Security::verifyToken($old, $keys, 'session', self::NOW)['sub']);
        self::assertSame('u', Security::verifyToken($new, $keys, 'session', self::NOW)['sub']);
        self::assertStringStartsWith('v1.' . Security::keyId(self::KEY_Z) . '.', $new, 'the current key signs');
        self::assertNull(Security::verifyToken($new, self::KEY_K, 'session', self::NOW));
    }

    public function testATamperedTokenIsRefused(): void
    {
        [$v, $kid, $payload, $sig] = explode('.', self::VECTOR_TOKEN);
        $at = self::NOW + 100;
        $forged = self::b64url(str_replace('"editor"', '"admin" ', self::VECTOR_PAYLOAD_JSON));

        self::assertNotNull(Security::verifyToken(self::VECTOR_TOKEN, self::KEY_K, 'session', $at), 'the control');
        self::assertNull(Security::verifyToken("{$v}.{$kid}.{$forged}.{$sig}", self::KEY_K, 'session', $at), 'claims changed');
        self::assertNull(Security::verifyToken("{$v}.{$kid}.{$payload}." . strrev($sig), self::KEY_K, 'session', $at), 'signature changed');
        self::assertNull(Security::verifyToken("{$v}." . Security::keyId(self::KEY_Z) . ".{$payload}.{$sig}", new Keyring(self::KEY_K, self::KEY_Z), 'session', $at), 'kid swapped');
        self::assertNull(Security::verifyToken("v2.{$kid}.{$payload}.{$sig}", self::KEY_K, 'session', $at), 'version changed');
    }

    /** One token has one accepted spelling: the last base64url character carries 2 unused bits. */
    public function testARespelledSignatureIsRefused(): void
    {
        [, , , $sig] = explode('.', self::VECTOR_TOKEN);
        $last = $sig[42];
        $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
        $respelled = substr($sig, 0, 42) . $alphabet[strpos($alphabet, $last) | 1];

        self::assertNotSame($sig, $respelled);
        self::assertSame(base64_decode(strtr($sig, '-_', '+/'), true), base64_decode(strtr($respelled, '-_', '+/'), true), 'the same bytes');
        self::assertNull(Security::verifyToken(substr(self::VECTOR_TOKEN, 0, -43) . $respelled, self::KEY_K, 'session', self::NOW + 1));
    }

    /** 511 nested lists around 1: inside a claims object, the 512 levels canonicalJson() allows. */
    private static function deepestNesting(): array
    {
        $nested = 1;
        for ($i = 0; $i < 511; $i++) {
            $nested = [$nested];
        }

        return $nested;
    }

    /**
     * Regression (review finding F02): canonicalJson() writes 512 levels, but verifyToken() decoded
     * with json_decode(..., 512), which reads only 511 — so signToken() issued tokens verifyToken()
     * always refused (while the JavaScript recipe accepted them).
     */
    public function testEveryTokenSignTokenIssuesVerifiesEvenAtTheDeepestNesting(): void
    {
        $deepest = self::deepestNesting();
        $token = Security::signToken(['a' => $deepest], self::KEY_K, 'session', 3600, self::NOW);

        self::assertLessThan(4096, strlen($token));
        self::assertSame(['a' => $deepest, 'exp' => self::NOW + 3600, 'iat' => self::NOW], Security::verifyToken($token, self::KEY_K, 'session', self::NOW + 1));

        // One level more is no token: signToken() refuses it, and a key holder who signs it gets NULL.
        try {
            Security::signToken(['a' => [$deepest]], self::KEY_K, 'session', 3600, self::NOW);
            self::fail('signToken() must refuse 513 levels');
        } catch (InvalidArgumentException $e) {
            self::assertStringContainsString('512', $e->getMessage());
        }
        $tokenKey = Security::signedTokenKeys(self::KEY_K, 'session')[self::KEY_K_ID];
        $deeper = '{"a":' . str_repeat('[', 512) . '1' . str_repeat(']', 512) . ',"exp":1700003600,"iat":1700000000}';
        self::assertNull(Security::verifyToken(self::signWithKey($deeper, $tokenKey), self::KEY_K, 'session', self::NOW + 1));
        $deepestJson = '{"a":' . str_repeat('[', 511) . '1' . str_repeat(']', 511) . ',"exp":1700003600,"iat":1700000000}';
        self::assertNotNull(Security::verifyToken(self::signWithKey($deepestJson, $tokenKey), self::KEY_K, 'session', self::NOW + 1), 'the control: 512 levels');
    }

    /** What a holder of the token key could sign without the library is still checked after the MAC. */
    public function testAuthenticButUnusablePayloadsAreRefused(): void
    {
        $tokenKey = Security::signedTokenKeys(self::KEY_K, 'session')[self::KEY_K_ID];
        $payloads = [
            'not JSON'          => '{"iat":1700000000,',
            'a list'            => '[1700000000,1700000600]',
            'a string'          => '"x"',
            'no exp'            => '{"iat":1700000000}',
            'no iat'            => '{"exp":1700000600}',
            'string times'      => '{"exp":"1700000600","iat":"1700000000"}',
            'float times'       => '{"exp":1700000600.0,"iat":1700000000}',
            'big-int exp'       => '{"exp":123456789012345678901234567890,"iat":1700000000}',
            'invalid UTF-8'     => "{\"exp\":1700000600,\"iat\":1700000000,\"x\":\"\xFF\"}",
        ];

        foreach ($payloads as $what => $json) {
            self::assertNull(Security::verifyToken(self::signWithKey($json, $tokenKey), self::KEY_K, 'session', self::NOW + 1), $what);
        }
        self::assertNotNull(Security::verifyToken(self::signWithKey('{"exp":1700000600,"iat":1700000000}', $tokenKey), self::KEY_K, 'session', self::NOW + 1), 'the control');
    }

    /** @return array<string, array{0: mixed}> */
    public static function malformedTokens(): array
    {
        [$v, $kid, $payload, $sig] = explode('.', self::VECTOR_TOKEN);
        // The vector's signature has neither '-' nor '_': the first token (signing is deterministic)
        // whose signature has one, so that its standard-base64 spelling differs.
        for ($i = 0; ; $i++) {
            $urlSafe = Security::signToken(['n' => $i], self::KEY_K, 'session', 3600, self::NOW);
            if (strpbrk(substr($urlSafe, -43), '-_') !== false) {
                break;
            }
        }

        return [
            'null'                => [null],
            'int'                 => [1],
            'array'               => [[self::VECTOR_TOKEN]],
            'object'              => [new \stdClass()],
            'empty'               => [''],
            'three parts'         => ["{$v}.{$kid}.{$payload}"],
            'five parts'          => [self::VECTOR_TOKEN . '.x'],
            'uppercase kid'       => ["{$v}." . strtoupper($kid) . ".{$payload}.{$sig}"],
            'short kid'           => ["{$v}." . substr($kid, 1) . ".{$payload}.{$sig}"],
            'empty payload'       => ["{$v}.{$kid}..{$sig}"],
            'padded signature'    => [self::VECTOR_TOKEN . '='],
            'standard base64'     => [substr($urlSafe, 0, -43) . strtr(substr($urlSafe, -43), '-_', '+/')],
            'trailing newline'    => [self::VECTOR_TOKEN . "\n"],
            'leading space'       => [' ' . self::VECTOR_TOKEN],
            'Bearer prefix'       => ['Bearer ' . self::VECTOR_TOKEN],
            'over 4096 bytes'     => ["{$v}.{$kid}." . str_repeat('A', 4100) . ".{$sig}"],
            'huge'                => [str_repeat('v1.', 1_000_000)],
            'a form token'        => ['1700000000.' . str_repeat('a', 64)],
        ];
    }

    #[DataProvider('malformedTokens')]
    public function testAMalformedTokenIsNullWithoutAnException(mixed $token): void
    {
        self::assertNull(Security::verifyToken($token, self::KEY_K, 'session', self::NOW + 1));
    }

    /** @return array<string, array{0: callable(): mixed}> */
    public static function signedTokenMistakes(): array
    {
        $k = self::KEY_K;

        return [
            'short key'            => [static fn () => Security::signToken([], 'short', 'p', 60)],
            'verify: short key'    => [static fn () => Security::verifyToken('garbage', 'short', 'p')],
            'empty purpose'        => [static fn () => Security::signToken([], $k, '', 60)],
            'purpose of 65 bytes'  => [static fn () => Security::signToken([], $k, str_repeat('p', 65), 60)],
            'NUL in purpose'       => [static fn () => Security::verifyToken(null, $k, "a\0b")],
            'iat claim'            => [static fn () => Security::signToken(['iat' => 1], $k, 'p', 60)],
            'exp claim'            => [static fn () => Security::signToken(['sub' => 'u', 'exp' => 1], $k, 'p', 60)],
            'a list of claims'     => [static fn () => Security::signToken(['a', 'b'], $k, 'p', 60)],
            'a float claim'        => [static fn () => Security::signToken(['amount' => 9.99], $k, 'p', 60)],
            'an object claim'      => [static fn () => Security::signToken(['at' => new \DateTimeImmutable()], $k, 'p', 60)],
            'an int over 2^53'     => [static fn () => Security::signToken(['n' => PHP_INT_MAX], $k, 'p', 60)],
            'invalid UTF-8 claim'  => [static fn () => Security::signToken(['s' => "\xFF"], $k, 'p', 60)],
            'TTL 0'                => [static fn () => Security::signToken([], $k, 'p', 0)],
            'negative TTL'         => [static fn () => Security::signToken([], $k, 'p', -60)],
            'exp past 2^53 - 1'    => [static fn () => Security::signToken([], $k, 'p', 9007199254740991 - self::NOW + 1, self::NOW)],
            'TTL PHP_INT_MAX'      => [static fn () => Security::signToken([], $k, 'p', PHP_INT_MAX, self::NOW)],
            'negative now'         => [static fn () => Security::signToken([], $k, 'p', 60, -1)],
            'token over 4096'      => [static fn () => Security::signToken(['blob' => str_repeat('x', 3000)], $k, 'p', 60)],
            'verify: leeway -1'    => [static fn () => Security::verifyToken(self::VECTOR_TOKEN, $k, 'session', null, -1)],
            'verify: negative now' => [static fn () => Security::verifyToken(self::VECTOR_TOKEN, $k, 'session', -1)],
        ];
    }

    /** The caller's mistakes throw, even when the token would have been refused anyway. */
    #[DataProvider('signedTokenMistakes')]
    public function testSignedTokenMistakesThrow(callable $call): void
    {
        $this->expectException(InvalidArgumentException::class);
        $call();
    }

    public function testTheLongestTokenIsAcceptedBackAndTheExpiryCanReachTheJavaScriptLimit(): void
    {
        $max = 9007199254740991;
        $token = Security::signToken([], self::KEY_K, 'p', $max - self::NOW, self::NOW);
        self::assertSame($max, Security::verifyToken($token, self::KEY_K, 'p', self::NOW)['exp']);

        // Grow a claim until signToken() refuses: the last token it made is the longest, and verifies.
        $longest = null;
        for ($n = 2900; $n < 3100; $n++) {
            try {
                $longest = Security::signToken(['blob' => str_repeat('x', $n)], self::KEY_K, 'p', 60, self::NOW);
            } catch (InvalidArgumentException $e) {
                self::assertStringContainsString('4096', $e->getMessage());
                break;
            }
        }
        self::assertNotNull($longest);
        self::assertGreaterThanOrEqual(4095, strlen($longest));
        self::assertLessThanOrEqual(4096, strlen($longest));
        self::assertNotNull(Security::verifyToken($longest, self::KEY_K, 'p', self::NOW));
    }

    // ---------------------------------------------------------------------------------------
    // CSRF tokens
    // ---------------------------------------------------------------------------------------

    public function testACsrfTokenVerifiesForItsSessionOnly(): void
    {
        $sid = 'k5t1f0q3ap9ldm2u7c8rj6vb4n';
        $token = Security::generateCsrfToken($sid, self::KEY_K, self::NOW);

        self::assertTrue(Security::verifyCsrfToken($token, $sid, self::KEY_K, now: self::NOW + 10));
        self::assertFalse(Security::verifyCsrfToken($token, $sid . 'x', self::KEY_K, now: self::NOW + 10), 'another session');
        self::assertFalse(Security::verifyCsrfToken($token, 'k5t1f0q3ap9ldm2u7c8rj6vb4N', self::KEY_K, now: self::NOW + 10), 'one character off');
        self::assertFalse(Security::verifyCsrfToken($token, $sid, self::KEY_Z, now: self::NOW + 10), 'another key');
    }

    /** The token ends up in HTML: it must not carry the session id in any form. */
    public function testACsrfTokenDoesNotRevealTheSessionId(): void
    {
        $sid = 'k5t1f0q3ap9ldm2u7c8rj6vb4n';
        $token = Security::generateCsrfToken($sid, self::KEY_K, self::NOW);
        [, $kid, $payload] = explode('.', $token);
        $claims = json_decode(base64_decode(strtr($payload, '-_', '+/'), true), true);

        self::assertSame(self::KEY_K_ID, $kid);
        self::assertSame(['exp', 'iat', 'n'], array_keys($claims));
        self::assertSame(self::NOW + 604800, $claims['exp']);
        self::assertMatchesRegularExpression('/\A[A-Za-z0-9_-]{22}\z/', $claims['n']);
        foreach ([$sid, hash('sha256', $sid), substr(hash('sha256', $sid), 0, 16), base64_encode($sid)] as $form) {
            self::assertStringNotContainsString($form, $token);
            self::assertStringNotContainsString($form, (string) base64_decode(strtr($payload, '-_', '+/'), true));
        }
    }

    public function testEveryCsrfTokenIsDifferent(): void
    {
        $a = Security::generateCsrfToken('sid', self::KEY_K, self::NOW);
        $b = Security::generateCsrfToken('sid', self::KEY_K, self::NOW);

        self::assertNotSame($a, $b);
        self::assertTrue(Security::verifyCsrfToken($a, 'sid', self::KEY_K, now: self::NOW));
        self::assertTrue(Security::verifyCsrfToken($b, 'sid', self::KEY_K, now: self::NOW));
    }

    public function testTheCsrfAgeWindow(): void
    {
        $token = Security::generateCsrfToken('sid', self::KEY_K, self::NOW);

        self::assertTrue(Security::verifyCsrfToken($token, 'sid', self::KEY_K, now: self::NOW + 43200), 'the default maximum, inclusive');
        self::assertFalse(Security::verifyCsrfToken($token, 'sid', self::KEY_K, now: self::NOW + 43201));
        self::assertTrue(Security::verifyCsrfToken($token, 'sid', self::KEY_K, 60, self::NOW + 60));
        self::assertFalse(Security::verifyCsrfToken($token, 'sid', self::KEY_K, 60, self::NOW + 61));
        self::assertFalse(Security::verifyCsrfToken($token, 'sid', self::KEY_K, 60, self::NOW - 1), 'from the future');
        self::assertTrue(Security::verifyCsrfToken($token, 'sid', self::KEY_K, 604800, self::NOW + 604799));
        self::assertFalse(Security::verifyCsrfToken($token, 'sid', self::KEY_K, 604800, self::NOW + 604800), 'the lifetime in the token is exclusive');
        self::assertTrue(Security::verifyCsrfToken(Security::generateCsrfToken('sid', self::KEY_K), 'sid', self::KEY_K), 'now by default');
    }

    public function testACsrfTokenSurvivesAKeyRotation(): void
    {
        $old = Security::generateCsrfToken('sid', self::KEY_K, self::NOW);

        self::assertTrue(Security::verifyCsrfToken($old, 'sid', new Keyring(self::KEY_Z, self::KEY_K), now: self::NOW + 1));
        self::assertFalse(Security::verifyCsrfToken($old, 'sid', new Keyring(self::KEY_Z), now: self::NOW + 1));
    }

    /** A CSRF token is not a signed token of any purpose, and the reverse. */
    public function testCsrfAndSignedTokensDoNotCross(): void
    {
        $csrf = Security::generateCsrfToken('sid', self::KEY_K, self::NOW);
        foreach (['csrf', 'csrf-token', 'sid', 'session'] as $purpose) {
            self::assertNull(Security::verifyToken($csrf, self::KEY_K, $purpose, self::NOW));
        }
        $signed = Security::signToken(['n' => 'x'], self::KEY_K, 'csrf', 3600, self::NOW);
        self::assertFalse(Security::verifyCsrfToken($signed, 'sid', self::KEY_K, now: self::NOW));
        self::assertFalse(Security::verifyCsrfToken(Security::generateFormToken(self::KEY_K, 'csrf', self::NOW), 'sid', self::KEY_K, now: self::NOW + 10));
    }

    /** @return array<string, array{0: mixed}> */
    public static function malformedCsrfTokens(): array
    {
        return [
            'null' => [null], 'empty' => [''], 'int' => [0], 'array' => [[]], 'garbage' => ['v1.x.y.z'],
            'huge' => [str_repeat('a', 100_000)], 'the vector token' => [self::VECTOR_TOKEN],
        ];
    }

    #[DataProvider('malformedCsrfTokens')]
    public function testAMalformedCsrfTokenIsFalseWithoutAnException(mixed $token): void
    {
        self::assertFalse(Security::verifyCsrfToken($token, 'sid', self::KEY_K, now: self::NOW));
    }

    /** @return array<string, array{0: callable(): mixed}> */
    public static function csrfMistakes(): array
    {
        $k = self::KEY_K;

        return [
            'empty session id'          => [static fn () => Security::generateCsrfToken('', $k)],
            'verify: empty session id'  => [static fn () => Security::verifyCsrfToken('x', '', $k)],
            'short key'                 => [static fn () => Security::generateCsrfToken('sid', 'short')],
            'verify: short key'         => [static fn () => Security::verifyCsrfToken('x', 'sid', 'short')],
            'max age 0'                 => [static fn () => Security::verifyCsrfToken('x', 'sid', $k, 0)],
            'max age over one week'     => [static fn () => Security::verifyCsrfToken('x', 'sid', $k, 604801)],
            'negative now'              => [static fn () => Security::generateCsrfToken('sid', $k, -1)],
            'verify: negative now'      => [static fn () => Security::verifyCsrfToken('x', 'sid', $k, 60, -1)],
        ];
    }

    #[DataProvider('csrfMistakes')]
    public function testCsrfMistakesThrow(callable $call): void
    {
        $this->expectException(InvalidArgumentException::class);
        $call();
    }
}
