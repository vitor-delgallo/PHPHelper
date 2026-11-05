<?php

namespace VD\PHPHelper\Tests;

use InvalidArgumentException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use VD\PHPHelper\Keyring;
use VD\PHPHelper\Security;

/**
 * Opaque tokens (generateToken / isWellFormedToken) and short codes (generateNumericCode,
 * generateRecoveryCodes, normalizeCode). Client input is answered with false or ""; only the
 * caller's mistakes throw.
 */
final class SecurityOpaqueTokenTest extends TestCase
{
    private const KEY_K = 'kkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkk';
    private const KEY_Z = 'zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz';
    private const BASE62 = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';
    private const CROCKFORD = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';

    /** The checksum recipe as a scanner would implement it, independently of the library. */
    private static function checksum(string $text): string
    {
        $crc = crc32($text);
        $out = '';
        for ($i = 0; $i < 6; $i++) {
            $out = self::BASE62[$crc % 62] . $out;
            $crc = intdiv($crc, 62);
        }

        return $out;
    }

    /** Base62 text back to big-endian bytes (schoolbook, independent of the library). */
    private static function base62ToBytes(string $text, int $bytes): ?string
    {
        $number = array_fill(0, $bytes, 0);
        foreach (str_split($text) as $char) {
            $carry = strpos(self::BASE62, $char);
            for ($i = $bytes - 1; $i >= 0; $i--) {
                $value = $number[$i] * 62 + $carry;
                $number[$i] = $value & 0xFF;
                $carry = $value >> 8;
            }
            if ($carry !== 0) {
                return null; // does not fit in $bytes bytes
            }
        }

        return pack('C*', ...$number);
    }

    // ---------------------------------------------------------------------------------------
    // generateToken / isWellFormedToken
    // ---------------------------------------------------------------------------------------

    /** @return array<string, array{0: int, 1: int}> bytes => random characters */
    public static function tokenSizes(): array
    {
        return ['16 bytes' => [16, 22], '20 bytes' => [20, 27], '32 bytes' => [32, 43], '48 bytes' => [48, 65], '64 bytes' => [64, 86]];
    }

    #[DataProvider('tokenSizes')]
    public function testATokenIsPrefixRandomAndChecksumAtAFixedLength(int $bytes, int $randomChars): void
    {
        for ($i = 0; $i < 50; $i++) {
            $token = Security::generateToken('pat_', $bytes);

            self::assertMatchesRegularExpression('/\Apat_[0-9A-Za-z]{' . ($randomChars + 6) . '}\z/', $token);
            $random = substr($token, 4, $randomChars);
            self::assertSame(self::checksum('pat_' . $random), substr($token, -6), 'CRC-32 of prefix + random, base62');
            self::assertNotNull(self::base62ToBytes($random, $bytes), 'the random part is a number below 256^bytes');
            self::assertTrue(Security::isWellFormedToken($token, 'pat_', $bytes));
        }
    }

    public function testTheDefaultsAreNoPrefixAnd32Bytes(): void
    {
        $token = Security::generateToken();

        self::assertSame(49, strlen($token));
        self::assertTrue(Security::isWellFormedToken($token));
        self::assertNotSame($token, Security::generateToken());
    }

    /** All 128 bits are used: no prefix of the random part is fixed, and short values are left-padded. */
    public function testTheRandomPartCoversTheWholeRange(): void
    {
        $firstChars = [];
        for ($i = 0; $i < 400; $i++) {
            $firstChars[substr(Security::generateToken('', 16), 0, 1)] = true;
        }
        // 2^128 - 1 in base62 is "7n42DGM5Tflk9n8mt7Fhc7" (22 digits): the first digit of a
        // random 16-byte value is 0..7 (each about 1 time in 8), so a value with leading zero
        // digits was left-padded, not shortened.
        $chars = array_map('strval', array_keys($firstChars));
        sort($chars);

        self::assertSame(['0', '1', '2', '3', '4', '5', '6', '7'], $chars);
    }

    public function testTheLargestRandomPartIsAcceptedAndOneMoreIsNot(): void
    {
        // 2^128 - 1 in base62, and 2^128 (the max + 1, still 22 digits).
        $max = '7n42DGM5Tflk9n8mt7Fhc7';
        self::assertSame(str_repeat("\xFF", 16), self::base62ToBytes($max, 16));
        self::assertTrue(Security::isWellFormedToken('x_' . $max . self::checksum('x_' . $max), 'x_', 16));

        $over = '7n42DGM5Tflk9n8mt7Fhc8';
        self::assertNull(self::base62ToBytes($over, 16));
        self::assertFalse(Security::isWellFormedToken('x_' . $over . self::checksum('x_' . $over), 'x_', 16), 'right checksum, impossible value');
        $zzz = str_repeat('z', 22);
        self::assertFalse(Security::isWellFormedToken('x_' . $zzz . self::checksum('x_' . $zzz), 'x_', 16));

        $zero = str_repeat('0', 22);
        self::assertTrue(Security::isWellFormedToken('x_' . $zero . self::checksum('x_' . $zero), 'x_', 16), 'all-zero bytes, fully padded');
    }

    public function testEverySingleCharacterChangeIsCaught(): void
    {
        $token = Security::generateToken('app_live_');
        for ($i = 0; $i < strlen($token); $i++) {
            foreach (['0', 'Z', 'a', 'z'] as $replacement) {
                if ($token[$i] === $replacement) {
                    continue;
                }
                $typo = substr_replace($token, $replacement, $i, 1);
                self::assertFalse(Security::isWellFormedToken($typo, 'app_live_'), "position {$i} -> {$replacement}");
            }
        }
    }

    /** @return array<string, array{0: mixed}> */
    public static function malformedTokens(): array
    {
        $good = 'pat_' . str_repeat('A', 43);
        $good .= self::checksum($good);

        return [
            'null'                => [null],
            'int'                 => [123],
            'array'               => [[$good]],
            'object'              => [new \stdClass()],
            'empty'               => [''],
            'prefix only'         => ['pat_'],
            'no prefix'           => [substr($good, 4)],
            'other prefix'        => ['pak_' . substr($good, 4)],
            'prefix case'         => ['PAT_' . substr($good, 4)],
            'one char short'      => [substr($good, 0, -1)],
            'one char long'       => [$good . 'A'],
            'trailing newline'    => [$good . "\n"],
            'leading space'       => [' ' . $good],
            'hyphen in body'      => ['pat_' . str_repeat('A', 42) . '-' . substr($good, -6)],
            'underscore in body'  => ['pat_' . str_repeat('A', 42) . '_' . substr($good, -6)],
            'non-ASCII'           => ['pat_' . str_repeat('A', 41) . "\u{00C9}" . substr($good, -6)],
            'NUL byte'            => ['pat_' . str_repeat('A', 42) . "\0" . substr($good, -6)],
            'checksum case'       => [substr($good, 0, -6) . strtoupper(substr($good, -6))],   // "0Hft3j" -> "0HFT3J"
            'huge'                => [str_repeat('A', 1_000_000)],
        ];
    }

    #[DataProvider('malformedTokens')]
    public function testAMalformedTokenIsFalseWithoutAnException(mixed $token): void
    {
        self::assertFalse(Security::isWellFormedToken($token, 'pat_'));
    }

    public function testTheWellFormedControlOfTheProviderIsWellFormed(): void
    {
        $good = 'pat_' . str_repeat('A', 43);

        self::assertTrue(Security::isWellFormedToken($good . self::checksum($good), 'pat_'));
    }

    public function testATokenOfAnotherSizeIsNotWellFormed(): void
    {
        $token = Security::generateToken('', 48);

        self::assertTrue(Security::isWellFormedToken($token, '', 48));
        self::assertFalse(Security::isWellFormedToken($token));
        self::assertFalse(Security::isWellFormedToken($token, '', 64));
    }

    /** @return array<string, array{0: callable(): mixed}> */
    public static function tokenCallerMistakes(): array
    {
        return [
            'prefix with a hyphen'        => [static fn () => Security::generateToken('my-app_')],
            'prefix with a space'         => [static fn () => Security::generateToken('my app')],
            'prefix with non-ASCII'       => [static fn () => Security::generateToken("caf\u{00E9}_")],
            'prefix of 33 characters'     => [static fn () => Security::generateToken(str_repeat('p', 33))],
            '15 bytes'                    => [static fn () => Security::generateToken('', 15)],
            '65 bytes'                    => [static fn () => Security::generateToken('', 65)],
            'verify: bad prefix'          => [static fn () => Security::isWellFormedToken('garbage', 'a.b')],
            'verify: 15 bytes'            => [static fn () => Security::isWellFormedToken('garbage', '', 15)],
            'verify: 65 bytes'            => [static fn () => Security::isWellFormedToken(null, '', 65)],
        ];
    }

    #[DataProvider('tokenCallerMistakes')]
    public function testTheCallersMistakesThrow(callable $call): void
    {
        $this->expectException(InvalidArgumentException::class);
        $call();
    }

    public function testTheBoundariesAreAccepted(): void
    {
        $prefix = str_repeat('P', 31) . '_';

        self::assertTrue(Security::isWellFormedToken(Security::generateToken($prefix, 16), $prefix, 16));
        self::assertTrue(Security::isWellFormedToken(Security::generateToken('', 64), '', 64));
    }

    /** The storage recipe of the docblock: the keyed hash of the token, found again after a rotation. */
    public function testATokenIsStoredAsItsKeyedHashAndFoundDuringARotation(): void
    {
        $token = Security::generateToken('pat_');
        $stored = Security::generateSearchHash($token, self::KEY_K, 'api-token');

        self::assertStringNotContainsString(substr($token, 4, 20), $stored);
        self::assertNotSame(hash('sha256', $token), $stored, 'keyed, not a plain hash');
        self::assertContains($stored, Security::generateSearchHashes($token, new Keyring(self::KEY_Z, self::KEY_K), 'api-token'));
        self::assertNotSame($stored, Security::generateSearchHash($token, self::KEY_K, 'reset-token'), 'one salt per kind of token');
    }

    // ---------------------------------------------------------------------------------------
    // generateNumericCode
    // ---------------------------------------------------------------------------------------

    public function testANumericCodeHasExactlyItsDigits(): void
    {
        foreach ([4, 6, 8, 10] as $digits) {
            for ($i = 0; $i < 50; $i++) {
                self::assertMatchesRegularExpression('/\A[0-9]{' . $digits . '}\z/', Security::generateNumericCode($digits));
            }
        }
        self::assertSame(6, strlen(Security::generateNumericCode()));
    }

    /** Uniform over the whole range, leading zeros included (zero-padded, not dropped). */
    public function testNumericCodesAreUniformAndZeroPadded(): void
    {
        $firstDigits = array_fill(0, 10, 0);
        for ($i = 0; $i < 5000; $i++) {
            $firstDigits[(int) Security::generateNumericCode(4)[0]]++;
        }

        foreach ($firstDigits as $digit => $count) {
            // Expected 500 each; 300..700 is more than 9 standard deviations wide.
            self::assertGreaterThan(300, $count, "first digit {$digit}");
            self::assertLessThan(700, $count, "first digit {$digit}");
        }
    }

    #[DataProvider('numericCodeBounds')]
    public function testANumericCodeLengthOutOfRangeThrows(int $digits): void
    {
        $this->expectException(InvalidArgumentException::class);
        Security::generateNumericCode($digits);
    }

    /** @return array<string, array{0: int}> */
    public static function numericCodeBounds(): array
    {
        return ['3' => [3], '11' => [11], '0' => [0], 'negative' => [-6]];
    }

    // ---------------------------------------------------------------------------------------
    // generateRecoveryCodes
    // ---------------------------------------------------------------------------------------

    public function testTheDefaultBatchIsTenGroupedCrockfordCodes(): void
    {
        $codes = Security::generateRecoveryCodes();

        self::assertCount(10, $codes);
        self::assertTrue(array_is_list($codes));
        self::assertSame($codes, array_values(array_unique($codes)));
        foreach ($codes as $code) {
            self::assertIsString($code);
            self::assertMatchesRegularExpression('/\A[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}\z/', $code);
        }
    }

    public function testCodesUseEveryCrockfordCharacterAndNoConfusable(): void
    {
        $seen = [];
        foreach (Security::generateRecoveryCodes(100, 32, 0) as $code) {
            foreach (str_split($code) as $char) {
                $seen[$char] = true;
            }
        }
        $chars = array_map('strval', array_keys($seen));
        sort($chars);

        self::assertSame(str_split(self::CROCKFORD), $chars, '3200 draws cover all 32 characters, and only them (no I, L, O, U)');
    }

    /** @return array<string, array{0: int, 1: int, 2: string}> */
    public static function groupings(): array
    {
        return [
            'no grouping'          => [8, 0, '/\A[0-9A-Z]{8}\z/'],
            'group of the length'  => [8, 8, '/\A[0-9A-Z]{8}\z/'],
            'group over length'    => [8, 20, '/\A[0-9A-Z]{8}\z/'],
            'uneven groups'        => [8, 3, '/\A[0-9A-Z]{3}-[0-9A-Z]{3}-[0-9A-Z]{2}\z/'],
            '12 in groups of 4'    => [12, 4, '/\A[0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4}\z/'],
            'groups of 1'          => [8, 1, '/\A([0-9A-Z]-){7}[0-9A-Z]\z/'],
            'longest'              => [32, 0, '/\A[0-9A-Z]{32}\z/'],
        ];
    }

    #[DataProvider('groupings')]
    public function testTheGroupingFollowsGroupSize(int $length, int $groupSize, string $pattern): void
    {
        foreach (Security::generateRecoveryCodes(5, $length, $groupSize) as $code) {
            self::assertMatchesRegularExpression($pattern, $code);
        }
    }

    public function testAFullBatchIsUnique(): void
    {
        $codes = Security::generateRecoveryCodes(100);

        self::assertCount(100, $codes);
        self::assertCount(100, array_unique($codes));
    }

    /** @return array<string, array{0: int, 1: int, 2: int}> */
    public static function recoveryCodeBounds(): array
    {
        return [
            'no codes'          => [0, 8, 4],
            '101 codes'         => [101, 8, 4],
            '7 characters'      => [10, 7, 4],
            '33 characters'     => [10, 33, 4],
            'negative group'    => [10, 8, -1],
        ];
    }

    #[DataProvider('recoveryCodeBounds')]
    public function testRecoveryCodeBoundsAreValidated(int $count, int $length, int $groupSize): void
    {
        $this->expectException(InvalidArgumentException::class);
        Security::generateRecoveryCodes($count, $length, $groupSize);
    }

    // ---------------------------------------------------------------------------------------
    // normalizeCode
    // ---------------------------------------------------------------------------------------

    /** @return array<string, array{0: mixed, 1: string}> */
    public static function normalizations(): array
    {
        return [
            'grouped, lowercase, padded' => [" 7kq2-mz9f\n", '7KQ2MZ9F'],
            'already normal'             => ['7KQ2MZ9F', '7KQ2MZ9F'],
            'numeric with a space'       => ['123 456', '123456'],
            'numeric unchanged'          => ['004217', '004217'],
            'O to 0'                     => ['O0o', '000'],
            'I and L to 1'               => ['IiLl1', '11111'],
            'tabs and CR/LF'             => ["\t12\r\n34\t", '1234'],
            'no-break space'             => ["123\u{00A0}456", '123456'],
            'en dash'                    => ["7KQ2\u{2013}MZ9F", '7KQ2MZ9F'],
            'Unicode hyphen'             => ["7KQ2\u{2010}MZ9F", '7KQ2MZ9F'],
            'minus sign'                 => ["7KQ2\u{2212}MZ9F", '7KQ2MZ9F'],
            'U is a letter like others'  => ['u7', 'U7'],
            'punctuation is garbage'     => ['ab*c', ''],
            'non-ASCII letter is garbage' => ["\u{00E9}a", ''],
            'empty'                      => ['', ''],
            'only separators'            => [' - - ', ''],
            '256 bytes'                  => [str_repeat('a', 256), str_repeat('A', 256)],
            '257 bytes'                  => [str_repeat('a', 257), ''],
            'huge'                       => [str_repeat('1', 1_000_000), ''],
            'null'                       => [null, ''],
            'int'                        => [123456, ''],
            'float'                      => [1.5, ''],
            'array'                      => [['123456'], ''],
            'object'                     => [new \stdClass(), ''],
            'bool'                       => [true, ''],
        ];
    }

    #[DataProvider('normalizations')]
    public function testNormalizeCode(mixed $input, string $expected): void
    {
        self::assertSame($expected, Security::normalizeCode($input));
    }

    public function testInvalidUtf8DoesNotThrow(): void
    {
        self::assertSame('', Security::normalizeCode("a\xFFb"));
    }

    /** @return array<string, array{0: string}> */
    public static function garbageCodes(): array
    {
        return [
            'markup'                => ['<script>alert(1)</script>'],
            'invalid UTF-8'         => ["12\xFF34"],
            'NUL bytes'             => ["\0\0\0"],
            'a NUL inside a code'   => ["123\x00456"],
            'punctuation'           => ['!!!***'],
            'non-ASCII letters'     => ["\u{00E9}\u{00E8}"],
            'SQL'                   => ['DROP TABLE x;'],
            'a dot'                 => ['123.456'],
            'an underscore'         => ['123_456'],
            'a slash'               => ['7KQ2/MZ9F'],
            'fullwidth digits'      => ["\u{FF11}\u{FF12}\u{FF13}\u{FF14}\u{FF15}\u{FF16}"],
            'Arabic-Indic digits'   => ["\u{0661}\u{0662}\u{0663}\u{0664}\u{0665}\u{0666}"],
            'zero-width space'      => ["123\u{200B}456"],
            'DEL'                   => ["123\x7F456"],
            'a control character'   => ["123\x01456"],
            'a lone UTF-8 byte'     => ["\xC3"],
        ];
    }

    /**
     * Regression (review finding F05): normalizeCode() is documented to give "" for garbage, but
     * gave back anything that was a string of at most 256 bytes ("<script>" became "<SCR1PT>"), so
     * the documented "refuse an empty code before the lookup" guard never fired for garbage.
     */
    #[DataProvider('garbageCodes')]
    public function testGarbageNormalizesToTheEmptyString(string $input): void
    {
        self::assertSame('', Security::normalizeCode($input));
    }

    /** Whatever comes back non-empty is made only of 0-9 and A-Z. */
    public function testANonEmptyResultHasOnlyDigitsAndUppercaseLetters(): void
    {
        for ($i = 0; $i < 2000; $i++) {
            $result = Security::normalizeCode(random_bytes(random_int(1, 12)));
            self::assertMatchesRegularExpression('/\A[0-9A-Z]*\z/', $result);
        }
        // Every single byte between two digits: an ASCII letter or digit is kept, a separator is
        // removed, and any other byte makes the whole input garbage.
        for ($byte = 0; $byte < 256; $byte++) {
            $char = chr($byte);
            $expected = match (true) {
                preg_match('/[0-9A-Za-z]/', $char) === 1                              => '12' . strtr(strtoupper($char), 'OIL', '011') . '34',
                in_array($char, [' ', "\t", "\n", "\r", "\v", "\f", '-'], true) => '1234',
                default                                                          => '',
            };
            self::assertSame($expected, Security::normalizeCode("12{$char}34"), sprintf('byte 0x%02X', $byte));
        }
    }

    /** What the user types matches what was stored, through normalizeCode() and a keyed hash. */
    public function testATypedRecoveryCodeMatchesTheStoredOne(): void
    {
        foreach (Security::generateRecoveryCodes(20) as $code) {
            $stored = Security::generateSearchHash(Security::normalizeCode($code), self::KEY_K, 'recovery-code');
            $typed = strtolower(str_replace('-', ' ', $code));

            self::assertSame($stored, Security::generateSearchHash(Security::normalizeCode($typed), self::KEY_K, 'recovery-code'));
            self::assertSame(Security::normalizeCode($code), Security::normalizeCode(Security::normalizeCode($code)), 'idempotent');
        }
    }
}
