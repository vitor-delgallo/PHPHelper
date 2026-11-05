<?php

namespace VD\PHPHelper\Tests;

use InvalidArgumentException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use VD\PHPHelper\Parser;
use VD\PHPHelper\Security;

/**
 * TOTP (RFC 6238): generateTotpSecret, totpUri, totpCode, verifyTotp. The RFC 6238 Appendix B
 * vectors for SHA-1, SHA-256 and SHA-512, and RFC 4226 Appendix D (HOTP) through a 1-second period.
 */
final class SecurityTotpTest extends TestCase
{
    /** The RFC 6238 seeds: ASCII "1234567890" repeated to 20, 32 and 64 bytes. */
    private const SEEDS = [
        'sha1'   => '12345678901234567890',
        'sha256' => '12345678901234567890123456789012',
        'sha512' => '1234567890123456789012345678901234567890123456789012345678901234',
    ];

    /** base32 of the 20-byte SHA-1 seed. */
    private const SECRET = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';

    private static function secret(string $algorithm): string
    {
        return Parser::base32Encode(self::SEEDS[$algorithm]);
    }

    /** @return array<string, array{0: int, 1: string, 2: string}> RFC 6238 Appendix B */
    public static function rfc6238Vectors(): array
    {
        $table = [
            59          => ['94287082', '46119246', '90693936'],
            1111111109  => ['07081804', '68084774', '25091201'],
            1111111111  => ['14050471', '67062674', '99943326'],
            1234567890  => ['89005924', '91819424', '93441116'],
            2000000000  => ['69279037', '90698825', '38618901'],
            20000000000 => ['65353130', '77737706', '47863826'],
        ];
        $cases = [];
        foreach ($table as $time => $codes) {
            foreach (['sha1', 'sha256', 'sha512'] as $i => $algorithm) {
                $cases["{$algorithm} at {$time}"] = [$time, $algorithm, $codes[$i]];
            }
        }

        return $cases;
    }

    #[DataProvider('rfc6238Vectors')]
    public function testTheRfc6238Vectors(int $time, string $algorithm, string $expected): void
    {
        $options = ['algorithm' => $algorithm, 'digits' => 8];

        self::assertSame($expected, Security::totpCode(self::secret($algorithm), $time, $options));
        self::assertSame(intdiv($time, 30), Security::verifyTotp($expected, self::secret($algorithm), 0, null, $time, $options));
    }

    /** RFC 4226 Appendix D: HOTP is TOTP with a 1-second step, the counter being the time. */
    public function testTheRfc4226HotpVectors(): void
    {
        $expected = ['755224', '287082', '359152', '969429', '338314', '254676', '287922', '162583', '399871', '520489'];

        foreach ($expected as $counter => $code) {
            self::assertSame($code, Security::totpCode(self::SECRET, $counter, ['period' => 1]), "counter {$counter}");
        }
    }

    public function testTheDefaultsAreSha1SixDigitsThirtySeconds(): void
    {
        // RFC 4226 counter 1 is 287082; at t = 59 the 30-second step is 1.
        self::assertSame('287082', Security::totpCode(self::SECRET, 59));
        self::assertSame('287082', Security::totpCode(self::SECRET, 30));
        self::assertSame('755224', Security::totpCode(self::SECRET, 29));
        self::assertSame(Security::totpCode(self::SECRET, time()), Security::totpCode(self::SECRET));
    }

    public function testTheSecretIsReadCaseInsensitivelyWithOptionalPadding(): void
    {
        $padded = Parser::base32Encode(self::SEEDS['sha512'], true);   // 64 bytes: 103 chars + padding

        self::assertSame('287082', Security::totpCode(strtolower(self::SECRET), 59));
        self::assertSame('90693936', Security::totpCode($padded, 59, ['algorithm' => 'SHA512', 'digits' => 8]));
    }

    public function testAnAlgorithmNameIsCaseInsensitive(): void
    {
        self::assertSame('46119246', Security::totpCode(self::secret('sha256'), 59, ['algorithm' => 'SHA256', 'digits' => 8]));
    }

    // ---------------------------------------------------------------------------------------
    // verifyTotp: window and replay
    // ---------------------------------------------------------------------------------------

    public function testTheWindowAcceptsNeighbouringStepsOnly(): void
    {
        $now = 1_800_000_015;
        $step = intdiv($now, 30);
        $code = static fn (int $s): string => Security::totpCode(self::SECRET, $s * 30);

        self::assertSame($step, Security::verifyTotp($code($step), self::SECRET, 1, null, $now));
        self::assertSame($step - 1, Security::verifyTotp($code($step - 1), self::SECRET, 1, null, $now), 'one step behind');
        self::assertSame($step + 1, Security::verifyTotp($code($step + 1), self::SECRET, 1, null, $now), 'one step ahead');
        self::assertFalse(Security::verifyTotp($code($step - 2), self::SECRET, 1, null, $now), 'two steps behind');
        self::assertFalse(Security::verifyTotp($code($step + 2), self::SECRET, 1, null, $now), 'two steps ahead');
        self::assertSame($step - 2, Security::verifyTotp($code($step - 2), self::SECRET, 2, null, $now), 'a wider window');
        self::assertFalse(Security::verifyTotp($code($step - 1), self::SECRET, 0, null, $now), 'window 0: the current step only');
        self::assertSame($step - 10, Security::verifyTotp($code($step - 10), self::SECRET, 10, null, $now), 'the widest window');
    }

    public function testACodeIsAcceptedOnceThenRefused(): void
    {
        $now = 1_800_000_015;
        $code = Security::totpCode(self::SECRET, $now);

        $step = Security::verifyTotp($code, self::SECRET, 1, null, $now);
        self::assertIsInt($step);
        self::assertFalse(Security::verifyTotp($code, self::SECRET, 1, $step, $now), 'the same code again');
        self::assertFalse(Security::verifyTotp($code, self::SECRET, 1, $step, $now + 20), 'still within the window');
        self::assertFalse(
            Security::verifyTotp(Security::totpCode(self::SECRET, $now - 30), self::SECRET, 1, $step, $now),
            'an older code, though inside the window'
        );

        $next = Security::totpCode(self::SECRET, $now + 30);
        self::assertSame($step + 1, Security::verifyTotp($next, self::SECRET, 1, $step, $now + 30), 'the next code works');
        self::assertSame($step + 1, Security::verifyTotp($next, self::SECRET, 1, $step - 5, $now + 30), 'an older last step is no obstacle');
    }

    public function testStepsBeforeTheEpochAreNotTried(): void
    {
        self::assertSame(0, Security::verifyTotp('755224', self::SECRET, 1, null, 0));
        self::assertSame(1, Security::verifyTotp('287082', self::SECRET, 1, null, 0), 'one step ahead of t = 0');
        self::assertSame(0, Security::verifyTotp('755224', self::SECRET, 1, -1, 5), 'a negative last step');
    }

    /**
     * Regression (review finding F03): a $now near PHP_INT_MAX made the step loop overflow into
     * floats, and hotp(int) raised a \TypeError. $now is bounded to 0..999999999999; up to the
     * bound, the widest window at a 1-second period still works.
     */
    public function testTheLatestNowIsAcceptedWithTheWidestWindow(): void
    {
        $now = 999_999_999_999;
        $code = Security::totpCode(self::SECRET, $now + 10, ['period' => 1]);

        self::assertSame($now + 10, Security::verifyTotp($code, self::SECRET, 10, null, $now, ['period' => 1]));
        self::assertSame(intdiv($now, 30), Security::verifyTotp(Security::totpCode(self::SECRET, $now), self::SECRET, 1, null, $now));
        self::assertSame(1, preg_match('/\A[0-9]{6}\z/', Security::totpCode(self::SECRET, PHP_INT_MAX, ['period' => 1])), 'totpCode() only divides: any time >= 0');
    }

    /** @return array<string, array{0: int, 1: int}> $now past the bound, period */
    public static function timesPastTheBound(): array
    {
        return [
            'one past the bound'       => [1_000_000_000_000, 30],
            'PHP_INT_MAX, period 1'    => [PHP_INT_MAX, 1],
            'PHP_INT_MAX, period 30'   => [PHP_INT_MAX, 30],
            'PHP_INT_MAX - 5, period 1' => [PHP_INT_MAX - 5, 1],
        ];
    }

    #[DataProvider('timesPastTheBound')]
    public function testANowPastTheBoundIsAnInvalidArgumentNotATypeError(int $now, int $period): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('999999999999');
        Security::verifyTotp('000000', self::SECRET, 1, null, $now, ['period' => $period]);
    }

    // ---------------------------------------------------------------------------------------
    // verifyTotp: what the client sends
    // ---------------------------------------------------------------------------------------

    /** @return array<string, array{0: mixed}> Accepted spellings of 287082 (t = 59, step 1) */
    public static function acceptedSpellings(): array
    {
        return [
            'plain'             => ['287082'],
            'grouped'           => ['287 082'],
            'spaced out'        => [' 2 8 7 0 8 2 '],
            'tab and newline'   => ["\t287082\r\n"],
            'int'               => [287082],
        ];
    }

    #[DataProvider('acceptedSpellings')]
    public function testSpacesAreToleratedAndAnIntIsTheNumberItIs(mixed $code): void
    {
        self::assertSame(1, Security::verifyTotp($code, self::SECRET, 0, null, 59));
    }

    /** A JSON number has lost its leading zero: 7081804 is "07081804". */
    public function testAnIntCodeIsLeftPadded(): void
    {
        $options = ['digits' => 8];

        self::assertSame(intdiv(1111111109, 30), Security::verifyTotp(7081804, self::secret('sha1'), 0, null, 1111111109, $options));
        self::assertSame(intdiv(1111111109, 30), Security::verifyTotp('07081804', self::secret('sha1'), 0, null, 1111111109, $options));
        self::assertFalse(Security::verifyTotp('7081804', self::secret('sha1'), 0, null, 1111111109, $options), 'a string must have every digit');
    }

    /** @return array<string, array{0: mixed}> */
    public static function malformedCodes(): array
    {
        return [
            'null'                 => [null],
            'empty'                => [''],
            'only spaces'          => ['      '],
            'too short'            => ['28708'],
            'too long'             => ['2870820'],
            'a letter'             => ['28708a'],
            'hyphen'               => ['287-082'],
            'dot'                  => ['287.082'],
            'plus sign'            => ['+287082'],
            'fullwidth digits'     => ["\u{FF12}\u{FF18}\u{FF17}\u{FF10}\u{FF18}\u{FF12}"],
            'arabic-indic digits'  => ["\u{0662}\u{0668}\u{0667}\u{0660}\u{0668}\u{0662}"],
            'no-break space'       => ["287\u{00A0}082"],
            'NUL byte'             => ["287082\0"],
            'float'                => [287082.0],
            'bool'                 => [true],
            'array'                => [['287082']],
            'object'               => [new \stdClass()],
            'negative int'         => [-287082],
            'int too large'        => [1000000],
            'over 64 bytes'        => [str_repeat(' ', 59) . '287082'],
            'huge'                 => [str_repeat('2', 1_000_000)],
            'wrong code'           => ['287083'],
        ];
    }

    #[DataProvider('malformedCodes')]
    public function testAMalformedOrWrongCodeIsFalseWithoutAnException(mixed $code): void
    {
        self::assertFalse(Security::verifyTotp($code, self::SECRET, 1, null, 59));
    }

    // ---------------------------------------------------------------------------------------
    // generateTotpSecret / totpUri
    // ---------------------------------------------------------------------------------------

    public function testAGeneratedSecretIsUnpaddedBase32OfFreshBytes(): void
    {
        $secret = Security::generateTotpSecret();

        self::assertMatchesRegularExpression('/\A[A-Z2-7]{32}\z/', $secret);
        self::assertSame(20, strlen(Parser::base32Decode($secret)));
        self::assertNotSame($secret, Security::generateTotpSecret());
        self::assertSame(16, strlen(Parser::base32Decode(Security::generateTotpSecret(16))));
        self::assertSame(64, strlen(Parser::base32Decode(Security::generateTotpSecret(64))));
        self::assertMatchesRegularExpression('/\A[0-9]{6}\z/', Security::totpCode(Security::generateTotpSecret()));
    }

    #[DataProvider('secretSizesOutOfRange')]
    public function testASecretSizeOutOfRangeThrows(int $bytes): void
    {
        $this->expectException(InvalidArgumentException::class);
        Security::generateTotpSecret($bytes);
    }

    /** @return array<string, array{0: int}> */
    public static function secretSizesOutOfRange(): array
    {
        return ['15 bytes' => [15], '65 bytes' => [65], 'zero' => [0]];
    }

    public function testTheKeyUriOmitsTheDefaults(): void
    {
        self::assertSame(
            'otpauth://totp/Example%20Co:alice%40example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Example%20Co',
            Security::totpUri(self::SECRET, 'alice@example.com', 'Example Co')
        );
    }

    public function testTheKeyUriNamesNonDefaultParameters(): void
    {
        self::assertSame(
            'otpauth://totp/ACME:bob?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=ACME&algorithm=SHA256&digits=8&period=60',
            Security::totpUri(self::SECRET, 'bob', 'ACME', ['algorithm' => 'sha256', 'digits' => 8, 'period' => 60])
        );
        self::assertStringEndsWith('&algorithm=SHA512', Security::totpUri(self::SECRET, 'bob', 'ACME', ['algorithm' => 'SHA512']));
    }

    public function testTheKeyUriPercentEncodesAndCanonicalizesTheSecret(): void
    {
        $uri = Security::totpUri(strtolower(self::SECRET) . '', "Zoë O'Brien+1", 'A&B=C?/#');

        self::assertSame(
            "otpauth://totp/A%26B%3DC%3F%2F%23:Zo%C3%AB%20O%27Brien%2B1?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=A%26B%3DC%3F%2F%23",
            $uri
        );
        $parts = parse_url($uri);
        parse_str($parts['query'], $query);
        self::assertSame('A&B=C?/#', $query['issuer']);
        self::assertSame("A&B=C?/#:Zoë O'Brien+1", rawurldecode(ltrim($parts['path'], '/')));
    }

    /** @return array<string, array{0: string, 1: string}> */
    public static function invalidLabels(): array
    {
        return [
            'empty account'         => ['', 'ACME'],
            'empty issuer'          => ['bob', ''],
            'colon in account'      => ['bob:admin', 'ACME'],
            'colon in issuer'       => ['bob', 'AC:ME'],
            'newline in account'    => ["bob\n", 'ACME'],
            'NUL in issuer'         => ['bob', "AC\0ME"],
            'DEL in account'        => ["bob\x7F", 'ACME'],
            'invalid UTF-8'         => ["b\xFFob", 'ACME'],
        ];
    }

    #[DataProvider('invalidLabels')]
    public function testAnInvalidLabelThrows(string $account, string $issuer): void
    {
        $this->expectException(InvalidArgumentException::class);
        Security::totpUri(self::SECRET, $account, $issuer);
    }

    // ---------------------------------------------------------------------------------------
    // The caller's mistakes
    // ---------------------------------------------------------------------------------------

    /** @return array<string, array{0: callable(): mixed}> */
    public static function callerMistakes(): array
    {
        $s = self::SECRET;

        return [
            'secret: invalid character'   => [static fn () => Security::totpCode('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJ1', 0)],
            'secret: spaces'              => [static fn () => Security::totpCode('GEZD GNBV GY3T QOJQ GEZD GNBV GY3T QOJQ', 0)],
            'secret: 10 bytes (80 bits)'  => [static fn () => Security::totpCode('JBSWY3DPEHPK3PXP', 0)],
            'secret: 65 bytes'            => [static fn () => Security::totpCode(Parser::base32Encode(str_repeat('a', 65)), 0)],
            'secret: empty'               => [static fn () => Security::verifyTotp('123456', '')],
            'secret: bad, code garbage'   => [static fn () => Security::verifyTotp(null, 'not base32!')],
            'option: unknown key'         => [static fn () => Security::totpCode($s, 0, ['digit' => 6])],
            'option: md5'                 => [static fn () => Security::totpCode($s, 0, ['algorithm' => 'md5'])],
            'option: algorithm not string' => [static fn () => Security::totpCode($s, 0, ['algorithm' => 1])],
            'option: 5 digits'            => [static fn () => Security::totpCode($s, 0, ['digits' => 5])],
            'option: 9 digits'            => [static fn () => Security::verifyTotp('123456789', $s, 1, null, 0, ['digits' => 9])],
            'option: digits as string'    => [static fn () => Security::totpCode($s, 0, ['digits' => '6'])],
            'option: period 0'            => [static fn () => Security::totpCode($s, 0, ['period' => 0])],
            'option: period 3601'         => [static fn () => Security::totpUri($s, 'a', 'b', ['period' => 3601])],
            'option: period as float'     => [static fn () => Security::totpCode($s, 0, ['period' => 30.0])],
            'negative time'               => [static fn () => Security::totpCode($s, -1)],
            'verify: negative time'       => [static fn () => Security::verifyTotp('123456', $s, 1, null, -1)],
            'verify: negative window'     => [static fn () => Security::verifyTotp('123456', $s, -1)],
            'verify: window 11'           => [static fn () => Security::verifyTotp('123456', $s, 11)],
            'uri: bad secret'             => [static fn () => Security::totpUri('????', 'a', 'b')],
        ];
    }

    /** The caller's mistakes throw, even when the code would have been refused anyway. */
    #[DataProvider('callerMistakes')]
    public function testTheCallersMistakesThrow(callable $call): void
    {
        $this->expectException(InvalidArgumentException::class);
        $call();
    }

    public function testTheSecretNeverAppearsInAnExceptionMessage(): void
    {
        try {
            Security::totpCode('GEZDGNBVGY3TQOJQGEZDGNBV1Y3TQOJQ', 0);
            self::fail('expected an exception');
        } catch (InvalidArgumentException $e) {
            self::assertStringNotContainsString('GEZDGNBV', $e->getMessage());
            self::assertStringNotContainsString('GEZDGNBV', (string) $e->getPrevious()?->getMessage());
        }
    }
}
