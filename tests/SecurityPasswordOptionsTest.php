<?php

namespace VD\PHPHelper\Tests;

use InvalidArgumentException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use VD\PHPHelper\Security;

/**
 * Security::encryptPassword() cost options and Security::passwordNeedsRehash(). Costs are kept low
 * here (the 7168 KiB floor with one pass) so the suite stays fast; they are not a recommendation.
 */
final class SecurityPasswordOptionsTest extends TestCase
{
    private const CHEAP = ['memory_cost' => 7168, 'time_cost' => 1, 'threads' => 1];

    protected function setUp(): void
    {
        if (!defined('PASSWORD_ARGON2ID')) {
            self::markTestSkipped('This PHP build has no Argon2 support.');
        }
    }

    /** [] is exactly the former behavior: PHP's default Argon2id costs. */
    public function testNoOptionsKeepsPhpsDefaultCosts(): void
    {
        $info = password_get_info(Security::encryptPassword('s3nha'));

        self::assertSame('argon2id', $info['algoName']);
        self::assertSame([
            'memory_cost' => PASSWORD_ARGON2_DEFAULT_MEMORY_COST,
            'time_cost'   => PASSWORD_ARGON2_DEFAULT_TIME_COST,
            'threads'     => PASSWORD_ARGON2_DEFAULT_THREADS,
        ], $info['options']);
    }

    public function testTheGivenCostsAreUsedAndTheHashVerifies(): void
    {
        $hash = Security::encryptPassword('s3nha', self::CHEAP);

        self::assertSame(self::CHEAP, password_get_info($hash)['options']);
        self::assertStringStartsWith('$argon2id$v=19$m=7168,t=1,p=1$', $hash);
        self::assertTrue(Security::verifyPassword('s3nha', $hash));
        self::assertFalse(Security::verifyPassword('S3nha', $hash));
    }

    public function testAMissingOptionKeepsItsDefault(): void
    {
        $info = password_get_info(Security::encryptPassword('s3nha', ['time_cost' => 1, 'memory_cost' => 8192]));

        self::assertSame(['memory_cost' => 8192, 'time_cost' => 1, 'threads' => PASSWORD_ARGON2_DEFAULT_THREADS], $info['options']);
    }

    public function testTheEmptyPasswordIsStillRefusedWithOptions(): void
    {
        $this->expectException(\Exception::class);
        $this->expectExceptionMessage('empty password');
        Security::encryptPassword('', self::CHEAP);
    }

    /** @return array<string, array{0: array}> */
    public static function invalidOptions(): array
    {
        return [
            'unknown key (typo)'          => [['memory' => 65536]],
            'unknown key: salt'           => [['salt' => 'abcdefghijklmnop']],
            'unknown key: cost (bcrypt)'  => [['cost' => 12]],
            'int key'                     => [[0 => 1024]],
            'string value'                => [['memory_cost' => '1024']],
            'float value'                 => [['time_cost' => 2.0]],
            'bool value'                  => [['threads' => true]],
            'null value'                  => [['time_cost' => null]],
            'memory below 8 KiB'          => [['memory_cost' => 7]],
            'memory below the floor'      => [['memory_cost' => 7167]],
            'memory 64 (MiB meant)'       => [['memory_cost' => 64]],
            'memory 19 (MiB meant)'       => [['memory_cost' => 19, 'time_cost' => 2]],
            'memory 1024'                 => [['memory_cost' => 1024, 'time_cost' => 1, 'threads' => 1]],
            'memory below 8 x threads'    => [['memory_cost' => 7999, 'threads' => 1000]],
            'memory zero'                 => [['memory_cost' => 0]],
            'memory negative'             => [['memory_cost' => -1]],
            'memory over 2^32 - 1'        => [['memory_cost' => 4294967296]],
            'time zero'                   => [['time_cost' => 0]],
            'time negative'               => [['time_cost' => -4]],
            'time over 2^32 - 1'          => [['time_cost' => 4294967296]],
            'threads zero'                => [['threads' => 0]],
            'threads negative'            => [['threads' => -1]],
            'threads over 2^24 - 1'       => [['threads' => 16777216]],
            'default memory, many threads' => [['threads' => 8193]], // 8 x 8193 > 65536
        ];
    }

    /** Neither PHP's \ValueError nor a silently ignored key gets through. */
    #[DataProvider('invalidOptions')]
    public function testInvalidOptionsThrowForEncryptPassword(array $options): void
    {
        $this->expectException(InvalidArgumentException::class);
        Security::encryptPassword('s3nha', $options);
    }

    #[DataProvider('invalidOptions')]
    public function testInvalidOptionsThrowForPasswordNeedsRehash(array $options): void
    {
        $hash = Security::encryptPassword('s3nha', self::CHEAP);

        $this->expectException(InvalidArgumentException::class);
        Security::passwordNeedsRehash($hash, $options);
    }

    /**
     * Regression (second review, R02): the stored hash is offline-guessable, and it sat in the
     * arguments of passwordNeedsRehash()'s frame when invalid costs (a site's pre-floor 4096 KiB)
     * threw, and of verifyPassword()'s on a TypeError: in getTrace(), in every error tracker that
     * records arguments. Both $hash parameters are #[\SensitiveParameter] now.
     */
    public function testTheStoredHashStaysOutOfExceptionTraces(): void
    {
        $hash = Security::encryptPassword('Correct-Horse-Battery-9', self::CHEAP);

        // The PHP default, and php.ini-development's; php.ini-production turns it on.
        $previous = ini_set('zend.exception_ignore_args', '0');
        try {
            try {
                Security::passwordNeedsRehash($hash, ['memory_cost' => 4096, 'time_cost' => 3]);
                self::fail('costs below the floor must be refused');
            } catch (InvalidArgumentException $e) {
                $logged = (string) $e . "\n" . print_r($e->getTrace(), true);

                self::assertStringContainsString('4096', print_r($e->getTrace(), true), 'control: the trace records the (non-sensitive) options');
                self::assertStringNotContainsString($hash, $logged);
                self::assertStringNotContainsString(substr($hash, -22), $logged, 'nor the digest alone');
            }

            try {
                Security::verifyPassword(null, $hash);
                self::fail('a null password is a TypeError');
            } catch (\TypeError $e) {
                $logged = (string) $e . "\n" . print_r($e->getTrace(), true);

                self::assertSame('verifyPassword', $e->getTrace()[0]['function'] ?? null);
                self::assertInstanceOf(\SensitiveParameterValue::class, $e->getTrace()[0]['args'][1] ?? null, 'control: the frame records its arguments');
                self::assertStringNotContainsString($hash, $logged);
                self::assertStringNotContainsString(substr($hash, -22), $logged, 'nor the digest alone');
            }
        } finally {
            if ($previous !== false) {
                ini_set('zend.exception_ignore_args', $previous);
            }
        }
    }

    public function testTheBoundariesAreAccepted(): void
    {
        self::assertTrue(Security::verifyPassword('pw', Security::encryptPassword('pw', ['memory_cost' => 7168, 'time_cost' => 1, 'threads' => 1])));
        self::assertTrue(Security::verifyPassword('pw', Security::encryptPassword('pw', ['memory_cost' => 7168, 'time_cost' => 1, 'threads' => 2])));
    }

    /** @return array<string, array{0: array}> The OWASP Password Storage Cheat Sheet's Argon2id profiles */
    public static function owaspProfiles(): array
    {
        return [
            '46 MiB, 1 pass'   => [['memory_cost' => 47104, 'time_cost' => 1, 'threads' => 1]],
            '19 MiB, 2 passes' => [['memory_cost' => 19456, 'time_cost' => 2, 'threads' => 1]],
            '12 MiB, 3 passes' => [['memory_cost' => 12288, 'time_cost' => 3, 'threads' => 1]],
            '9 MiB, 4 passes'  => [['memory_cost' => 9216, 'time_cost' => 4, 'threads' => 1]],
            '7 MiB, 5 passes'  => [['memory_cost' => 7168, 'time_cost' => 5, 'threads' => 1]],
        ];
    }

    #[DataProvider('owaspProfiles')]
    public function testEveryOwaspProfileIsAccepted(array $profile): void
    {
        $hash = Security::encryptPassword('s3nha', $profile);

        self::assertSame($profile, password_get_info($hash)['options']);
        self::assertTrue(Security::verifyPassword('s3nha', $hash));
        self::assertFalse(Security::passwordNeedsRehash($hash, $profile));
    }

    /** The floor, with its message: memory_cost is KiB, and 64 is not 64 MiB. */
    public function testMemoryBelowTheOwaspFloorIsRefusedWithAMessageAboutUnits(): void
    {
        try {
            Security::encryptPassword('s3nha', ['memory_cost' => 64]);
            self::fail('expected an exception');
        } catch (InvalidArgumentException $e) {
            self::assertStringContainsString('KiB', $e->getMessage());
            self::assertStringContainsString('7168', $e->getMessage());
            self::assertStringContainsString('65536', $e->getMessage());
        }
    }

    /**
     * BEHAVIOR CHANGE (kept on purpose): a second argument used to be silently ignored, so a
     * password_hash()-style call worked; it must now be an options array.
     */
    public function testASecondArgumentThatIsNotAnArrayIsATypeError(): void
    {
        $this->expectException(\TypeError::class);
        Security::encryptPassword('s3nha', PASSWORD_DEFAULT);
    }

    public function testADefaultHashNeedsNoRehashUnderTheDefaults(): void
    {
        $hash = Security::encryptPassword('s3nha');

        self::assertFalse(Security::passwordNeedsRehash($hash));
        self::assertFalse(Security::passwordNeedsRehash($hash, [
            'memory_cost' => PASSWORD_ARGON2_DEFAULT_MEMORY_COST,
            'time_cost'   => PASSWORD_ARGON2_DEFAULT_TIME_COST,
            'threads'     => PASSWORD_ARGON2_DEFAULT_THREADS,
        ]));
        self::assertTrue(Security::passwordNeedsRehash($hash, ['memory_cost' => PASSWORD_ARGON2_DEFAULT_MEMORY_COST * 2]), 'raised memory');
    }

    public function testDifferentCostsNeedARehashInEitherDirection(): void
    {
        $costs = ['memory_cost' => 8192, 'time_cost' => 2, 'threads' => 1];
        $hash = Security::encryptPassword('s3nha', $costs);

        self::assertFalse(Security::passwordNeedsRehash($hash, $costs));
        self::assertTrue(Security::passwordNeedsRehash($hash), 'the defaults are higher');
        self::assertTrue(Security::passwordNeedsRehash($hash, ['memory_cost' => 8192, 'time_cost' => 3, 'threads' => 1]));
        self::assertTrue(Security::passwordNeedsRehash($hash, ['memory_cost' => 7168, 'time_cost' => 2, 'threads' => 1]), 'lowered memory too');
        self::assertTrue(Security::passwordNeedsRehash($hash, ['memory_cost' => 8192, 'time_cost' => 1, 'threads' => 1]), 'lowered time too');
        self::assertTrue(Security::passwordNeedsRehash($hash, ['memory_cost' => 8192, 'time_cost' => 2, 'threads' => 2]));
    }

    /** @return array<string, array{0: string}> */
    public static function foreignHashes(): array
    {
        return [
            // Fixed literals: a provider runs before setUp() could skip on a build without Argon2.
            'bcrypt'     => ['$2y$04$Ps/AtT0JvpiLe5x3syD3/exEsdtoDVJNGjpxN6EXFo4Hl7xDaGkcW'],
            'argon2i'    => ['$argon2i$v=19$m=1024,t=1,p=1$QXREY1lXcjNKU3ozQTVmMA$8fzEMo/rtvAhqFFsb02fQw/stepZGpzRLAPpg/B3eTI'],
            'md5'        => [md5('s3nha')],
            'empty'      => [''],
            'garbage'    => ['not a hash'],
        ];
    }

    /** A legacy or foreign hash always needs replacing, whatever the options. */
    #[DataProvider('foreignHashes')]
    public function testANonArgon2idHashNeedsARehash(string $hash): void
    {
        self::assertTrue(Security::passwordNeedsRehash($hash));
        self::assertTrue(Security::passwordNeedsRehash($hash, self::CHEAP));
    }

    /** The upgrade flow of the docblock: verify, then rehash with the new costs. */
    public function testALegacyBcryptHashIsUpgradedAtLogin(): void
    {
        $stored = password_hash('s3nha', PASSWORD_BCRYPT, ['cost' => 4]);

        self::assertTrue(Security::verifyPassword('s3nha', $stored), 'verifyPassword reads the legacy hash');
        if (Security::passwordNeedsRehash($stored, self::CHEAP)) {
            $stored = Security::encryptPassword('s3nha', self::CHEAP);
        }

        self::assertSame('argon2id', password_get_info($stored)['algoName']);
        self::assertFalse(Security::passwordNeedsRehash($stored, self::CHEAP));
        self::assertTrue(Security::verifyPassword('s3nha', $stored));
    }
}
