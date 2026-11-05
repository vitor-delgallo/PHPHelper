<?php

namespace VD\PHPHelper\Tests;

use InvalidArgumentException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use VD\PHPHelper\Security;

/**
 * Webhook signatures per the Standard Webhooks spec (generateWebhookSecret, signWebhook,
 * verifyWebhook) and PKCE per RFC 7636 (generatePkceVerifier, pkceChallenge, verifyPkce).
 */
final class SecurityWebhookPkceTest extends TestCase
{
    /** The vector the Standard Webhooks / Svix libraries test with. */
    private const SECRET = 'whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw';
    private const MSG_ID = 'msg_p5jXN8AQM9LWM0D4loKWxJek';
    private const TIMESTAMP = 1614265330;
    private const BODY = '{"test": 2432232314}';
    private const SIGNATURE = 'v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=';

    /** RFC 7636 Appendix B. */
    private const PKCE_VERIFIER = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
    private const PKCE_CHALLENGE = 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM';

    private static function verify(mixed $header, mixed $id = self::MSG_ID, mixed $ts = self::TIMESTAMP, string $body = self::BODY, string|array $secrets = self::SECRET, int $now = self::TIMESTAMP): bool
    {
        return Security::verifyWebhook($id, $ts, $body, $header, $secrets, 300, $now);
    }

    // ---------------------------------------------------------------------------------------
    // Webhooks
    // ---------------------------------------------------------------------------------------

    public function testTheStandardWebhooksVector(): void
    {
        self::assertSame(self::SIGNATURE, Security::signWebhook(self::MSG_ID, self::TIMESTAMP, self::BODY, self::SECRET));
        self::assertTrue(self::verify(self::SIGNATURE));
        self::assertTrue(self::verify(self::SIGNATURE, ts: (string) self::TIMESTAMP), 'the timestamp as its header text');
    }

    /** The recipe, independently: HMAC-SHA256 of "{id}.{timestamp}.{body}" under the base64-DECODED key. */
    public function testTheSignatureIsHmacOverIdTimestampAndBodyWithTheDecodedKey(): void
    {
        $key = base64_decode(substr(self::SECRET, 6), true);

        self::assertSame(24, strlen($key));
        self::assertSame(
            'v1,' . base64_encode(hash_hmac('sha256', self::MSG_ID . '.' . self::TIMESTAMP . '.' . self::BODY, $key, true)),
            self::SIGNATURE
        );
    }

    public function testAGeneratedSecretSignsAndVerifies(): void
    {
        $secret = Security::generateWebhookSecret();

        self::assertMatchesRegularExpression('/\Awhsec_[A-Za-z0-9+\/]{43}=\z/', $secret);
        self::assertSame(32, strlen(base64_decode(substr($secret, 6), true)));
        self::assertNotSame($secret, Security::generateWebhookSecret());
        self::assertSame(24, strlen(base64_decode(substr(Security::generateWebhookSecret(24), 6), true)));
        self::assertSame(64, strlen(base64_decode(substr(Security::generateWebhookSecret(64), 6), true)));

        $now = 1_800_000_000;
        $sig = Security::signWebhook('evt_1', $now, '{"a":1}', $secret);
        self::assertTrue(Security::verifyWebhook('evt_1', (string) $now, '{"a":1}', $sig, $secret, now: $now));
    }

    public function testTheTimestampMustBeWithinTheTolerance(): void
    {
        self::assertTrue(self::verify(self::SIGNATURE, now: self::TIMESTAMP + 300));
        self::assertTrue(self::verify(self::SIGNATURE, now: self::TIMESTAMP - 300));
        self::assertFalse(self::verify(self::SIGNATURE, now: self::TIMESTAMP + 301), 'too old: a replay');
        self::assertFalse(self::verify(self::SIGNATURE, now: self::TIMESTAMP - 301), 'too far in the future');
        self::assertTrue(Security::verifyWebhook(self::MSG_ID, self::TIMESTAMP, self::BODY, self::SIGNATURE, self::SECRET, 0, self::TIMESTAMP), 'zero tolerance, same second');
        self::assertFalse(Security::verifyWebhook(self::MSG_ID, self::TIMESTAMP, self::BODY, self::SIGNATURE, self::SECRET, 0, self::TIMESTAMP + 1));
        self::assertFalse(Security::verifyWebhook(self::MSG_ID, self::TIMESTAMP, self::BODY, self::SIGNATURE, self::SECRET), 'now by default: 2021 is long gone');
    }

    public function testAnySignatureOfTheHeaderMatchingAnySecretIsEnough(): void
    {
        $other = Security::generateWebhookSecret();
        $otherSig = Security::signWebhook(self::MSG_ID, self::TIMESTAMP, self::BODY, $other);

        self::assertTrue(self::verify("{$otherSig} " . self::SIGNATURE), 'the second signature');
        self::assertTrue(self::verify('v1a,' . base64_encode(random_bytes(64)) . ' ' . self::SIGNATURE), 'an asymmetric one skipped');
        self::assertTrue(self::verify(' ' . self::SIGNATURE . '  '), 'extra spaces');
        self::assertTrue(self::verify(self::SIGNATURE, secrets: [$other, self::SECRET]), 'the second secret (a rotation)');
        self::assertFalse(self::verify(self::SIGNATURE, secrets: [$other]));
        self::assertTrue(self::verify($otherSig, secrets: [$other, self::SECRET]));
    }

    public function testAnythingTamperedIsRefused(): void
    {
        self::assertFalse(self::verify(self::SIGNATURE, body: '{"test": 2432232315}'), 'body');
        self::assertFalse(self::verify(self::SIGNATURE, body: '{"test":2432232314}'), 'body re-encoded');
        self::assertFalse(self::verify(self::SIGNATURE, id: 'msg_p5jXN8AQM9LWM0D4loKWxJel'), 'id');
        self::assertFalse(self::verify(self::SIGNATURE, ts: self::TIMESTAMP + 1, now: self::TIMESTAMP), 'timestamp');
        self::assertFalse(self::verify('v2,' . substr(self::SIGNATURE, 3)), 'another version');
        self::assertFalse(self::verify('v1,' . strtolower(substr(self::SIGNATURE, 3))), 'signature case');
        self::assertFalse(self::verify(rtrim(self::SIGNATURE, '=')), 'unpadded signature');
    }

    /**
     * The dot-separated content would be ambiguous with a "." in the id: Standard Webhooks forbids
     * it. A signature made for (id "a", body "{T2}.x") must not verify as (id "a.{T1}", ...).
     */
    public function testAnIdWithADotIsRefused(): void
    {
        $now = 1_800_000_000;
        $secret = Security::generateWebhookSecret();
        $sig = 'v1,' . base64_encode(hash_hmac('sha256', "a.{$now}.{$now}.x", base64_decode(substr($secret, 6), true), true));

        self::assertFalse(Security::verifyWebhook("a.{$now}", $now, 'x', $sig, $secret, now: $now));

        $this->expectException(InvalidArgumentException::class);
        Security::signWebhook('msg.1', $now, 'x', $secret);
    }

    /** @return array<string, array{0: mixed, 1: mixed, 2: mixed}> [id, timestamp, header] */
    public static function malformedDeliveries(): array
    {
        $ts = self::TIMESTAMP;
        $sig = self::SIGNATURE;

        return [
            'no id'                 => [null, $ts, $sig],
            'empty id'              => ['', $ts, $sig],
            'int id'                => [123, $ts, $sig],
            'id with a space'       => ['msg 1', $ts, $sig],
            'id with a newline'     => ["msg_1\n", $ts, $sig],
            'id over 256'           => [str_repeat('m', 257), $ts, $sig],
            'non-ASCII id'          => ["msg_\u{00E9}", $ts, $sig],
            'no timestamp'          => [self::MSG_ID, null, $sig],
            'empty timestamp'       => [self::MSG_ID, '', $sig],
            'timestamp with space'  => [self::MSG_ID, " {$ts}", $sig],
            'leading zero'          => [self::MSG_ID, "0{$ts}", $sig],
            'signed timestamp'      => [self::MSG_ID, "+{$ts}", $sig],
            'float timestamp'       => [self::MSG_ID, (float) $ts, $sig],
            'decimal timestamp'     => [self::MSG_ID, "{$ts}.0", $sig],
            'milliseconds'          => [self::MSG_ID, $ts * 1000, $sig],
            'negative timestamp'    => [self::MSG_ID, -1, $sig],
            'array timestamp'       => [self::MSG_ID, [$ts], $sig],
            'no header'             => [self::MSG_ID, $ts, null],
            'empty header'          => [self::MSG_ID, $ts, ''],
            'array header'          => [self::MSG_ID, $ts, [$sig]],
            'no version'            => [self::MSG_ID, $ts, substr($sig, 3)],
            'header over 4096'      => [self::MSG_ID, $ts, str_repeat('v1,x ', 900) . $sig],
            'huge header'           => [self::MSG_ID, $ts, str_repeat('v1,', 1_000_000)],
            'comma-separated'       => [self::MSG_ID, $ts, "v1,AAAA,{$sig}"],
        ];
    }

    #[DataProvider('malformedDeliveries')]
    public function testWhatTheSenderControlsIsFalseWithoutAnException(mixed $id, mixed $timestamp, mixed $header): void
    {
        self::assertFalse(Security::verifyWebhook($id, $timestamp, self::BODY, $header, self::SECRET, 300, self::TIMESTAMP));
    }

    public function testTheIdAndHeaderBoundsAreInclusive(): void
    {
        $now = 1_800_000_000;
        $secret = Security::generateWebhookSecret();
        $id = str_repeat('m', 256);
        $sig = Security::signWebhook($id, $now, 'x', $secret);
        $header = str_repeat(' ', 4096 - strlen($sig)) . $sig;

        self::assertSame(4096, strlen($header));
        self::assertTrue(Security::verifyWebhook($id, $now, 'x', $header, $secret, now: $now));
        self::assertTrue(Security::verifyWebhook('~!#$%&*()_-+=[]{}|;:,<>?/', $now, 'x', Security::signWebhook('~!#$%&*()_-+=[]{}|;:,<>?/', $now, 'x', $secret), $secret, now: $now));
    }

    public function testTheSecretMayCarrySurroundingWhitespaceAndOmitPadding(): void
    {
        $secret = Security::generateWebhookSecret();   // 32 bytes: one "="
        $sig = Security::signWebhook(self::MSG_ID, self::TIMESTAMP, self::BODY, $secret);

        self::assertSame($sig, Security::signWebhook(self::MSG_ID, self::TIMESTAMP, self::BODY, " {$secret}\n"));
        self::assertSame($sig, Security::signWebhook(self::MSG_ID, self::TIMESTAMP, self::BODY, rtrim($secret, '=')));
    }

    /** @return array<string, array{0: callable(): mixed}> */
    public static function webhookMistakes(): array
    {
        $ok = self::SECRET;
        $verify = static fn (string|array $secrets) => static fn () => Security::verifyWebhook(self::MSG_ID, self::TIMESTAMP, self::BODY, self::SIGNATURE, $secrets, 300, self::TIMESTAMP);

        return [
            'secret without prefix'       => [$verify('MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw')],
            'other prefix'                => [$verify('whsk_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw')],
            'not base64'                  => [$verify('whsec_not base64!')],
            'base64 with inner space'     => [$verify('whsec_MfKQ9r8GKYqr TwjUPD8ILPZIo2LaLaSw')],
            'non-canonical base64'        => [$verify('whsec_' . substr(base64_encode(str_repeat('a', 32)), 0, 42) . 'F=')],
            'key of 23 bytes'             => [$verify('whsec_' . base64_encode(str_repeat('k', 23)))],
            'key of 65 bytes'             => [$verify('whsec_' . base64_encode(str_repeat('k', 65)))],
            'empty secret'                => [$verify('')],
            'no secrets'                  => [$verify([])],
            'a non-string secret'         => [$verify([$ok, 42])],
            'one bad secret among good'   => [$verify([$ok, 'whsec_'])],
            'negative tolerance'          => [static fn () => Security::verifyWebhook(self::MSG_ID, self::TIMESTAMP, self::BODY, self::SIGNATURE, $ok, -1)],
            'negative now'                => [static fn () => Security::verifyWebhook(self::MSG_ID, self::TIMESTAMP, self::BODY, self::SIGNATURE, $ok, 300, -1)],
            'sign: bad secret'            => [static fn () => Security::signWebhook('msg_1', 1, 'x', 'secret')],
            'sign: empty id'              => [static fn () => Security::signWebhook('', 1, 'x', $ok)],
            'sign: id with a space'       => [static fn () => Security::signWebhook('msg 1', 1, 'x', $ok)],
            'sign: negative timestamp'    => [static fn () => Security::signWebhook('msg_1', -1, 'x', $ok)],
            'sign: 13-digit timestamp'    => [static fn () => Security::signWebhook('msg_1', 1_000_000_000_000, 'x', $ok)],
            'generate: 23 bytes'          => [static fn () => Security::generateWebhookSecret(23)],
            'generate: 65 bytes'          => [static fn () => Security::generateWebhookSecret(65)],
        ];
    }

    /** The receiver's own configuration mistakes throw, even with a delivery that would fail anyway. */
    #[DataProvider('webhookMistakes')]
    public function testTheReceiversMistakesThrow(callable $call): void
    {
        $this->expectException(InvalidArgumentException::class);
        $call();
    }

    // ---------------------------------------------------------------------------------------
    // PKCE
    // ---------------------------------------------------------------------------------------

    public function testTheRfc7636Vector(): void
    {
        self::assertSame(self::PKCE_CHALLENGE, Security::pkceChallenge(self::PKCE_VERIFIER));
        self::assertTrue(Security::verifyPkce(self::PKCE_VERIFIER, self::PKCE_CHALLENGE));
    }

    public function testAGeneratedVerifierIsValidAndFresh(): void
    {
        foreach ([32 => 43, 33 => 44, 48 => 64, 96 => 128] as $bytes => $length) {
            $verifier = Security::generatePkceVerifier($bytes);
            self::assertMatchesRegularExpression('/\A[A-Za-z0-9_-]{' . $length . '}\z/', $verifier);
            self::assertTrue(Security::verifyPkce($verifier, Security::pkceChallenge($verifier)));
        }
        self::assertSame(43, strlen(Security::generatePkceVerifier()));
        self::assertNotSame(Security::generatePkceVerifier(), Security::generatePkceVerifier());
    }

    public function testTheWholeVerifierCharsetIsAccepted(): void
    {
        $verifier = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~';

        self::assertSame(rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '='), Security::pkceChallenge($verifier));
        self::assertTrue(Security::verifyPkce($verifier, Security::pkceChallenge($verifier)));
        self::assertTrue(Security::verifyPkce(str_repeat('~', 128), Security::pkceChallenge(str_repeat('~', 128))));
    }

    /** @return array<string, array{0: mixed, 1: string}> */
    public static function refusedPkce(): array
    {
        $v = self::PKCE_VERIFIER;
        $c = self::PKCE_CHALLENGE;

        return [
            'another verifier'         => [str_replace('d', 'e', $v), $c],
            'verifier of 42'           => [substr($v, 1), Security::pkceChallenge($v)],
            'verifier of 129'          => [str_repeat('a', 129), $c],
            'plus sign'                => [substr($v, 0, -1) . '+', $c],
            'slash'                    => [substr($v, 0, -1) . '/', $c],
            'padding'                  => [$v . '=', $c],
            'space'                    => [$v . ' ', $c],
            'newline'                  => [$v . "\n", $c],
            'non-ASCII'                => [substr($v, 0, -1) . "\u{00E9}", $c],
            'null'                     => [null, $c],
            'int'                      => [123, $c],
            'array'                    => [[$v], $c],
            'empty'                    => ['', $c],
            'huge'                     => [str_repeat('a', 1_000_000), $c],
            'plain method (v == c)'    => [$v, $v],
            'challenge padded'         => [$v, $c . '='],
            'challenge standard b64'   => [$v, strtr($c, '-_', '+/')],
            'challenge of 42'          => [$v, substr($c, 0, 42)],
            'challenge empty'          => [$v, ''],
            'challenge uppercase'      => [$v, strtoupper($c)],
        ];
    }

    #[DataProvider('refusedPkce')]
    public function testAWrongOrMalformedVerifierIsFalseWithoutAnException(mixed $verifier, string $challenge): void
    {
        self::assertFalse(Security::verifyPkce($verifier, $challenge));
    }

    /** @return array<string, array{0: mixed}> Stored challenges that are not strings */
    public static function nonStringChallenges(): array
    {
        return [
            'null (no code_challenge sent)'   => [null],
            'array (code_challenge[]=x)'      => [['x']],
            'array holding the challenge'     => [[self::PKCE_CHALLENGE]],
            'int'                             => [0],
            'float'                           => [1.5],
            'bool'                            => [true],
            'object'                          => [new \stdClass()],
            'Stringable of the challenge'     => [new class (self::PKCE_CHALLENGE) {
                public function __construct(private string $c) {}
                public function __toString(): string { return $this->c; }
            }],
        ];
    }

    /**
     * Regression (review finding F04): the stored challenge came from the client too, but was
     * typed string — a NULL column (no code_challenge sent) or an array raised a \TypeError.
     */
    #[DataProvider('nonStringChallenges')]
    public function testAStoredChallengeThatIsNotAStringIsFalseWithoutAnException(mixed $challenge): void
    {
        self::assertFalse(Security::verifyPkce(self::PKCE_VERIFIER, $challenge));
    }

    /** @return array<string, array{0: callable(): mixed}> */
    public static function pkceMistakes(): array
    {
        return [
            '31 bytes'               => [static fn () => Security::generatePkceVerifier(31)],
            '97 bytes'               => [static fn () => Security::generatePkceVerifier(97)],
            'challenge of short'     => [static fn () => Security::pkceChallenge(str_repeat('a', 42))],
            'challenge of long'      => [static fn () => Security::pkceChallenge(str_repeat('a', 129))],
            'challenge of bad chars' => [static fn () => Security::pkceChallenge(str_repeat('a', 42) . '+')],
        ];
    }

    #[DataProvider('pkceMistakes')]
    public function testPkceMistakesThrow(callable $call): void
    {
        $this->expectException(InvalidArgumentException::class);
        $call();
    }
}
