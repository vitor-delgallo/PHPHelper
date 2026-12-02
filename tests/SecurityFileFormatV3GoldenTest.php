<?php

namespace VD\PHPHelper\Tests;

use PHPUnit\Framework\TestCase;
use VD\PHPHelper\Keyring;
use VD\PHPHelper\Security;

/**
 * File format v3 stays readable: the golden files committed under tests/fixtures/ were written by
 * encryptFile() of PHPHelper 3.0 and must decrypt to their known content in this version and in
 * every later one.
 *
 * They were written ONCE, with:
 * - the 32-byte test key GOLDEN_KEY (a public test value: it protects nothing) and the salt
 *   'golden-salt';
 * - setFileEncryptBlocksBytes(64), so the 300-byte content is 5 data blocks, the last one short;
 * - goldenContent(): every byte value 0x00..0xFF, then "PHPHelper file format v3 — golden
 *   vector\r\n" (UTF-8);
 * - and an empty file: no data block, only the end marker.
 *
 * NEVER regenerate them. A change to the format, the key derivation, the nonces or the AAD still
 * round-trips against itself and passes every other test, while every file already stored stops
 * decrypting: if a test here fails, the change broke files at rest — revert it. The SHA-256 of each
 * fixture is pinned, so a fixture replaced by accident fails too. (.gitattributes marks the
 * fixtures binary: no line-ending conversion may touch them.)
 */
final class SecurityFileFormatV3GoldenTest extends TestCase
{
    /** The test key the golden files were encrypted under (32 bytes; public, protects nothing). */
    private const GOLDEN_KEY = 'phphelper-golden-v3-test-key-32b';

    /** Security::keyId(GOLDEN_KEY): the id in the files' header. */
    private const GOLDEN_KEY_ID = '7e3bd8ab4cb0b100';

    /** SHA-256 of tests/fixtures/file-v3-golden.enc. */
    private const GOLDEN_FILE_SHA256 = '77b603155eb45afb4e9f8b91148a9ef3c4bfa837e9646d682e02b25f68835bce';

    /** SHA-256 of tests/fixtures/file-v3-golden-empty.enc. */
    private const EMPTY_FILE_SHA256 = '1d308b86729198a69b986631af618af467695fe0b8ce363ca4a91990553e5f2b';

    /** SHA-256 of goldenContent(). */
    private const CONTENT_SHA256 = 'be202d7f11de1536088033a52aab3b03a42f78d768c8d58b12633c2fed7788d8';

    private string $dir;

    protected function setUp(): void
    {
        $this->dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'phpht_v3g_' . bin2hex(random_bytes(8));
        mkdir($this->dir);

        Security::setFileEncryptBlocksBytes(null);
        Security::setFileMaxEncodedBlockBytes(null);
    }

    protected function tearDown(): void
    {
        Security::setFileEncryptBlocksBytes(null);
        Security::setFileMaxEncodedBlockBytes(null);

        foreach (array_diff(scandir($this->dir) ?: [], ['.', '..']) as $entry) {
            @unlink($this->dir . DIRECTORY_SEPARATOR . $entry);
        }
        @rmdir($this->dir);
    }

    private static function fixture(string $name): string
    {
        return __DIR__ . DIRECTORY_SEPARATOR . 'fixtures' . DIRECTORY_SEPARATOR . $name;
    }

    /** The plaintext of file-v3-golden.enc. */
    private static function goldenContent(): string
    {
        return implode('', array_map('chr', range(0, 255))) . "PHPHelper file format v3 \u{2014} golden vector\r\n";
    }

    /**
     * The decoded blocks of a v3 file ("{decimal length}-{base64}" each).
     *
     * @return list<string>
     */
    private static function blocks(string $raw): array
    {
        $blocks = [];
        for ($at = 0; $at < strlen($raw);) {
            $dash = strpos($raw, '-', $at);
            self::assertNotFalse($dash, 'a length prefix');
            $length = (int) substr($raw, $at, $dash - $at);
            $blocks[] = (string) base64_decode(substr($raw, $dash + 1, $length), true);
            $at = $dash + 1 + $length;
        }

        return $blocks;
    }

    public function testTheGoldenFilesAreTheCommittedBytes(): void
    {
        $this->assertSame(self::GOLDEN_FILE_SHA256, hash_file('sha256', self::fixture('file-v3-golden.enc')));
        $this->assertSame(self::EMPTY_FILE_SHA256, hash_file('sha256', self::fixture('file-v3-golden-empty.enc')));
        $this->assertSame(self::CONTENT_SHA256, hash('sha256', self::goldenContent()));
        $this->assertSame(300, strlen(self::goldenContent()));
    }

    public function testTheGoldenFileIsAV3FileOfFiveDataBlocks(): void
    {
        $blocks = self::blocks((string) file_get_contents(self::fixture('file-v3-golden.enc')));

        $this->assertSame(['aes-256-gcm', 'v3', self::GOLDEN_KEY_ID, 'golden-salt'], array_slice($blocks, 0, 4));
        $this->assertMatchesRegularExpression('/^[0-9a-f]{32}$/D', $blocks[4], 'the file id');
        $this->assertCount(5 + 5 + 1, $blocks, 'header, 5 data blocks, end marker');
        $this->assertSame([80, 80, 80, 80, 60], array_map('strlen', array_slice($blocks, 5, 5)), '64-byte blocks (44 in the last) + 16-byte tags');
        $this->assertSame(self::GOLDEN_KEY_ID, Security::fileKeyId(self::fixture('file-v3-golden.enc')));
        $this->assertSame(self::GOLDEN_KEY_ID, Security::keyId(self::GOLDEN_KEY));
    }

    public function testTheGoldenV3FileDecryptsToItsKnownContent(): void
    {
        // The block size of the reading process plays no part: the file carries its own.
        Security::setFileEncryptBlocksBytes(3);

        $out = Security::decryptFile(self::fixture('file-v3-golden.enc'), self::GOLDEN_KEY, $this->dir . DIRECTORY_SEPARATOR . 'golden.out');

        $this->assertSame(self::goldenContent(), file_get_contents($out));
        $this->assertSame(self::CONTENT_SHA256, hash_file('sha256', $out));
    }

    /** After a key rotation: the golden key is a PREVIOUS key of the keyring, found by its id. */
    public function testTheGoldenV3FileDecryptsWithAKeyringHoldingItsKeyAsAPreviousOne(): void
    {
        $keyring = new Keyring(str_repeat('n', 32), self::GOLDEN_KEY);

        $out = Security::decryptFile(self::fixture('file-v3-golden.enc'), $keyring, $this->dir . DIRECTORY_SEPARATOR . 'rotated.out');

        $this->assertSame(self::goldenContent(), file_get_contents($out));
    }

    public function testTheEmptyGoldenV3FileDecryptsToNothing(): void
    {
        $this->assertSame(['aes-256-gcm', 'v3', self::GOLDEN_KEY_ID, 'golden-salt'], array_slice(self::blocks((string) file_get_contents(self::fixture('file-v3-golden-empty.enc'))), 0, 4));

        $out = Security::decryptFile(self::fixture('file-v3-golden-empty.enc'), self::GOLDEN_KEY, $this->dir . DIRECTORY_SEPARATOR . 'empty.out');

        $this->assertSame('', file_get_contents($out));
    }

    /** The content check above is meaningful: the same file under another key is refused, by its key id. */
    public function testTheGoldenFileIsRefusedUnderAnotherKey(): void
    {
        $destination = $this->dir . DIRECTORY_SEPARATOR . 'wrong.out';
        try {
            Security::decryptFile(self::fixture('file-v3-golden.enc'), str_repeat('n', 32), $destination);
            $this->fail('another key must be refused');
        } catch (\Exception $e) {
            $this->assertStringContainsString('No key with id ' . self::GOLDEN_KEY_ID . ' in the keyring', $e->getMessage());
        }
        $this->assertFileDoesNotExist($destination);
    }

    /**
     * And under its own key, a copy with ONE base64 character of a data block changed (same
     * length, still canonical base64) is refused: what decrypts is authenticated, not merely parsed.
     */
    public function testATamperedCopyOfTheGoldenFileIsRefusedUnderItsKey(): void
    {
        $raw = (string) file_get_contents(self::fixture('file-v3-golden.enc'));

        // Skip the 5 header blocks ("{len}-{base64}" each) to the base64 of data block 0.
        $at = 0;
        for ($block = 0; $block < 5; $block++) {
            $dash = strpos($raw, '-', $at);
            $at = $dash + 1 + (int) substr($raw, $at, $dash - $at);
        }
        $dash = strpos($raw, '-', $at);
        $length = (int) substr($raw, $at, $dash - $at);
        $this->assertSame(108, $length, 'premise: block 0 is 80 bytes (64 + tag), 108 base64 characters, no padding');
        $position = $dash + 1 + 50;
        $tampered = $raw;
        $tampered[$position] = $raw[$position] === 'A' ? 'B' : 'A';
        $this->assertSame(strlen($raw), strlen($tampered));
        $this->assertNotFalse(base64_decode(substr($tampered, $dash + 1, $length), true), 'premise: still valid base64');

        $source = $this->dir . DIRECTORY_SEPARATOR . 'tampered.enc';
        $destination = $this->dir . DIRECTORY_SEPARATOR . 'tampered.out';
        file_put_contents($source, $tampered);

        try {
            Security::decryptFile($source, self::GOLDEN_KEY, $destination);
            $this->fail('a tampered block must be refused');
        } catch (\Exception $e) {
            $this->assertStringContainsString('block 0', $e->getMessage());
        }
        $this->assertFileDoesNotExist($destination);
        $this->assertSame(['tampered.enc'], array_values(array_diff(scandir($this->dir) ?: [], ['.', '..'])), 'no staging file is left');
    }
}
