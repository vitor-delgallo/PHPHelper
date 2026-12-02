<?php

namespace VD\PHPHelper\Tests;

use PHPUnit\Framework\TestCase;
use VD\PHPHelper\S3Storage;

/**
 * S3Storage over real HTTP: redirects (setFollowRedirects()), the pinned connection
 * (setPinnedAddresses()) and download()'s byte limit. These live in the HTTP layer, which the SDK's
 * MockHandler replaces, so they are exercised against a fixture instead.
 *
 * The "S3 service" is a PHP built-in web server on 127.0.0.1 (an ephemeral port), started once per
 * class, answering path-style requests for a few fixed keys and logging every request it receives
 * (method, path, Host header). The SDK signs as usual; the fixture ignores the signature.
 *
 * Nothing leaves the machine. The pinned host name ends in ".invalid" (RFC 2606), which no DNS
 * resolves: a request that reaches the fixture under that name went through the pin.
 */
final class S3StorageConnectionTest extends TestCase
{
    private const BUCKET = 'phphelper-unit-bucket';
    private const HELLO = 'hello from the fixture';
    private const PINNED_HOST = 's3.pinned.invalid';

    /** Bytes of 'undeclared.bin', sent without a Content-Length. */
    private const UNDECLARED_BYTES = 3 * 1048576;

    private static string $fixtureDir = '';
    private static int $port = 0;
    /** @var resource|null */
    private static $server = null;

    /** @var array<string, string|false> */
    private array $envBackup = [];
    /** @var list<string> */
    private array $tempFiles = [];

    public static function setUpBeforeClass(): void
    {
        self::$fixtureDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 's3conn_' . bin2hex(random_bytes(6));
        if (!mkdir(self::$fixtureDir) && !is_dir(self::$fixtureDir)) {
            self::markTestSkipped('Could not create the fixture directory.');
        }
        file_put_contents(self::$fixtureDir . DIRECTORY_SEPARATOR . 'router.php', self::routerSource());

        self::$port = self::findFreePort();
        $descriptors = [1 => ['file', self::$fixtureDir . DIRECTORY_SEPARATOR . 'out.log', 'w'],
                        2 => ['file', self::$fixtureDir . DIRECTORY_SEPARATOR . 'err.log', 'w']];
        $server = @proc_open(
            [PHP_BINARY, '-S', '127.0.0.1:' . self::$port, '-t', self::$fixtureDir, self::$fixtureDir . DIRECTORY_SEPARATOR . 'router.php'],
            $descriptors,
            $pipes
        );
        if (!is_resource($server)) {
            self::markTestSkipped('Could not start the local PHP built-in server fixture.');
        }
        self::$server = $server;

        // Wait for the listener rather than sleeping a fixed amount.
        for ($attempt = 0; $attempt < 100; $attempt++) {
            $probe = @fsockopen('127.0.0.1', self::$port, $errno, $errstr, 0.2);
            if (is_resource($probe)) {
                fclose($probe);
                return;
            }
            usleep(100_000);
        }

        self::markTestSkipped('The local PHP built-in server fixture never became reachable.');
    }

    public static function tearDownAfterClass(): void
    {
        if (is_resource(self::$server)) {
            proc_terminate(self::$server);
            proc_close(self::$server);
            self::$server = null;
        }

        if (self::$fixtureDir !== '' && is_dir(self::$fixtureDir)) {
            foreach ((array) glob(self::$fixtureDir . DIRECTORY_SEPARATOR . '*') as $file) {
                @unlink((string) $file);
            }
            @rmdir(self::$fixtureDir);
        }
    }

    protected function setUp(): void
    {
        S3Storage::reset();
        foreach (['requests.log', 'stream.log', 'flaky.state'] as $log) {
            @unlink(self::$fixtureDir . DIRECTORY_SEPARATOR . $log);
        }

        // Keep the developer's own AWS configuration (endpoint, retries, profile) out of the SDK.
        foreach (['AWS_ENDPOINT_URL', 'AWS_ENDPOINT_URL_S3', 'AWS_PROFILE', 'AWS_RETRY_MODE', 'AWS_MAX_ATTEMPTS'] as $name) {
            $this->setEnv($name, null);
        }
        $missing = self::$fixtureDir . DIRECTORY_SEPARATOR . 'no-such-aws-file';
        $this->setEnv('AWS_CONFIG_FILE', $missing);
        $this->setEnv('AWS_SHARED_CREDENTIALS_FILE', $missing);
        // And any proxy of the environment: the fixture is reached directly.
        foreach (['http_proxy', 'HTTP_PROXY', 'https_proxy', 'HTTPS_PROXY', 'all_proxy', 'ALL_PROXY', 'no_proxy', 'NO_PROXY'] as $name) {
            $this->setEnv($name, null);
        }

        S3Storage::setKey('test-access-id');
        S3Storage::setSecret('test-token-value');
    }

    protected function tearDown(): void
    {
        S3Storage::reset();

        foreach ($this->envBackup as $name => $value) {
            putenv($value === false ? $name : "{$name}={$value}");
        }
        $this->envBackup = [];

        foreach ($this->tempFiles as $file) {
            if (is_file($file)) {
                @unlink($file);
            }
        }
        $this->tempFiles = [];
    }

    // ---------------------------------------------------------------- helpers

    private static function findFreePort(): int
    {
        $socket = @stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
        if (!is_resource($socket)) {
            self::markTestSkipped('Could not bind a loopback socket to pick a free port.');
        }
        $name = (string) stream_socket_get_name($socket, false);
        fclose($socket);

        return (int) substr($name, (int) strrpos($name, ':') + 1);
    }

    /**
     * The fixture's router. Every request is logged first; then, by path (path-style,
     * "/<bucket>/<key>"):
     * - GET hello.txt: 200, the HELLO body (its Content-Length set by the server);
     * - redirect.txt (any method): 307 to hello.txt on the same server;
     * - declared.bin: 200, 4096 bytes, with Content-Length;
     * - undeclared.bin: 200, UNDECLARED_BYTES bytes flushed in 64 KiB pieces, no Content-Length;
     * - endless.bin: 200, up to 1 GiB flushed in pieces, no Content-Length, until the client hangs
     *   up; how much was sent, and whether the client went away, is logged to stream.log;
     * - flaky.txt: 503 SlowDown (with an XML body) the first time, then the HELLO body;
     * - drip.txt: declares 1000 bytes and drips one every 0.25 s (a stalling endpoint);
     * - the bucket itself: ListObjectsV2 and ListObjectVersions that never end (every page
     *   truncated, with a fresh marker and a fresh key), and DeleteObjects (deletes nothing);
     * - any other PUT: 200 with an ETag; any other GET: 404 NoSuchKey.
     */
    private static function routerSource(): string
    {
        $bucket = var_export('/' . self::BUCKET . '/', true);
        $hello = var_export(self::HELLO, true);
        $undeclared = self::UNDECLARED_BYTES;

        return <<<PHP
<?php
\$dir = __DIR__;
\$path = (string) parse_url(\$_SERVER['REQUEST_URI'], PHP_URL_PATH);
\$method = \$_SERVER['REQUEST_METHOD'];
file_put_contents(\$dir . '/requests.log', json_encode(['method' => \$method, 'path' => \$path, 'host' => \$_SERVER['HTTP_HOST'] ?? '', 'query' => \$_SERVER['QUERY_STRING'] ?? '']) . "\\n", FILE_APPEND | LOCK_EX);
if (\$method === 'PUT' || \$method === 'POST') {
    file_get_contents('php://input');
}
\$prefix = {$bucket};
parse_str(\$_SERVER['QUERY_STRING'] ?? '', \$query);

// The bucket itself: listings that never end (a fresh marker and a fresh key on every page) and
// DeleteObjects.
if (rtrim(\$path, '/') === rtrim(\$prefix, '/')) {
    header('Content-Type: application/xml');
    \$xml = '<?xml version="1.0" encoding="UTF-8"?>';
    \$ns = 'xmlns="http://s3.amazonaws.com/doc/2006-03-01/"';
    if (\$method === 'POST' && array_key_exists('delete', \$query)) {
        echo \$xml, "<DeleteResult {\$ns}></DeleteResult>";
    } elseif (array_key_exists('versions', \$query)) {
        \$n = (int) substr((string) (\$query['version-id-marker'] ?? 'v0'), 1);
        echo \$xml, "<ListVersionsResult {\$ns}><Name>x</Name><Prefix>a.pdf</Prefix><IsTruncated>true</IsTruncated>",
            '<NextKeyMarker>a.pdf</NextKeyMarker><NextVersionIdMarker>v', \$n + 1, '</NextVersionIdMarker>',
            '<Version><Key>a.pdf</Key><VersionId>v', \$n, '</VersionId><IsLatest>false</IsLatest><Size>1</Size></Version>',
            '</ListVersionsResult>';
    } else {
        \$n = (int) substr((string) (\$query['continuation-token'] ?? 'tok-0'), 4);
        echo \$xml, "<ListBucketResult {\$ns}><Name>x</Name><Prefix>endless/</Prefix><KeyCount>1</KeyCount><MaxKeys>1000</MaxKeys>",
            '<IsTruncated>true</IsTruncated><NextContinuationToken>tok-', \$n + 1, '</NextContinuationToken>',
            '<Contents><Key>endless/', sprintf('%08d', \$n), '.txt</Key><LastModified>2026-01-01T00:00:00.000Z</LastModified>',
            '<ETag>&quot;e&quot;</ETag><Size>1</Size><StorageClass>STANDARD</StorageClass></Contents></ListBucketResult>';
    }
    return;
}

function streamPieces(int \$total, ?string \$log): void
{
    ignore_user_abort(true);
    header('Content-Type: application/octet-stream');
    while (ob_get_level() > 0) {
        ob_end_flush();
    }
    \$piece = str_repeat('U', 65536);
    \$sent = 0;
    while (\$sent < \$total && !connection_aborted()) {
        echo \$piece;
        flush();
        \$sent += strlen(\$piece);
    }
    if (\$log !== null) {
        file_put_contents(\$log, json_encode(['sent' => \$sent, 'aborted' => connection_aborted() === 1]) . "\\n", FILE_APPEND | LOCK_EX);
    }
}

switch (\$path) {
    case \$prefix . 'hello.txt':
        header('Content-Type: text/plain');
        echo {$hello};
        break;
    case \$prefix . 'redirect.txt':
        header('Location: http://127.0.0.1:' . \$_SERVER['SERVER_PORT'] . \$prefix . 'hello.txt', true, 307);
        break;
    case \$prefix . 'declared.bin':
        header('Content-Type: application/octet-stream');
        header('Content-Length: 4096');
        echo str_repeat('D', 4096);
        break;
    case \$prefix . 'undeclared.bin':
        streamPieces({$undeclared}, null);
        break;
    case \$prefix . 'endless.bin':
        streamPieces(1073741824, \$dir . '/stream.log');
        break;
    case \$prefix . 'drip.txt':
        // Declares 1000 bytes, then drips one byte every 0.25 s until done or the client hangs up.
        ignore_user_abort(true);
        header('Content-Type: text/plain');
        header('Content-Length: 1000');
        while (ob_get_level() > 0) {
            ob_end_flush();
        }
        for (\$i = 0; \$i < 1000 && !connection_aborted(); \$i++) {
            echo 'd';
            flush();
            usleep(250000);
        }
        break;
    case \$prefix . 'flaky.txt':
        // 503 with an error body the first time, the object afterwards.
        if (!is_file(\$dir . '/flaky.state')) {
            touch(\$dir . '/flaky.state');
            http_response_code(503);
            header('Content-Type: application/xml');
            echo '<?xml version="1.0" encoding="UTF-8"?><Error><Code>SlowDown</Code><Message>Please reduce your request rate.</Message></Error>';
            break;
        }
        header('Content-Type: text/plain');
        echo {$hello};
        break;
    default:
        if (\$method === 'PUT') {
            header('ETag: "fixture-etag"');
            break;
        }
        http_response_code(404);
        header('Content-Type: application/xml');
        echo '<?xml version="1.0" encoding="UTF-8"?><Error><Code>NoSuchKey</Code><Message>The specified key does not exist.</Message></Error>';
}
PHP;
    }

    /** Sets (or, with null, unsets) an environment variable for this test only; tearDown() restores it. */
    private function setEnv(string $name, ?string $value): void
    {
        if (!array_key_exists($name, $this->envBackup)) {
            $this->envBackup[$name] = getenv($name);
        }
        putenv($value === null ? $name : "{$name}={$value}");
    }

    /** Points the class at the fixture under $host (path-style, the default with an endpoint). */
    private static function useEndpoint(string $host): void
    {
        self::assertTrue(S3Storage::setEndpoint('http://' . $host . ':' . self::$port));
    }

    /** The pin of PINNED_HOST to the fixture's address, as HTTP::resolvePublicUrl() writes one. */
    private static function pin(): string
    {
        return self::PINNED_HOST . ':' . self::$port . ':127.0.0.1';
    }

    /**
     * The requests the fixture received, in order.
     *
     * @return list<array{method: string, path: string, host: string}>
     */
    private static function requests(): array
    {
        $log = self::$fixtureDir . DIRECTORY_SEPARATOR . 'requests.log';
        $lines = is_file($log) ? file($log, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) : [];

        return array_map(static fn (string $line): array => json_decode($line, true), $lines ?: []);
    }

    /** The paths of the requests the fixture received, as "METHOD key". @return list<string> */
    private static function requestedKeys(): array
    {
        $prefix = '/' . self::BUCKET . '/';

        return array_map(
            static fn (array $r): string => $r['method'] . ' ' . (str_starts_with($r['path'], $prefix) ? substr($r['path'], strlen($prefix)) : $r['path']),
            self::requests()
        );
    }

    /**
     * Waits for the fixture to finish streaming endless.bin and returns what it logged.
     *
     * @return array{sent: int, aborted: bool}
     */
    private static function endlessOutcome(): array
    {
        $log = self::$fixtureDir . DIRECTORY_SEPARATOR . 'stream.log';
        for ($attempt = 0; $attempt < 300; $attempt++) {
            if (is_file($log) && ($line = trim((string) file_get_contents($log))) !== '') {
                return json_decode($line, true);
            }
            usleep(100_000);
        }
        self::fail('The fixture never finished streaming endless.bin.');
    }

    private function tempPath(string $name): string
    {
        $path = self::$fixtureDir . DIRECTORY_SEPARATOR . bin2hex(random_bytes(4)) . '-' . $name;
        $this->tempFiles[] = $path;

        return $path;
    }

    /**
     * Runs download($key, 'DOWNLOAD_STREAM', …) in a child process (it ends every output buffer,
     * PHPUnit's included) and returns its output and outcome.
     *
     * @return array{body: string, ok: mixed, error: ?string}
     */
    private static function downloadStreamInChild(string $endpoint, ?array $pins, string $key, ?int $maxBytes, ?array $timeouts = null): array
    {
        $script = self::$fixtureDir . DIRECTORY_SEPARATOR . 'child-' . bin2hex(random_bytes(4)) . '.php';
        file_put_contents($script, '<?php require ' . var_export(dirname(__DIR__) . '/vendor/autoload.php', true) . ';
use VD\PHPHelper\S3Storage;
$config = json_decode($argv[1], true);
S3Storage::setKey("test-access-id");
S3Storage::setSecret("test-token-value");
S3Storage::setEndpoint($config["endpoint"]);
if ($config["pins"] !== null) {
    S3Storage::setPinnedAddresses($config["pins"]);
}
if ($config["timeouts"] !== null) {
    S3Storage::setTimeouts(...$config["timeouts"]);
}
$ok = S3Storage::download($config["key"], "DOWNLOAD_STREAM", ' . var_export(self::BUCKET, true) . ', $config["maxBytes"]);
fwrite(STDERR, json_encode(["ok" => $ok, "error" => S3Storage::getLastError()]));
');

        $process = proc_open(
            [PHP_BINARY, $script, json_encode(['endpoint' => $endpoint, 'pins' => $pins, 'key' => $key, 'maxBytes' => $maxBytes, 'timeouts' => $timeouts])],
            [1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
            $pipes
        );
        self::assertIsResource($process, 'the child process must start');
        $body = (string) stream_get_contents($pipes[1]);
        $status = json_decode((string) stream_get_contents($pipes[2]), true);
        fclose($pipes[1]);
        fclose($pipes[2]);
        proc_close($process);
        @unlink($script);
        self::assertIsArray($status, 'the child must report its outcome');

        return ['body' => $body, 'ok' => $status['ok'], 'error' => $status['error']];
    }

    // ---------------------------------------------------------------- redirects

    /** The fixture's redirect works, and the SDK's default (follow) is unchanged. */
    public function testARedirectIsFollowedByDefault(): void
    {
        self::useEndpoint('127.0.0.1');

        $this->assertTrue(S3Storage::getFollowRedirects());
        $this->assertSame(self::HELLO, S3Storage::download('redirect.txt', 'TEXT', self::BUCKET));
        $this->assertSame(['GET redirect.txt', 'GET hello.txt'], self::requestedKeys());
    }

    public function testWithRedirectsOffALocationIsNeverFollowedAndTheCallFails(): void
    {
        self::useEndpoint('127.0.0.1');
        S3Storage::setFollowRedirects(false);

        $this->assertFalse(S3Storage::getFollowRedirects());
        $this->assertFalse(S3Storage::download('redirect.txt', 'TEXT', self::BUCKET));
        $error = (string) S3Storage::getLastError();
        $this->assertStringContainsString("[AWS S3] download(): Error downloading 'redirect.txt'", $error);
        $this->assertStringContainsString('HTTP 307', $error);
        $this->assertStringContainsString("redirect to 'http://127.0.0.1:" . self::$port . '/' . self::BUCKET . "/hello.txt'", $error);
        $this->assertSame(['GET redirect.txt'], self::requestedKeys(), 'one request: neither followed nor retried');
    }

    /**
     * The SDK reads an unfollowed 3xx as an empty SUCCESS. Without the handler turning it into an
     * error, an upload answered with a redirect would report the object stored.
     */
    public function testAnUnfollowedRedirectOnUploadIsAFailureNotASilentSuccess(): void
    {
        self::useEndpoint('127.0.0.1');
        S3Storage::setFollowRedirects(false);
        $file = $this->tempPath('upload.txt');
        file_put_contents($file, 'payload');

        $this->assertFalse(S3Storage::upload('redirect.txt', $file, true, [], self::BUCKET));
        $this->assertStringContainsString('HTTP 307', (string) S3Storage::getLastError());
        $this->assertSame(['PUT redirect.txt'], self::requestedKeys());
    }

    public function testRedirectsCanBeTurnedBackOn(): void
    {
        self::useEndpoint('127.0.0.1');
        S3Storage::setFollowRedirects(false);
        S3Storage::setFollowRedirects(true);

        $this->assertSame(self::HELLO, S3Storage::download('redirect.txt', 'TEXT', self::BUCKET));
    }

    // ---------------------------------------------------------------- pinned addresses

    public function testAPinnedHostReachesTheVettedAddressWithoutAskingTheDns(): void
    {
        self::useEndpoint(self::PINNED_HOST);
        $this->assertTrue(S3Storage::setPinnedAddresses([self::pin()]));

        $this->assertSame(self::HELLO, S3Storage::download('hello.txt', 'TEXT', self::BUCKET), (string) S3Storage::getLastError());
        $this->assertSame(
            [['method' => 'GET', 'path' => '/' . self::BUCKET . '/hello.txt', 'host' => self::PINNED_HOST . ':' . self::$port, 'query' => '']],
            self::requests(),
            'the request kept its host name (TLS would check the certificate against it) and reached the pinned address'
        );
    }

    public function testAPinnedConnectionRefusesAHostWithoutAPinBeforeConnecting(): void
    {
        self::useEndpoint(self::PINNED_HOST);
        $this->assertTrue(S3Storage::setPinnedAddresses([
            'other.invalid:' . self::$port . ':127.0.0.1',            // another host
            self::PINNED_HOST . ':' . (self::$port === 1 ? 2 : 1) . ':127.0.0.1', // the host, another port
        ]));

        $this->assertFalse(S3Storage::download('hello.txt', 'TEXT', self::BUCKET));
        $this->assertStringContainsString(
            "'" . self::PINNED_HOST . ':' . self::$port . "' has no pinned address; nothing was sent",
            (string) S3Storage::getLastError()
        );
        $this->assertSame([], self::requests(), 'nothing reached the network');
    }

    /** [] pins no name: literal addresses only — what resolvePublicUrl() returns for one. */
    public function testAnEmptyPinSetReachesOnlyLiteralAddresses(): void
    {
        $this->assertTrue(S3Storage::setPinnedAddresses([]));
        self::useEndpoint('127.0.0.1');
        $this->assertSame(self::HELLO, S3Storage::download('hello.txt', 'TEXT', self::BUCKET), (string) S3Storage::getLastError());

        self::useEndpoint(self::PINNED_HOST);
        $this->assertFalse(S3Storage::download('hello.txt', 'TEXT', self::BUCKET));
        $this->assertStringContainsString('has no pinned address', (string) S3Storage::getLastError());
        $this->assertCount(1, self::requests());
    }

    public function testAPinnedConnectionNeverFollowsARedirectEvenWhenAskedTo(): void
    {
        self::useEndpoint(self::PINNED_HOST);
        S3Storage::setFollowRedirects(true);
        $this->assertTrue(S3Storage::setPinnedAddresses([self::pin()]));

        $this->assertFalse(S3Storage::getFollowRedirects(), 'pinning turns redirects off');
        $this->assertFalse(S3Storage::download('redirect.txt', 'TEXT', self::BUCKET));
        $this->assertStringContainsString('HTTP 307', (string) S3Storage::getLastError());
        $this->assertSame(['GET redirect.txt'], self::requestedKeys());
    }

    /** A proxy resolves the host itself: a pinned connection uses none, not even the environment's. */
    public function testAPinnedConnectionUsesNoProxyFromTheEnvironment(): void
    {
        $this->setEnv('http_proxy', 'http://127.0.0.1:' . self::findFreePort()); // nothing listens there

        // Premise: an unpinned client does go through that (dead) proxy.
        self::useEndpoint('127.0.0.1');
        $this->assertFalse(S3Storage::download('hello.txt', 'TEXT', self::BUCKET), 'premise: the environment proxy is used');
        $this->assertSame([], self::requests());

        self::useEndpoint(self::PINNED_HOST);
        $this->assertTrue(S3Storage::setPinnedAddresses([self::pin()]));
        $this->assertSame(self::HELLO, S3Storage::download('hello.txt', 'TEXT', self::BUCKET), (string) S3Storage::getLastError());
    }

    /**
     * DOWNLOAD_STREAM asks for a streamed response, which Guzzle would hand to its PHP-stream
     * handler — that one cannot pin, and would ask the DNS for the ".invalid" name. Pinned, it
     * goes through cURL like every other request.
     */
    public function testAPinnedDownloadStreamGoesThroughThePinToo(): void
    {
        $outcome = self::downloadStreamInChild('http://' . self::PINNED_HOST . ':' . self::$port, [self::pin()], 'hello.txt', null);

        $this->assertTrue($outcome['ok'], (string) $outcome['error']);
        $this->assertSame(self::HELLO, $outcome['body']);
        $this->assertSame(self::PINNED_HOST . ':' . self::$port, self::requests()[0]['host'] ?? null);
    }

    // ---------------------------------------------------------------- download() byte limit

    public function testALimitRefusesADeclaredSizeOverItAndAcceptsOneAtIt(): void
    {
        self::useEndpoint('127.0.0.1');

        $this->assertFalse(S3Storage::download('declared.bin', 'TEXT', self::BUCKET, 4095));
        $this->assertSame(
            "[AWS S3] download(): The object 'declared.bin' in bucket '" . self::BUCKET . "' is 4096 bytes, over the limit of 4095; it was not downloaded.",
            S3Storage::getLastError()
        );
        $this->assertSame(['GET declared.bin'], self::requestedKeys(), 'refused, not retried');

        $this->assertSame(str_repeat('D', 4096), S3Storage::download('declared.bin', 'TEXT', self::BUCKET, 4096), 'exactly at the limit is accepted');
    }

    public function testALimitStopsABodyWithoutContentLengthWhileItArrives(): void
    {
        self::useEndpoint('127.0.0.1');

        $this->assertFalse(S3Storage::download('endless.bin', 'TEXT', self::BUCKET, 100000));
        $this->assertSame(
            "[AWS S3] download(): The object 'endless.bin' in bucket '" . self::BUCKET . "' is larger than the limit of 100000 bytes; the download was stopped and nothing of it was kept.",
            S3Storage::getLastError()
        );

        $outcome = self::endlessOutcome();
        $this->assertTrue($outcome['aborted'], 'the client hung up mid-body');
        $this->assertLessThan(1073741824, $outcome['sent'], 'the endpoint could not send its whole body');
        $this->assertSame(['GET endless.bin'], self::requestedKeys(), 'refused, not retried');
    }

    public function testWithoutALimitTheBodyIsReadWhole(): void
    {
        self::useEndpoint('127.0.0.1');

        $this->assertSame(str_repeat('U', self::UNDECLARED_BYTES), S3Storage::download('undeclared.bin', 'TEXT', self::BUCKET));
        $this->assertSame(str_repeat('U', self::UNDECLARED_BYTES), S3Storage::download('undeclared.bin', 'TEXT', self::BUCKET, self::UNDECLARED_BYTES));
    }

    public function testStreamModeHonoursTheLimit(): void
    {
        self::useEndpoint('127.0.0.1');

        $stream = S3Storage::download('hello.txt', 'STREAM', self::BUCKET, strlen(self::HELLO));
        $this->assertInstanceOf(\Psr\Http\Message\StreamInterface::class, $stream);
        $this->assertSame(self::HELLO, (string) $stream);

        $this->assertFalse(S3Storage::download('undeclared.bin', 'STREAM', self::BUCKET, 1000));
        $this->assertStringContainsString('larger than the limit of 1000 bytes', (string) S3Storage::getLastError());
    }

    public function testSaveOverTheLimitLeavesTheDestinationUntouchedAndNoTemporaryFile(): void
    {
        self::useEndpoint('127.0.0.1');
        $destination = $this->tempPath('kept.bin');
        file_put_contents($destination, 'old');
        $before = glob(self::$fixtureDir . DIRECTORY_SEPARATOR . '*.part') ?: [];

        $this->assertFalse(S3Storage::download('undeclared.bin', 'SAVE:[' . $destination . ']', self::BUCKET, 100000));
        $this->assertStringContainsString('larger than the limit of 100000 bytes', (string) S3Storage::getLastError());
        $this->assertFalse(S3Storage::download('declared.bin', 'SAVE:[' . $destination . ']', self::BUCKET, 4095));
        $this->assertStringContainsString('is 4096 bytes, over the limit of 4095', (string) S3Storage::getLastError());

        $this->assertSame('old', file_get_contents($destination));
        $this->assertSame($before, glob(self::$fixtureDir . DIRECTORY_SEPARATOR . '*.part') ?: [], 'no temporary file is left');

        $this->assertTrue(S3Storage::download('declared.bin', 'SAVE:[' . $destination . ']', self::BUCKET, 4096), (string) S3Storage::getLastError());
        $this->assertSame(str_repeat('D', 4096), file_get_contents($destination));
    }

    /**
     * The SDK retries a 503, with the same sink: every attempt must start from an empty sink, or
     * the object would come back prefixed with the error body of the failed attempt.
     */
    public function testARetriedBoundedDownloadKeepsOnlyTheLastAttempt(): void
    {
        self::useEndpoint('127.0.0.1');

        $this->assertSame(self::HELLO, S3Storage::download('flaky.txt', 'TEXT', self::BUCKET, 1000), (string) S3Storage::getLastError());
        $this->assertSame(['GET flaky.txt', 'GET flaky.txt'], self::requestedKeys(), 'premise: the 503 was retried');

        @unlink(self::$fixtureDir . DIRECTORY_SEPARATOR . 'flaky.state');
        $destination = $this->tempPath('flaky.txt');
        $this->assertTrue(S3Storage::download('flaky.txt', 'SAVE:[' . $destination . ']', self::BUCKET, 1000), (string) S3Storage::getLastError());
        $this->assertSame(self::HELLO, file_get_contents($destination));
    }

    /** The limit holds on a pinned connection too, where DOWNLOAD_STREAM is buffered first. */
    public function testALimitHoldsOnAPinnedConnection(): void
    {
        self::useEndpoint(self::PINNED_HOST);
        $this->assertTrue(S3Storage::setPinnedAddresses([self::pin()]));

        $this->assertFalse(S3Storage::download('endless.bin', 'TEXT', self::BUCKET, 100000));
        $this->assertStringContainsString('larger than the limit of 100000 bytes', (string) S3Storage::getLastError());
        $this->assertTrue(self::endlessOutcome()['aborted']);

        @unlink(self::$fixtureDir . DIRECTORY_SEPARATOR . 'stream.log');
        $outcome = self::downloadStreamInChild('http://' . self::PINNED_HOST . ':' . self::$port, [self::pin()], 'endless.bin', 100000);
        $this->assertFalse($outcome['ok']);
        $this->assertStringContainsString('larger than the limit of 100000 bytes', (string) $outcome['error']);
        $this->assertSame('', $outcome['body'], 'buffered before the relay: nothing was sent to the client');
        $this->assertTrue(self::endlessOutcome()['aborted']);
    }

    /** Unpinned, DOWNLOAD_STREAM relays as it arrives, and stops at the chunk that crosses the limit. */
    public function testDownloadStreamStopsTheRelayAtTheLimit(): void
    {
        $outcome = self::downloadStreamInChild('http://127.0.0.1:' . self::$port, null, 'endless.bin', 3 * 65536);

        $this->assertFalse($outcome['ok']);
        $this->assertStringContainsString('larger than the limit of 196608 bytes; the relay stopped after', (string) $outcome['error']);
        $this->assertLessThanOrEqual(3 * 65536, strlen($outcome['body']), 'never more than the limit reaches the client');
        $this->assertTrue(self::endlessOutcome()['aborted']);
    }

    // ---------------------------------------------------------------- setTimeouts()

    /**
     * drip.txt declares 1000 bytes and sends one every 0.25 s: unbounded, it holds the request for
     * four minutes. The SDK retries a timed-out request (3 attempts), so the bound is per attempt.
     */
    public function testATotalTimeoutEndsAStallingEndpoint(): void
    {
        self::useEndpoint('127.0.0.1');
        $this->assertTrue(S3Storage::setTimeouts(null, 1));

        $started = microtime(true);
        $this->assertFalse(S3Storage::download('drip.txt', 'TEXT', self::BUCKET));
        $elapsed = microtime(true) - $started;

        $this->assertStringContainsString("Error downloading 'drip.txt'", (string) S3Storage::getLastError());
        $this->assertStringContainsString('cURL error 28', (string) S3Storage::getLastError(), 'the timeout, named');
        $this->assertLessThan(20, $elapsed, 'three attempts of about one second, plus back-off');
        $this->assertGreaterThanOrEqual(1, count(self::requests()));
        $this->assertLessThanOrEqual(3, count(self::requests()));
    }

    public function testALowSpeedBoundEndsAStallingEndpointOnAPinnedConnection(): void
    {
        self::useEndpoint(self::PINNED_HOST);
        $this->assertTrue(S3Storage::setPinnedAddresses([self::pin()]));
        $this->assertTrue(S3Storage::setTimeouts(5, null, ['bytes' => 100, 'seconds' => 1]));

        $started = microtime(true);
        $this->assertFalse(S3Storage::download('drip.txt', 'TEXT', self::BUCKET));

        $this->assertStringContainsString('cURL error 28', (string) S3Storage::getLastError());
        $this->assertLessThan(20, microtime(true) - $started);
        $this->assertSame(self::PINNED_HOST . ':' . self::$port, self::requests()[0]['host'] ?? null, 'through the pin');
    }

    /** Unpinned, DOWNLOAD_STREAM reads the body itself (PHP-stream handler): the relay keeps the bound. */
    public function testTheDownloadStreamRelayKeepsTheTotalTimeout(): void
    {
        $started = microtime(true);
        $outcome = self::downloadStreamInChild('http://127.0.0.1:' . self::$port, null, 'drip.txt', null, [null, 1, null]);

        $this->assertFalse($outcome['ok']);
        $this->assertStringContainsString("'drip.txt' in bucket '" . self::BUCKET . "' took longer than the total timeout of 1 s (setTimeouts()); the relay stopped after", (string) $outcome['error']);
        $this->assertLessThan(20, microtime(true) - $started);
        $this->assertLessThan(1000, strlen($outcome['body']));
    }

    public function testTheDownloadStreamRelayKeepsTheLowSpeedBound(): void
    {
        $outcome = self::downloadStreamInChild('http://127.0.0.1:' . self::$port, null, 'drip.txt', null, [null, null, ['bytes' => 100, 'seconds' => 1]]);

        $this->assertFalse($outcome['ok']);
        $this->assertStringContainsString('arrived slower than 100 bytes/s for 1 s (setTimeouts()); the relay stopped after', (string) $outcome['error']);
    }

    // ---------------------------------------------------------------- listings that never end

    public function testAListingThatNeverEndsStopsAtThePageCap(): void
    {
        self::useEndpoint('127.0.0.1');
        $this->assertTrue(S3Storage::setMaxListPages(5));

        $this->assertFalse(S3Storage::list('endless/', false, self::BUCKET));
        $this->assertStringContainsString('is still truncated after 5 pages, the cap of setMaxListPages(); stopped. Refusing to return a partial list as complete.', (string) S3Storage::getLastError());
        $this->assertCount(5, self::requests(), 'five ListObjectsV2 requests, not one more');
        $this->assertSame(['GET'], array_values(array_unique(array_column(self::requests(), 'method'))));
    }

    public function testADeletionWhoseListingNeverEndsStopsAtThePageCap(): void
    {
        self::useEndpoint('127.0.0.1');
        $this->assertTrue(S3Storage::setMaxListPages(5));

        $this->assertFalse(S3Storage::delete('endless/', true, self::BUCKET));
        $this->assertStringContainsString('the cap of setMaxListPages(); stopped. 5 object(s) were deleted.', (string) S3Storage::getLastError());
        $this->assertSame(5, count(array_filter(self::requests(), static fn (array $r): bool => $r['method'] === 'GET')));

        $this->assertFalse(S3Storage::deleteAllVersions('a.pdf', self::BUCKET));
        $this->assertStringContainsString('the cap of setMaxListPages(); stopped. 5 version(s) were deleted.', (string) S3Storage::getLastError());
        $this->assertSame(10, count(array_filter(self::requests(), static fn (array $r): bool => $r['method'] === 'GET')));
    }

    // ---------------------------------------------------------------- S3 Express, request options

    /**
     * A directory-bucket name would switch the SDK to S3 Express, whose session credentials it
     * fetches through a client of its own: no endpoint, no pin, the host's own AWS credentials.
     * Refused by name, and with session auth off nothing but the pinned address is ever asked.
     */
    public function testAnS3ExpressBucketReachesNothingButThePinnedAddress(): void
    {
        self::useEndpoint(self::PINNED_HOST);
        $this->assertTrue(S3Storage::setPinnedAddresses([self::pin()]));
        $express = 'data--usw2-az1--x-s3';
        $file = $this->tempPath('upload.txt');
        file_put_contents($file, 'payload');

        $this->assertFalse(S3Storage::download('hello.txt', 'TEXT', $express));
        $this->assertStringContainsString('directory buckets are not supported', (string) S3Storage::getLastError());
        $this->assertFalse(S3Storage::upload('hello.txt', $file, true, [], $express));
        $this->assertFalse(S3Storage::presignedGetUrl('hello.txt', 60, [], $express));
        $this->assertFalse(S3Storage::list('', false, $express));

        // Past the name check, straight through the class's own client: still nothing leaves.
        $client = (new \ReflectionMethod(S3Storage::class, 'getClient'))->invoke(null);
        $this->assertFalse($client->getConfig('s3_express_identity_provider'), 'no session client can be built');
        try {
            $client->headObject(['Bucket' => $express, 'Key' => 'hello.txt']);
            $this->fail('the request must be refused');
        } catch (\Aws\Exception\AwsException $e) {
            $this->assertStringContainsString("'{$express}." . self::PINNED_HOST . ':' . self::$port . "' has no pinned address; nothing was sent", $e->getMessage());
        }
        $this->assertSame([], self::requests(), 'nothing reached the network');
    }

    /** What a request carries in its own '@http' cannot loosen the pin. */
    public function testARequestsOwnCurlOptionsHandlerAndProxyCannotLoosenThePin(): void
    {
        self::useEndpoint(self::PINNED_HOST);
        $this->assertTrue(S3Storage::setPinnedAddresses([self::pin()]));
        $dead = self::findFreePort(); // nothing listens there
        $handlerCalled = false;
        $file = $this->tempPath('upload.txt');
        file_put_contents($file, 'payload');

        $url = S3Storage::upload('pinned.txt', $file, true, ['@http' => [
            'curl'    => [CURLOPT_CONNECT_TO => [self::PINNED_HOST . ':' . self::$port . ':127.0.0.1:' . $dead]],
            'handler' => static function () use (&$handlerCalled) {
                $handlerCalled = true;
                return \GuzzleHttp\Promise\Create::rejectionFor(new \RuntimeException('the request went through the caller\'s handler'));
            },
            'proxy'   => 'http://127.0.0.1:' . $dead,
        ]], self::BUCKET);

        $this->assertIsString($url, (string) S3Storage::getLastError());
        $this->assertFalse($handlerCalled, 'the caller\'s handler would have replaced the whole cURL stack');
        $this->assertSame(['PUT pinned.txt'], self::requestedKeys(), 'reached the pinned address, not the one CURLOPT_CONNECT_TO named');
    }

    /** With a pin, the only literal address that needs no entry is the endpoint's own. */
    public function testOnlyTheEndpointsOwnLiteralAddressPassesThePin(): void
    {
        self::useEndpoint('127.0.0.1');
        $this->assertTrue(S3Storage::setPinnedAddresses([]));
        $handler = (new \ReflectionMethod(S3Storage::class, 'connectionHandler'))->invoke(null);
        $send = static function (string $url) use ($handler): string {
            try {
                return (string) $handler(new \GuzzleHttp\Psr7\Request('GET', $url), [])->wait()->getBody();
            } catch (\GuzzleHttp\Promise\RejectionException $e) {
                return 'refused: ' . $e->getReason()['exception']->getMessage();
            }
        };
        $path = '/' . self::BUCKET . '/hello.txt';
        $other = self::$port === 65535 ? 65534 : self::$port + 1;

        $this->assertSame(self::HELLO, $send('http://127.0.0.1:' . self::$port . $path));
        $this->assertStringContainsString("'127.0.0.2:" . self::$port . "' has no pinned address", $send('http://127.0.0.2:' . self::$port . $path));
        $this->assertStringContainsString("'127.0.0.1:" . $other . "' has no pinned address", $send('http://127.0.0.1:' . $other . $path));
        $this->assertStringContainsString("'[::1]:" . self::$port . "' has no pinned address", $send('http://[::1]:' . self::$port . $path));
        $this->assertSame(['GET hello.txt'], self::requestedKeys());
    }
}
