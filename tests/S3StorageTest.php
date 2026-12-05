<?php

namespace VD\PHPHelper\Tests;

use Aws\MockHandler;
use Aws\Result;
use Aws\S3\Exception\S3Exception;
use Aws\S3\S3Client;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\TestCase;
use VD\PHPHelper\S3Storage;

/**
 * Offline contract tests for S3Storage.
 *
 * NO LIVE AWS. Nothing here performs a network request. Two facts make this possible:
 *  - `new S3Client([...])` is construction-only: it resolves config locally and does not
 *    contact AWS. So the credential guards in getClient(), and the endpoint/region/
 *    addressing-style config it builds, are fully exercisable by inspecting the client.
 *  - Every public method validates its arguments (mode, extension, local file, key) BEFORE
 *    issuing an S3 request, so each DENIED path returns without touching the network.
 *
 * The accepted paths that would actually call S3 (a real upload/download/list/copy/delete
 * against a bucket) are NOT covered here and are reported as `untestable`.
 *
 * The credentials below are inert placeholders; they are never authenticated.
 */
final class S3StorageTest extends TestCase
{
    private const TEST_ID = 'test-access-id';
    private const TEST_TOKEN = 'test-token-value';
    private const TEST_BUCKET = 'phphelper-unit-bucket';

    /** A Cloudflare R2 S3 API endpoint (never contacted). */
    private const R2_ENDPOINT = 'https://0123456789abcdef.r2.cloudflarestorage.com';

    /** @var string[] */
    private array $tempFiles = [];

    /** Names of the AWS commands the subject issued, in order. @var string[] */
    private array $awsCommands = [];

    /** Params of each issued AWS command, keyed by command name. @var array<string, array<int, array>> */
    private array $awsParams = [];

    /**
     * The HTTP request of each issued AWS command, built and signed, keyed by command name.
     *
     * @var array<string, array<int, \Psr\Http\Message\RequestInterface>>
     */
    private array $awsRequests = [];

    /**
     * Environment variables a test changed through setEnv(), with their original value (false:
     * unset), put back by tearDown().
     *
     * @var array<string, string|false>
     */
    private array $envBackup = [];

    protected function setUp(): void
    {
        // S3Storage is entirely static/process-global: isolate every test.
        S3Storage::reset();
        $this->awsCommands = [];
        $this->awsParams = [];
        $this->awsRequests = [];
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

    /**
     * Creates a real temp file (inside sys_get_temp_dir() only) for the upload guards.
     */
    private function tempFile(string $extension = '.txt'): string
    {
        $path = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 's3storage_test_' . bin2hex(random_bytes(8)) . $extension;
        file_put_contents($path, 'unit-test-payload');
        $this->tempFiles[] = $path;

        return $path;
    }

    /**
     * Supplies credentials + a default bucket so getClient() builds a (local, unauthenticated)
     * S3Client. Needed to reach the guards that sit AFTER the "client is null" check.
     */
    private static function configure(): void
    {
        S3Storage::setKey(self::TEST_ID);
        S3Storage::setSecret(self::TEST_TOKEN);
        S3Storage::setBucket(self::TEST_BUCKET);
    }

    /** Reads the private static client singleton. */
    private static function peekClient(): ?object
    {
        return (new \ReflectionProperty(S3Storage::class, 'client'))->getValue();
    }

    /**
     * Forces the client to be built without any network call: upload() constructs the client
     * first, then rejects a nonexistent local file.
     */
    private static function buildClientOffline(): void
    {
        self::configure();
        S3Storage::upload('warmup/file.txt', '/definitely/not/here.txt');
    }

    /**
     * Builds the singleton client under a given configuration and returns it for inspection.
     *
     * Still zero network: `new S3Client([...])` resolves its config locally, and upload()
     * builds the client BEFORE it rejects the nonexistent local file. Note no bucket is
     * registered here on purpose — the client does not need one, which is the point.
     */
    private function buildClientWith(callable $configure): S3Client
    {
        S3Storage::setKey(self::TEST_ID);
        S3Storage::setSecret(self::TEST_TOKEN);
        $configure();

        S3Storage::upload('warmup/file.txt', '/definitely/not/here.txt', true, [], self::TEST_BUCKET);

        $client = self::peekClient();
        $this->assertInstanceOf(S3Client::class, $client, 'precondition: the client must have been built offline');

        return $client;
    }

    /**
     * Installs an S3Client whose HTTP transport is the AWS SDK's own MockHandler, and injects
     * it as the class singleton. NOTHING here mocks S3Storage: the subject runs its real
     * logic, and only AWS's wire layer is replaced, so no request leaves the machine.
     *
     * $responses are consumed in order, one per AWS command. Each entry is either an
     * Aws\Result (success) or a \Closure($cmd, $req) returning an exception (failure).
     *
     * $withDefaultBucket = false skips setBucket(), for the tests that exercise per-call
     * bucket resolution with no default registered.
     *
     * The client is addressed as getClient() would address it: the region, the endpoint from
     * setEndpoint() (none: AWS) and the resolved addressing style. Call those setters BEFORE
     * this method — each of them drops the cached client, which would discard the mock.
     */
    private function installMockS3(array $responses, bool $withDefaultBucket = true): void
    {
        $mock = $this->recordingMock($responses);

        $config = [
            'region' => S3Storage::getRegion(),
            'version' => 'latest',
            'credentials' => ['key' => self::TEST_ID, 'secret' => self::TEST_TOKEN],
            'handler' => $mock,
            // The SDK retries 5xx by default, which would silently drain the mock queue and
            // turn a simulated AWS failure into a confusing "Mock queue is empty" error.
            'retries' => 0,
            'use_path_style_endpoint' => S3Storage::getUsePathStyleEndpoint(),
            // As clientConfig() builds the class client: without it, an S3 Express bucket name would
            // make the SDK build a client of its own and call CreateSession with the developer's
            // real AWS credentials, and no queued response would ever see it.
            'disable_express_session_auth' => true,
        ];
        if (S3Storage::getEndpoint() !== null) {
            $config['endpoint'] = S3Storage::getEndpoint();
        }
        $client = new S3Client($config);

        if ($withDefaultBucket) {
            S3Storage::setBucket(self::TEST_BUCKET);
        }
        (new \ReflectionProperty(S3Storage::class, 'client'))->setValue(null, $client);
    }

    /**
     * The SDK's MockHandler answering $responses in order, each command recorded (awsCommands,
     * awsParams, awsRequests) — then ONE recording sentinel that answers with an error.
     *
     * Without the sentinel, a request beyond the queue made the MockHandler throw "Mock queue is
     * empty" before anything was recorded, which the subject turns into a plain false: an
     * assertion such as "awsCommands === [] (refused before any request)" could not fail. Now
     * every request is recorded, the unexpected one included.
     */
    private function recordingMock(array $responses): MockHandler
    {
        $mock = new MockHandler();
        $responses[] = static fn ($cmd, $req) => new S3Exception('Unexpected request: the test queued no response for ' . $cmd->getName() . '.', $cmd);

        foreach ($responses as $response) {
            $mock->append(function ($cmd, $req) use ($response) {
                $this->awsCommands[] = $cmd->getName();
                $this->awsParams[$cmd->getName()][] = $cmd->toArray();
                $this->awsRequests[$cmd->getName()][] = $req;

                return $response instanceof \Closure ? $response($cmd, $req) : $response;
            });
        }

        return $mock;
    }

    /** Builds an AWS failure carrying a specific HTTP status (the SDK reads it back via getStatusCode()). */
    private static function awsFailure(int $status, string $message = 'Simulated failure'): \Closure
    {
        return static fn ($cmd, $req) => new S3Exception($message, $cmd, ['response' => new Response($status)]);
    }

    /** Sets (or, with null, unsets) an environment variable for this test only; tearDown() restores it. */
    private function setEnv(string $name, ?string $value): void
    {
        if (!array_key_exists($name, $this->envBackup)) {
            $this->envBackup[$name] = getenv($name);
        }
        putenv($value === null ? $name : "{$name}={$value}");
    }

    /**
     * Keeps the developer's own AWS configuration out of the SDK's endpoint resolution: no
     * AWS_ENDPOINT_URL* variables, and a shared config file that does not exist (or $configIni,
     * written to a temp file, when given).
     */
    private function isolateAwsConfiguration(?string $configIni = null): void
    {
        foreach (['AWS_ENDPOINT_URL', 'AWS_ENDPOINT_URL_S3', 'AWS_IGNORE_CONFIGURED_ENDPOINT_URLS', 'AWS_PROFILE'] as $name) {
            $this->setEnv($name, null);
        }
        $config = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 's3storage_test_' . bin2hex(random_bytes(8)) . '.ini';
        if ($configIni !== null) {
            file_put_contents($config, $configIni);
            $this->tempFiles[] = $config;
        }
        $this->setEnv('AWS_CONFIG_FILE', $config);
    }

    /**
     * Swaps the HTTP handler of the client the CLASS ITSELF builds (getClient()) for the SDK's
     * MockHandler, recording each command like installMockS3(). Unlike installMockS3(), the
     * client is exactly the production one, so an endpoint the SDK configured by itself
     * (AWS_ENDPOINT_URL_S3 …) is the one the requests go to. Call the setters first.
     */
    private function installMockOnTheClassClient(array $responses): S3Client
    {
        self::configure();
        $client = (new \ReflectionMethod(S3Storage::class, 'getClient'))->invoke(null);
        $this->assertInstanceOf(S3Client::class, $client, 'precondition: the class built its client');

        $client->getHandlerList()->setHandler($this->recordingMock($responses));

        return $client;
    }

    // ---------------------------------------------------------------------
    // reset() / defaults
    // ---------------------------------------------------------------------

    public function testResetRestoresDocumentedDefaults(): void
    {
        self::configure();
        S3Storage::setDebug(true);
        S3Storage::setNoOperation(true);
        S3Storage::setEndpoint('http://127.0.0.1:9000');
        S3Storage::setUsePathStyleEndpoint(false);

        S3Storage::reset();

        $this->assertNull(S3Storage::getBucket(), 'reset() must clear the default bucket');
        $this->assertSame('us-east-1', S3Storage::getRegion(), 'reset() must restore the fallback region');
        $this->assertFalse(S3Storage::getDebug(), 'reset() must disable debug');
        $this->assertNull(S3Storage::getLastError(), 'reset() must clear lastError');
        $this->assertNull(self::peekClient(), 'reset() must drop the cached client');
        $this->assertNull(S3Storage::getEndpoint(), 'reset() must clear the custom endpoint');
        $this->assertFalse(
            S3Storage::getUsePathStyleEndpoint(),
            'reset() must drop the path-style override back to the automatic default (AWS => virtual-host)'
        );
    }

    public function testGetLastErrorIsNullBeforeAnyOperation(): void
    {
        $this->assertNull(S3Storage::getLastError());
    }

    // ---------------------------------------------------------------------
    // region
    // ---------------------------------------------------------------------

    public function testGetRegionFallsBackToUsEast1WhenUnset(): void
    {
        $this->assertSame('us-east-1', S3Storage::getRegion());
    }

    public function testSetRegionOverridesTheFallback(): void
    {
        S3Storage::setRegion('sa-east-1');

        $this->assertSame('sa-east-1', S3Storage::getRegion());
    }

    // ---------------------------------------------------------------------
    // NEW (pass 2): custom endpoint support. getClient() used to build the S3Client from a
    // hardcoded config with no way to point it anywhere but AWS — which is precisely why an
    // S3-compatible container could not be used to exercise this class.
    //
    // Asserted through the BUILT CLIENT'S CONFIG, which the SDK resolves locally. Zero
    // network: no endpoint here is ever contacted.
    // ---------------------------------------------------------------------

    public function testDefaultsToTheAwsEndpointDerivedFromTheRegion(): void
    {
        $client = $this->buildClientWith(fn () => S3Storage::setRegion('sa-east-1'));

        $endpoint = (string)$client->getEndpoint();
        // Asserted by shape, not literal: the host is the SDK's to derive, not this contract's.
        $this->assertStringContainsString('amazonaws.com', $endpoint, 'no custom endpoint => real AWS');
        $this->assertStringContainsString('sa-east-1', $endpoint, 'the region must drive the AWS endpoint');
        $this->assertNull(S3Storage::getEndpoint());
    }

    public function testCustomEndpointIsPassedToTheBuiltClient(): void
    {
        $client = $this->buildClientWith(fn () => S3Storage::setEndpoint('http://127.0.0.1:9000'));

        $this->assertSame('http://127.0.0.1:9000', (string)$client->getEndpoint());
    }

    public function testCustomEndpointMayCarryAPathPrefix(): void
    {
        // Some gateways expose S3 under a prefix; the path must survive.
        $client = $this->buildClientWith(fn () => S3Storage::setEndpoint('https://gw.example.com/s3'));

        $this->assertSame('https://gw.example.com/s3', (string)$client->getEndpoint());
    }

    public function testCustomEndpointRoundTripsAndStripsATrailingSlash(): void
    {
        $this->assertTrue(S3Storage::setEndpoint('http://127.0.0.1:9000/'));
        $this->assertSame('http://127.0.0.1:9000', S3Storage::getEndpoint());
    }

    public function testEndpointCanBeClearedBackToAws(): void
    {
        $this->assertTrue(S3Storage::setEndpoint('http://127.0.0.1:9000'));

        $this->assertTrue(S3Storage::setEndpoint(null), 'null clears the endpoint');
        $this->assertNull(S3Storage::getEndpoint());

        $this->assertTrue(S3Storage::setEndpoint('http://127.0.0.1:9000'));
        $this->assertTrue(S3Storage::setEndpoint(''), 'an empty string clears it too');
        $this->assertNull(S3Storage::getEndpoint());
    }

    /**
     * The AWS SDK does NOT validate the endpoint: it accepts "not a url" and turns it into
     * the relative "not%20a%20url", yielding a client that signs this deployment's
     * credentials for a nonsense host. setEndpoint() rejects that locally instead.
     */
    public function testSetEndpointRejectsMalformedValuesTheSdkWouldSilentlyAccept(): void
    {
        $this->assertFalse(S3Storage::setEndpoint('not a url'));
        $this->assertStringContainsString('must be an absolute http(s) URL', (string)S3Storage::getLastError());
        $this->assertNull(S3Storage::getEndpoint(), 'a rejected endpoint must not be stored');

        $this->assertFalse(S3Storage::setEndpoint('minio.internal:9000'), 'a scheme is required');
        $this->assertFalse(S3Storage::setEndpoint('ftp://minio.internal'), 'only http/https address an S3 API');
        $this->assertFalse(S3Storage::setEndpoint('https://'), 'a host is required');
        $this->assertFalse(S3Storage::setEndpoint('/just/a/path'), 'a relative path is not an endpoint');
    }

    public function testSetEndpointRejectsAQueryStringOrFragment(): void
    {
        $this->assertFalse(S3Storage::setEndpoint('http://minio.internal:9000?x=1'));
        $this->assertStringContainsString('must not carry a query string or fragment', (string)S3Storage::getLastError());

        $this->assertFalse(S3Storage::setEndpoint('http://minio.internal:9000#frag'));
    }

    public function testARejectedEndpointLeavesThePreviousOneIntact(): void
    {
        $this->assertTrue(S3Storage::setEndpoint('https://minio.example.com:9000'));

        $this->assertFalse(S3Storage::setEndpoint('!!not a url!!'));
        $this->assertSame(
            'https://minio.example.com:9000',
            S3Storage::getEndpoint(),
            'a rejected endpoint must not clobber the working one'
        );
    }

    public function testSetEndpointInvalidatesTheCachedClient(): void
    {
        self::buildClientOffline();
        $this->assertNotNull(self::peekClient(), 'precondition: a client is cached');

        $this->assertTrue(S3Storage::setEndpoint('http://127.0.0.1:9000'));

        $this->assertNull(
            self::peekClient(),
            'setEndpoint() must drop the cached client, otherwise the switch keeps addressing the OLD host '
            . '(and keeps sending this deployment credentials there)'
        );
    }

    public function testClearingTheEndpointAlsoInvalidatesTheCachedClient(): void
    {
        S3Storage::setEndpoint('http://127.0.0.1:9000');
        self::buildClientOffline();
        $this->assertNotNull(self::peekClient());

        $this->assertTrue(S3Storage::setEndpoint(null));

        $this->assertNull(self::peekClient(), 'going back to AWS must rebuild the client too');
    }

    public function testARejectedEndpointDoesNotInvalidateTheCachedClient(): void
    {
        self::buildClientOffline();
        $this->assertNotNull(self::peekClient());

        $this->assertFalse(S3Storage::setEndpoint('not a url'));

        $this->assertNotNull(self::peekClient(), 'nothing changed, so there is nothing to rebuild');
    }

    // ---------------------------------------------------------------------
    // Path-style addressing: a separate toggle with a tri-state default.
    // ---------------------------------------------------------------------

    public function testPathStyleDefaultsOffForAwsAndOnForACustomEndpoint(): void
    {
        $this->assertFalse(S3Storage::getUsePathStyleEndpoint(), 'AWS uses virtual-host style');

        S3Storage::setEndpoint('http://minio.internal:9000');
        $this->assertTrue(
            S3Storage::getUsePathStyleEndpoint(),
            'MinIO and most S3-compatible servers require path-style; virtual-host does not work against them'
        );
    }

    public function testCustomEndpointBuildsAPathStyleClientByDefault(): void
    {
        $client = $this->buildClientWith(fn () => S3Storage::setEndpoint('http://127.0.0.1:9000'));

        $this->assertTrue($client->getConfig('use_path_style_endpoint'));
    }

    public function testAwsClientIsBuiltVirtualHostStyle(): void
    {
        $client = $this->buildClientWith(fn () => null);

        $this->assertFalse($client->getConfig('use_path_style_endpoint'));
    }

    public function testPathStyleCanBeForcedOffForAVirtualHostStyleProvider(): void
    {
        // DigitalOcean Spaces / Wasabi serve virtual-host style from a custom endpoint and
        // break under path-style: implying path-style from the endpoint alone, with no
        // override, would leave them unusable.
        $client = $this->buildClientWith(function () {
            S3Storage::setEndpoint('https://nyc3.digitaloceanspaces.com');
            S3Storage::setUsePathStyleEndpoint(false);
        });

        $this->assertFalse(
            $client->getConfig('use_path_style_endpoint'),
            'an explicit override must beat the endpoint-implied default'
        );
    }

    public function testPathStyleCanBeForcedOnWithoutACustomEndpoint(): void
    {
        $client = $this->buildClientWith(fn () => S3Storage::setUsePathStyleEndpoint(true));

        $this->assertTrue($client->getConfig('use_path_style_endpoint'));
        $this->assertNull(S3Storage::getEndpoint(), 'forcing path-style must not invent an endpoint');
    }

    public function testNullRestoresTheAutomaticPathStyleDefault(): void
    {
        S3Storage::setEndpoint('http://minio.internal:9000');
        S3Storage::setUsePathStyleEndpoint(false);
        $this->assertFalse(S3Storage::getUsePathStyleEndpoint());

        S3Storage::setUsePathStyleEndpoint(null);
        $this->assertTrue(S3Storage::getUsePathStyleEndpoint(), 'null restores the automatic rule');
    }

    public function testSetUsePathStyleEndpointInvalidatesTheCachedClient(): void
    {
        self::buildClientOffline();
        $this->assertNotNull(self::peekClient());

        S3Storage::setUsePathStyleEndpoint(true);

        $this->assertNull(
            self::peekClient(),
            'addressing style is baked into the client at construction, so it must be rebuilt'
        );
    }

    // ---------------------------------------------------------------------
    // setBucket() validation — the documented accepted values and rejections
    // ---------------------------------------------------------------------

    public function testSetBucketNormalisesCaseAndSurroundingWhitespace(): void
    {
        $this->assertTrue(S3Storage::setBucket('  MyBucket.Name-01  '));
        $this->assertSame('mybucket.name-01', S3Storage::getBucket());
    }

    public function testSetBucketAcceptsTheDocumentedLengthBoundaries(): void
    {
        $this->assertTrue(S3Storage::setBucket('abc'), '3 chars is the documented lower bound');
        $this->assertSame('abc', S3Storage::getBucket());

        $max = str_repeat('a', 63);
        $this->assertTrue(S3Storage::setBucket($max), '63 chars is the documented upper bound');
        $this->assertSame($max, S3Storage::getBucket());
    }

    public function testSetBucketRejectsEmptyAndNull(): void
    {
        $this->assertFalse(S3Storage::setBucket(''));
        $this->assertStringContainsString('cannot be empty', (string)S3Storage::getLastError());

        $this->assertFalse(S3Storage::setBucket(null));
        $this->assertStringContainsString('cannot be empty', (string)S3Storage::getLastError());

        $this->assertFalse(S3Storage::setBucket('   '), 'whitespace-only is empty after trim');
        $this->assertNull(S3Storage::getBucket());
    }

    public function testSetBucketRejectsLengthsOutsideTheBoundaries(): void
    {
        $this->assertFalse(S3Storage::setBucket('ab'));
        $this->assertStringContainsString('between 3 and 63 characters', (string)S3Storage::getLastError());

        $this->assertFalse(S3Storage::setBucket(str_repeat('a', 64)));
        $this->assertStringContainsString('between 3 and 63 characters', (string)S3Storage::getLastError());
    }

    public function testSetBucketRejectsCharactersOutsideTheDocumentedAlphabet(): void
    {
        // Underscore is the classic one: legal in many stores, illegal in S3.
        $this->assertFalse(S3Storage::setBucket('my_bucket'));
        $this->assertStringContainsString('may contain only lowercase letters', (string)S3Storage::getLastError());

        $this->assertFalse(S3Storage::setBucket('my bucket'));
        $this->assertFalse(S3Storage::setBucket('bucket/path'));
    }

    public function testSetBucketRejectsIpv4FormattedNames(): void
    {
        $this->assertFalse(S3Storage::setBucket('192.168.0.1'));
        $this->assertStringContainsString('must not be in the format of an IP address', (string)S3Storage::getLastError());
    }

    public function testSetBucketAcceptsNamesThatMerelyResembleAnIp(): void
    {
        // Only a full 4-octet name is rejected; these are legal bucket names.
        $this->assertTrue(S3Storage::setBucket('192.168.0.1x'));
        $this->assertTrue(S3Storage::setBucket('192.168.0'));
    }

    public function testRejectedSetBucketLeavesThePreviousBucketIntact(): void
    {
        $this->assertTrue(S3Storage::setBucket('valid-bucket'));

        $this->assertFalse(S3Storage::setBucket('!!invalid!!'));
        $this->assertSame('valid-bucket', S3Storage::getBucket(), 'a rejected bucket must not clobber the current one');
    }

    // ---------------------------------------------------------------------
    // debug
    // ---------------------------------------------------------------------

    public function testSetDebugRoundTripsAndDefaultsToFalse(): void
    {
        $this->assertFalse(S3Storage::getDebug());

        S3Storage::setDebug(true);
        $this->assertTrue(S3Storage::getDebug());

        S3Storage::setDebug(false);
        $this->assertFalse(S3Storage::getDebug());
    }

    // ---------------------------------------------------------------------
    // FINDING: no-op mode raised an uncaught TypeError out of getKey()/getSecret().
    // Every assertion below fatalled before the fix:
    //   TypeError: getKey(): Return value must be of type string, null returned
    // TypeError is an \Error, so it escaped every documented catch(\Exception).
    // ---------------------------------------------------------------------

    public function testNoOperationModeReturnsBenignValuesWithoutAnyCredentials(): void
    {
        S3Storage::setNoOperation(true);

        $this->assertTrue(S3Storage::createBucket(), 'no-op createBucket() must report logical success');
        $this->assertTrue(S3Storage::upload('a/b.txt', $this->tempFile()), 'no-op upload() must report logical success');
        $this->assertTrue(S3Storage::copy('a/b.txt', 'a/c.txt'), 'no-op copy() must report logical success');
        $this->assertTrue(S3Storage::move('a/b.txt', 'a/c.txt'), 'no-op move() must report logical success');
        $this->assertTrue(S3Storage::rename('a/b.txt', 'a/c.txt'), 'no-op rename() must report logical success');
        $this->assertTrue(S3Storage::delete('a/b.txt'), 'no-op delete() must report logical success');
    }

    public function testNoOperationModeReturnsBenignReadValuesWithoutAnyCredentials(): void
    {
        S3Storage::setNoOperation(true);

        $this->assertSame([], S3Storage::list('prefix/'), 'no-op list() must return an empty array');
        $this->assertNull(S3Storage::find('a/b.txt'), 'no-op find() must return null');
        $this->assertFalse(S3Storage::exists('a/b.txt'), 'no-op exists() reports absence');
        $this->assertSame('', S3Storage::download('a/b.txt', 'TEXT'), 'no-op in-memory download returns an empty string');
        $this->assertTrue(S3Storage::download('a/b.txt', 'SAVE:/tmp/b.txt'), 'no-op file download reports logical success');
    }

    public function testNoOperationSuccessLeavesLastErrorNull(): void
    {
        S3Storage::setNoOperation(true);

        $this->assertTrue(S3Storage::upload('a/b.txt', $this->tempFile()));
        $this->assertNull(
            S3Storage::getLastError(),
            'a successful no-op call must not leave a "not configured" message in getLastError()'
        );
    }

    public function testNoOperationModeWorksEvenWhenCredentialsArePresent(): void
    {
        self::configure();
        S3Storage::setNoOperation(true);

        $this->assertTrue(S3Storage::upload('a/b.txt', $this->tempFile()));
        $this->assertNull(self::peekClient(), 'no-op must not build a client at all');
    }

    // ---------------------------------------------------------------------
    // FINDING: the docs equated "not configured" with no-op. They are different:
    // missing config HARD-FAILS (false), it never returns no-op success.
    // ---------------------------------------------------------------------

    public function testUnconfiguredDeploymentHardFailsInsteadOfDegradingToNoOp(): void
    {
        // No setKey/setSecret/setBucket, and no setNoOperation(true).
        $this->assertFalse(S3Storage::createBucket(), 'missing config must NOT be treated as no-op success');
        $this->assertStringContainsString('missing AWS_S3_KEY', (string)S3Storage::getLastError());

        $this->assertFalse(S3Storage::upload('a/b.txt', $this->tempFile()));
        $this->assertFalse(S3Storage::copy('a/b.txt', 'a/c.txt'));
        $this->assertFalse(S3Storage::delete('a/b.txt'));
        $this->assertFalse(S3Storage::list('prefix/'));
        $this->assertFalse(S3Storage::find('a/b.txt'));
        $this->assertFalse(S3Storage::exists('a/b.txt'));
        $this->assertFalse(S3Storage::download('a/b.txt', 'TEXT'));
    }

    public function testMissingSecretAloneStillHardFails(): void
    {
        S3Storage::setKey(self::TEST_ID);
        S3Storage::setBucket(self::TEST_BUCKET);

        $this->assertFalse(S3Storage::createBucket());
        $this->assertStringContainsString('missing AWS_S3_KEY/AWS_S3_SECRET', (string)S3Storage::getLastError());
    }

    // ---------------------------------------------------------------------
    // BEHAVIOR CHANGE (pass 2): the bucket is now required per OPERATION, not per client.
    //
    // This replaces testDefaultBucketIsRequiredEvenWhenBucketIsPassedPerCall(), which pinned
    // the old rule that getClient() refused to build without a registered default — so the
    // per-call $bucket override the class advertised did not actually work. That old test
    // also proved the guard was load-bearing in an unintended way: with the guard removed it
    // FAILED by reaching real AWS ("The AWS Access Key Id you provided does not exist in our
    // records"), because nothing else stopped the call. Hence the mock transport below.
    // ---------------------------------------------------------------------

    /**
     * The pin for the guard that was REMOVED. getClient() is exercised directly because the
     * mock-transport tests below inject the client by reflection and therefore bypass client
     * construction entirely — they would pass with or without the old guard, so they cannot
     * be the evidence for this change. Offline: construction resolves config locally.
     */
    public function testTheClientIsBuiltWithoutAnyRegisteredDefaultBucket(): void
    {
        S3Storage::setKey(self::TEST_ID);
        S3Storage::setSecret(self::TEST_TOKEN);
        $this->assertNull(S3Storage::getBucket(), 'precondition: no default bucket registered');

        $client = (new \ReflectionMethod(S3Storage::class, 'getClient'))->invoke(null);

        $this->assertInstanceOf(
            S3Client::class,
            $client,
            'the client is not bound to a bucket, so it must build without a registered default'
        );
        $this->assertNull(S3Storage::getLastError(), 'building without a default bucket is not an error');
    }

    public function testAPerCallBucketNoLongerRequiresARegisteredDefault(): void
    {
        $this->installMockS3([new Result(['IsTruncated' => false])], false);
        $this->assertNull(S3Storage::getBucket(), 'precondition: no default bucket registered');

        $this->assertSame([], S3Storage::list('', false, 'an-explicitly-passed-bucket'));
        $this->assertSame(
            'an-explicitly-passed-bucket',
            $this->awsParams['ListObjectsV2'][0]['Bucket'] ?? null,
            'the explicit per-call bucket must be the one actually addressed'
        );
    }

    public function testAnOperationWithNoBucketAnywhereStillFailsWithoutReachingAws(): void
    {
        // The guard that matters: dropping the up-front requirement must NOT let an empty
        // bucket through to AWS.
        $this->installMockS3([new Result([])], false);

        $this->assertFalse(S3Storage::list(''));
        $this->assertStringContainsString('missing AWS_S3_BUCKET', (string)S3Storage::getLastError());
        $this->assertSame([], $this->awsCommands, 'an empty bucket must never reach AWS');
    }

    public function testEveryOperationRefusesToReachAwsWithoutAResolvableBucket(): void
    {
        // No responses queued: any AWS command would fail loudly on an empty mock queue.
        $this->installMockS3([], false);

        $this->assertFalse(S3Storage::createBucket());
        $this->assertFalse(S3Storage::upload('a/b.txt', $this->tempFile()));
        $this->assertFalse(S3Storage::copy('a/x.pdf', 'a/y.pdf'));
        $this->assertFalse(S3Storage::delete('a/b.txt'));
        $this->assertFalse(S3Storage::list('p/'));
        $this->assertFalse(S3Storage::find('a/b.txt'));
        $this->assertFalse(S3Storage::exists('a/b.txt'));
        $this->assertFalse(S3Storage::download('a/b.txt', 'TEXT'));

        $this->assertSame([], $this->awsCommands, 'no operation may reach AWS without a bucket');
    }

    public function testDefaultBucketIsStillUsedWhenNoPerCallBucketIsGiven(): void
    {
        $this->installMockS3([new Result(['IsTruncated' => false])]);

        $this->assertSame([], S3Storage::list('p/'));
        $this->assertSame(self::TEST_BUCKET, $this->awsParams['ListObjectsV2'][0]['Bucket'] ?? null);
    }

    /**
     * A per-call bucket used to skip every rule setBucket() enforces. copy() interpolates the
     * source bucket straight into CopySource ("{$fromBucket}/{$fromKey}"), so a name carrying
     * a '/' silently redirected the copy source to another bucket and key prefix.
     */
    public function testAPerCallBucketIsHeldToTheSameNamingRulesAsSetBucket(): void
    {
        $this->installMockS3([new Result([])], false);

        $this->assertFalse(
            S3Storage::copy('a/x.pdf', 'a/y.pdf', false, true, [], 'other-bucket/injected-prefix', self::TEST_BUCKET),
            'a bucket name containing a path separator must be rejected locally'
        );
        $this->assertStringContainsString('may contain only lowercase letters', (string)S3Storage::getLastError());
        $this->assertSame([], $this->awsCommands, 'an invalid bucket name must not reach AWS');
    }

    public function testAPerCallBucketIsNormalisedLikeTheDefaultOne(): void
    {
        $this->installMockS3([new Result(['IsTruncated' => false])], false);

        $this->assertSame([], S3Storage::list('', false, '  MixedCase-Bucket  '));
        $this->assertSame(
            'mixedcase-bucket',
            $this->awsParams['ListObjectsV2'][0]['Bucket'] ?? null,
            'S3 bucket names are lowercase; a per-call bucket is normalised like setBucket() does'
        );
    }

    // ---------------------------------------------------------------------
    // FINDING: setKey()/setSecret()/setRegion() are documented as runtime injection,
    // but the cached client kept the credentials it was constructed with. Before the
    // fix the client survived a rotation and every later request was signed with the
    // OLD key (silent cross-tenant / revoked-credential use).
    // ---------------------------------------------------------------------

    public function testSetKeyInvalidatesTheCachedClientSoRotationTakesEffect(): void
    {
        self::buildClientOffline();
        $this->assertNotNull(self::peekClient(), 'precondition: a client is cached');

        S3Storage::setKey('rotated-access-id');

        $this->assertNull(
            self::peekClient(),
            'setKey() must drop the cached client, otherwise the next request still uses the OLD key'
        );
    }

    public function testSetSecretInvalidatesTheCachedClient(): void
    {
        self::buildClientOffline();
        $this->assertNotNull(self::peekClient());

        S3Storage::setSecret('rotated-token-value');

        $this->assertNull(self::peekClient(), 'setSecret() must drop the cached client');
    }

    public function testSetRegionInvalidatesTheCachedClient(): void
    {
        self::buildClientOffline();
        $this->assertNotNull(self::peekClient());

        S3Storage::setRegion('eu-west-1');

        $this->assertNull(
            self::peekClient(),
            'setRegion() must drop the cached client, otherwise createBucket() sends a LocationConstraint '
            . 'for the new region through a client still pointed at the old endpoint'
        );
    }

    public function testSetBucketDoesNotNeedToInvalidateTheClient(): void
    {
        // The bucket is a per-request argument, not baked into the client.
        self::buildClientOffline();
        $this->assertNotNull(self::peekClient());

        S3Storage::setBucket('another-valid-bucket');

        $this->assertNotNull(self::peekClient(), 'the bucket is per-request; no rebuild is warranted');
    }

    // ---------------------------------------------------------------------
    // upload() guards
    // ---------------------------------------------------------------------

    public function testUploadRejectsAKeyWithoutAnExtension(): void
    {
        self::configure();

        $this->assertFalse(S3Storage::upload('folder/no-extension', $this->tempFile()));
        $this->assertStringContainsString('must end with an extension', (string)S3Storage::getLastError());
    }

    public function testUploadRejectsAMissingOrUnreadableLocalFile(): void
    {
        self::configure();

        $missing = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'absent_' . bin2hex(random_bytes(6)) . '.txt';

        $this->assertFalse(S3Storage::upload('a/b.txt', $missing));
        $this->assertStringContainsString('does not exist or is unreadable', (string)S3Storage::getLastError());
    }

    // ---------------------------------------------------------------------
    // download() argument validation (all reached before any S3 request)
    // ---------------------------------------------------------------------

    public function testDownloadRejectsAnUnknownMode(): void
    {
        $this->assertFalse(S3Storage::download('a/b.txt', 'BOGUS'));
        $this->assertStringContainsString("Mode 'BOGUS' is not permitted", (string)S3Storage::getLastError());
    }

    public function testDownloadModeNameIsCaseInsensitive(): void
    {
        S3Storage::setNoOperation(true);

        // Lowercase mode names resolve like their uppercase form rather than being rejected.
        $this->assertSame('', S3Storage::download('a/b.txt', 'text'));
        $this->assertTrue(S3Storage::download('a/b.txt', 'save:/tmp/b.txt'));
    }

    public function testDownloadSaveModeRequiresAPath(): void
    {
        $this->assertFalse(S3Storage::download('a/b.txt', 'SAVE'));
        $this->assertStringContainsString('was not specified', (string)S3Storage::getLastError());

        $this->assertFalse(S3Storage::download('a/b.txt', 'SAVE:'));
        $this->assertStringContainsString('was not specified', (string)S3Storage::getLastError());

        $this->assertFalse(S3Storage::download('a/b.txt', 'SAVE:[]'));
        $this->assertStringContainsString('was not specified', (string)S3Storage::getLastError());
    }

    public function testDownloadStreamRejectsANegativeChunkSize(): void
    {
        $this->assertFalse(S3Storage::download('a/b.txt', 'DOWNLOAD_STREAM:-5'));
        $this->assertStringContainsString('chunk size in MiB was specified incorrectly', (string)S3Storage::getLastError());
    }

    /**
     * "DOWNLOAD_STREAM:[16]" is the documented notation taken literally, with its brackets — as
     * "SAVE:[path]" is. The rewritten parser (ctype_digit) refused it, so a caller who followed
     * the docblock went from a working stream to a silent false.
     */
    public function testDownloadStreamAcceptsTheBracketedChunkSizeNotation(): void
    {
        S3Storage::setNoOperation(true);

        $this->assertTrue(S3Storage::download('a/b.txt', 'DOWNLOAD_STREAM:[16]'));
        $this->assertTrue(S3Storage::download('a/b.txt', 'DOWNLOAD_STREAM:16'));
        $this->assertTrue(S3Storage::download('a/b.txt', 'DOWNLOAD_STREAM:[ 8 ]'));

        $this->assertFalse(S3Storage::download('a/b.txt', 'DOWNLOAD_STREAM:[0]'));
        $this->assertStringContainsString('chunk size in MiB was specified incorrectly', (string)S3Storage::getLastError());
        $this->assertFalse(S3Storage::download('a/b.txt', 'DOWNLOAD_STREAM:[[16]]'));
    }

    // ---------------------------------------------------------------------
    // FINDING: download() documented the SaveAs/key extension match as merely
    // "recommended ... for consistency". It is a hard precondition: on a mismatch
    // nothing is downloaded and the method returns false. The doc now says REQUIRED;
    // these tests pin the enforcement so the wording cannot drift back.
    // ---------------------------------------------------------------------

    public function testDownloadSaveEnforcesTheExtensionMatchItDocumentsAsRequired(): void
    {
        self::configure();

        $this->assertFalse(
            S3Storage::download('reports/x.pdf', 'SAVE:/tmp/x.txt'),
            'a mismatched destination extension is rejected, not merely discouraged'
        );
        $this->assertStringContainsString('must end with the same extension', (string)S3Storage::getLastError());
    }

    public function testDownloadSaveRejectsAnExtensionlessDestinationSuchAsTempnam(): void
    {
        self::configure();

        // This is the tempnam()/atomic-staging pattern the old "recommended" wording invited.
        $this->assertFalse(S3Storage::download('reports/x.pdf', 'SAVE:/tmp/dl_staging_file'));
        $this->assertStringContainsString('must end with the same extension', (string)S3Storage::getLastError());
    }

    /**
     * The extension comparison must ignore case: an S3 key and a local path routinely
     * disagree on casing, and before the fix 'a/REPORT.PDF' -> '/tmp/report.pdf' was a
     * hard failure. Exercised directly because the accepted path would otherwise issue a
     * real GetObject request.
     */
    public function testSaveAsExtensionComparisonIsCaseInsensitive(): void
    {
        $match = new \ReflectionMethod(S3Storage::class, 'saveAsExtensionMatchesKey');

        $this->assertTrue($match->invoke(null, 'a/REPORT.PDF', '/tmp/report.pdf'));
        $this->assertTrue($match->invoke(null, 'a/report.pdf', '/tmp/report.PDF'));
        $this->assertTrue($match->invoke(null, 'a/report.pdf', '/tmp/report.pdf'));

        $this->assertFalse($match->invoke(null, 'a/report.pdf', '/tmp/report.txt'));
        $this->assertFalse($match->invoke(null, 'a/report.pdf', '/tmp/report'), 'extensionless destination never matches');
    }

    public function testDownloadSaveUnwrapsABracketedPathSoDriveLettersSurvive(): void
    {
        self::configure();

        // The path is taken as everything after the FIRST colon, so a Windows path must be
        // bracketed. Proven via the extension error, which echoes the parsed SaveAs back:
        // without bracket handling the parsed value would be the truncated "C".
        $this->assertFalse(S3Storage::download('reports/x.pdf', 'SAVE:[C:\Temp\out.txt]'));
        $this->assertStringContainsString('C:\Temp\out.txt', (string)S3Storage::getLastError());
    }

    // ---------------------------------------------------------------------
    // FINDING: delete() silently required an extension on $key when $recursive=false.
    // The precondition is real; it is now documented, and pinned here.
    // ---------------------------------------------------------------------

    public function testDeleteNonRecursiveRejectsAnExtensionlessKey(): void
    {
        self::configure();

        // UUID / content-hash keys are ordinary in S3 and are refused by this guard.
        $this->assertFalse(S3Storage::delete('uploads/9f2c1a3e', false));
        $this->assertStringContainsString('must end with an extension', (string)S3Storage::getLastError());
    }

    public function testDeleteRejectsAnEmptyKey(): void
    {
        self::configure();

        $this->assertFalse(S3Storage::delete('', false));
        $this->assertStringContainsString('cannot be empty', (string)S3Storage::getLastError());

        $this->assertFalse(S3Storage::delete('', true), 'recursive mode does not exempt an empty key');
        $this->assertStringContainsString('cannot be empty', (string)S3Storage::getLastError());
    }

    public function testDeleteRecursiveDoesNotRequireAnExtension(): void
    {
        // Unconfigured on purpose: it must fail at the CONFIG guard, proving it got past
        // the extension guard that rejects the same key when $recursive is false.
        $this->assertFalse(S3Storage::delete('folders/reports/', true));
        $this->assertStringContainsString('missing AWS_S3_KEY', (string)S3Storage::getLastError());
        $this->assertStringNotContainsString('must end with an extension', (string)S3Storage::getLastError());
    }

    // =====================================================================
    // Paths that DO issue S3 commands, exercised through the AWS SDK's own
    // MockHandler transport. Still zero network. S3Storage itself is never mocked.
    // =====================================================================

    // ---------------------------------------------------------------------
    // REGRESSION PIN for the already-fixed critical: copy() returned TRUE on a
    // blocked overwrite (S3 answers 412 to IfNoneMatch='*'), so move()/rename()
    // treated it as success and DELETED THE SOURCE. Nothing had been copied, so
    // the object was destroyed and the caller was told it succeeded.
    // ---------------------------------------------------------------------

    public function testCopyReturnsFalseWhenOverwriteIsBlockedByAnExistingDestination(): void
    {
        $this->installMockS3([
            new Result(['ContentType' => 'application/pdf']), // headObject (source metadata)
            self::awsFailure(412, 'Precondition Failed'),     // copyObject refused
        ]);

        $this->assertFalse(
            S3Storage::copy('a/x.pdf', 'a/y.pdf', false),
            'a blocked overwrite copied NOTHING, so copy() must report failure'
        );
        $this->assertStringContainsString('already exists and overwrite is disabled', (string)S3Storage::getLastError());
    }

    public function testCopySendsIfNoneMatchOnlyWhenOverwriteIsDisabled(): void
    {
        $this->installMockS3([
            new Result([]),
            self::awsFailure(412),
        ]);
        S3Storage::copy('a/x.pdf', 'a/y.pdf', false);

        $this->assertSame('*', $this->awsParams['CopyObject'][0]['IfNoneMatch'] ?? null,
            'the no-overwrite guard is what makes S3 answer 412');
    }

    public function testMoveDoesNotDeleteTheSourceWhenTheCopyIsBlocked(): void
    {
        // The data-loss scenario, end to end: rename onto an existing destination.
        $this->installMockS3([
            new Result(['ContentType' => 'application/pdf']), // headObject
            self::awsFailure(412, 'Precondition Failed'),     // copyObject refused
            new Result([]),                                   // deleteObject — must never be reached
        ]);

        $this->assertFalse(S3Storage::move('a/x.pdf', 'a/y.pdf', false));
        $this->assertNotContains(
            'DeleteObject',
            $this->awsCommands,
            'move() must abort before deleting the source when the copy was blocked'
        );
    }

    public function testRenameOntoAnExistingKeyFailsWithoutDestroyingTheSource(): void
    {
        $this->installMockS3([
            new Result([]),
            self::awsFailure(412),
            new Result([]),
        ]);

        $this->assertFalse(S3Storage::rename('a/x.pdf', 'a/y.pdf'));
        $this->assertNotContains('DeleteObject', $this->awsCommands);
    }

    // ---------------------------------------------------------------------
    // upload() deliberately uses the OPPOSITE 412 convention to copy(): a blocked
    // overwrite is a benign "already there" success. Pinned so the two are not
    // "harmonised" by mistake — copy()'s false is what protects move().
    // ---------------------------------------------------------------------

    public function testUploadReportsSuccessWhenOverwriteIsBlocked(): void
    {
        $this->installMockS3([
            self::awsFailure(412),         // putObject refused: object already exists
        ]);

        $this->assertTrue(
            S3Storage::upload('a/b.txt', $this->tempFile(), false),
            'upload() documents a blocked overwrite as logical success (unlike copy())'
        );
        $this->assertStringContainsString('already exists and overwrite is disabled', (string)S3Storage::getLastError());
    }

    public function testUploadReturnsTheObjectUrlOnSuccess(): void
    {
        $this->installMockS3([
            new Result([]), // putObject — the SDK's own middleware derives ObjectURL from the request URI
        ]);

        $url = S3Storage::upload('a/b.txt', $this->tempFile());

        // Asserted by shape, not by literal: the URL is built by the SDK from the endpoint,
        // so pinning a hardcoded host would test the SDK rather than this contract.
        $this->assertIsString($url, 'a successful upload returns the ObjectURL string');
        $this->assertStringContainsString(self::TEST_BUCKET, $url);
        $this->assertStringContainsString('a/b.txt', $url);
    }

    public function testUploadSendsAChecksumAndDoesNotSendIfNoneMatchWhenOverwriting(): void
    {
        $this->installMockS3([new Result([])]);

        S3Storage::upload('a/b.txt', $this->tempFile(), true);

        $params = $this->awsParams['PutObject'][0];
        $this->assertSame('SHA256', $params['ChecksumAlgorithm']);
        $this->assertNotEmpty($params['ChecksumSHA256'], 'a SHA256 checksum must accompany the upload');
        $this->assertArrayNotHasKey('IfNoneMatch', $params, 'overwriting must not send the no-overwrite guard');
    }

    public function testUploadReturnsFalseOnAGenuineAwsFailure(): void
    {
        $this->installMockS3([
            self::awsFailure(500, 'Internal Error'),
        ]);

        $this->assertFalse(S3Storage::upload('a/b.txt', $this->tempFile()));
        $this->assertStringContainsString('Error uploading', (string)S3Storage::getLastError());
    }

    // ---------------------------------------------------------------------
    // find() / exists()
    // ---------------------------------------------------------------------

    public function testFindReturnsNullWhenTheObjectDoesNotExist(): void
    {
        $this->installMockS3([self::awsFailure(404, 'Not Found')]);

        $this->assertNull(S3Storage::find('a/missing.txt'), 'a 404 is absence, not an error');
    }

    public function testFindReturnsFalseOnANonNotFoundError(): void
    {
        $this->installMockS3([self::awsFailure(403, 'Forbidden')]);

        $this->assertFalse(S3Storage::find('a/denied.txt'), 'a 403 is a real error, distinct from absence');
        $this->assertStringContainsString('Error fetching object', (string)S3Storage::getLastError());
    }

    public function testFindReturnsTheDocumentedItemShape(): void
    {
        $this->installMockS3([
            new Result([
                'ContentLength' => 1234,
                'LastModified' => new \DateTimeImmutable('2024-01-02 03:04:05'),
                'ContentType' => 'text/plain',
                'ChecksumSHA256' => 'abc123=',
            ]),
        ]);

        $item = S3Storage::find('folder/report.txt');

        $this->assertSame('folder/report.txt', $item['key']);
        $this->assertSame('report.txt', $item['name'], 'name is the basename of the key');
        $this->assertSame(1234, $item['size']);
        $this->assertSame('2024-01-02 03:04:05', $item['last_modified']);
        $this->assertSame('text/plain', $item['mime']);
        $this->assertSame('abc123=', $item['check_sum']);
    }

    public function testExistsIsTrueForAPresentObjectAndFalseForAMissingOne(): void
    {
        $this->installMockS3([new Result(['ContentLength' => 1])]);
        $this->assertTrue(S3Storage::exists('a/present.txt'));

        S3Storage::reset();
        $this->installMockS3([self::awsFailure(404)]);
        $this->assertFalse(S3Storage::exists('a/missing.txt'));
    }

    // ---------------------------------------------------------------------
    // list()
    // ---------------------------------------------------------------------

    public function testListFollowsContinuationTokensAcrossPages(): void
    {
        $this->installMockS3([
            new Result([
                'Contents' => [['Key' => 'p/a.txt', 'Size' => 1, 'LastModified' => new \DateTimeImmutable('2024-01-01 00:00:00')]],
                'IsTruncated' => true,
                'NextContinuationToken' => 'page-2',
            ]),
            new Result([
                'Contents' => [['Key' => 'p/b.txt', 'Size' => 2, 'LastModified' => new \DateTimeImmutable('2024-01-02 00:00:00')]],
                'IsTruncated' => false,
            ]),
        ]);

        $files = S3Storage::list('p/');

        $this->assertSame(['p/a.txt', 'p/b.txt'], array_keys($files), 'a truncated listing must be followed to the end');
        $this->assertSame('page-2', $this->awsParams['ListObjectsV2'][1]['ContinuationToken'] ?? null);
    }

    public function testListReturnsAnEmptyArrayWhenThePrefixMatchesNothing(): void
    {
        $this->installMockS3([new Result(['IsTruncated' => false])]);

        $this->assertSame([], S3Storage::list('p/none/'), 'no matches is [] — distinct from false, which means error');
    }

    public function testListReturnsFalseOnAwsFailure(): void
    {
        $this->installMockS3([self::awsFailure(500)]);

        $this->assertFalse(S3Storage::list('p/'));
        $this->assertStringContainsString('Error listing bucket', (string)S3Storage::getLastError());
    }

    // ---------------------------------------------------------------------
    // delete()
    // ---------------------------------------------------------------------

    public function testDeleteNonRecursiveRemovesExactlyTheGivenKey(): void
    {
        $this->installMockS3([new Result([])]);

        $this->assertTrue(S3Storage::delete('a/b.txt'));
        $this->assertSame(['DeleteObject'], $this->awsCommands);
        $this->assertSame('a/b.txt', $this->awsParams['DeleteObject'][0]['Key']);
    }

    public function testDeleteRecursiveRemovesEveryKeyUnderThePrefix(): void
    {
        $this->installMockS3([
            new Result([
                'Contents' => [
                    ['Key' => 'p/a.txt', 'Size' => 1, 'LastModified' => new \DateTimeImmutable('2024-01-01 00:00:00')],
                    ['Key' => 'p/sub/b.txt', 'Size' => 2, 'LastModified' => new \DateTimeImmutable('2024-01-01 00:00:00')],
                ],
                'IsTruncated' => false,
            ]),
            new Result([]), // deleteObjects
        ]);

        $this->assertTrue(S3Storage::delete('p/', true));

        // Asserted on the key set, which is the contract that matters (what gets deleted).
        // The array is associative — list() keys its result by object key and array_map()
        // preserves those keys — but the SDK serialises the values, so the delete is correct.
        $this->assertSame(
            ['p/a.txt', 'p/sub/b.txt'],
            array_column($this->awsParams['DeleteObjects'][0]['Delete']['Objects'], 'Key')
        );
    }

    public function testDeleteRecursiveReturnsFalseWhenTheListingFails(): void
    {
        $this->installMockS3([self::awsFailure(500)]);

        $this->assertFalse(S3Storage::delete('p/', true), 'a failed listing must not be reported as a successful delete');
        $this->assertNotContains('DeleteObjects', $this->awsCommands);
    }

    // ---------------------------------------------------------------------
    // $options must not override what the method already validated.
    //
    // $options is merged OVER each method's own arguments, so a caller-supplied
    // key silently won: the per-call bucket guard validated one bucket while the
    // request went to another. The guard checked nothing that mattered.
    // ---------------------------------------------------------------------

    public function testUploadRejectsAnOptionsBucketInsteadOfLettingItOverrideTheValidatedOne(): void
    {
        $this->installMockS3([
            new Result([]), // putObject — must never be reached
        ]);

        // Uppercase: a name validateBucketName() rejects outright, which used to reach AWS anyway.
        $this->assertFalse(
            S3Storage::upload('a/b.txt', $this->tempFile(), true, ['Bucket' => 'ATTACKER-BUCKET']),
            "an \$options['Bucket'] must not override the bucket requireBucket() validated"
        );
        $this->assertStringContainsString("may not contain 'Bucket'", (string)S3Storage::getLastError());
        $this->assertSame([], $this->awsCommands, 'a rejected call must not reach AWS at all');
    }

    public function testUploadRejectsEveryOptionItDerivesFromItsOwnArguments(): void
    {
        $owned = [
            'Key'         => 'somewhere/else.txt', // would dodge the mandatory-extension guard
            'SourceFile'  => __FILE__,             // would dodge the is_file()/is_readable() check
            'Body'        => 'replacement bytes',  // silently discarded: SourceFile always wins
            'IfNoneMatch' => '*',                  // would contradict $overwrite
        ];

        foreach ($owned as $name => $value) {
            S3Storage::reset();
            $this->awsCommands = [];
            $this->awsParams = [];
            $this->installMockS3([new Result([]), new Result([])]);

            $this->assertFalse(
                S3Storage::upload('a/b.txt', $this->tempFile(), true, [$name => $value]),
                "\$options['{$name}'] would override an upload() argument that was already validated"
            );
            $this->assertStringContainsString("may not contain '{$name}'", (string)S3Storage::getLastError());
            $this->assertSame([], $this->awsCommands, "a rejected '{$name}' must not reach AWS");
        }
    }

    public function testTheReservedOptionGuardIsCaseInsensitive(): void
    {
        $this->installMockS3([new Result([]), new Result([])]);

        // The SDK silently drops a lowercase 'bucket' rather than applying it, so this is the
        // same caller mistake with a quieter failure mode.
        $this->assertFalse(S3Storage::upload('a/b.txt', $this->tempFile(), true, ['bucket' => 'other-bucket']));
        $this->assertStringContainsString("may not contain 'Bucket'", (string)S3Storage::getLastError());
        $this->assertSame([], $this->awsCommands);
    }

    public function testUploadSendsTheValidatedBucketAndStillPassesGenuineExtraOptionsThrough(): void
    {
        $this->installMockS3([
            new Result([]), // putObject
        ]);

        $this->assertNotFalse(S3Storage::upload('a/b.txt', $this->tempFile(), true, [
            'StorageClass' => 'STANDARD_IA',
            'Metadata'     => ['owner' => 'unit'],
            'ContentType'  => 'application/x-custom',
        ]));

        $put = $this->awsParams['PutObject'][0];
        $this->assertSame(self::TEST_BUCKET, $put['Bucket'] ?? null, 'the bucket on the wire must be the validated one');
        $this->assertSame('STANDARD_IA', $put['StorageClass'] ?? null, 'a genuine extra option must still reach S3');
        $this->assertSame(['owner' => 'unit'], $put['Metadata'] ?? null);
        $this->assertSame(
            'application/x-custom',
            $put['ContentType'] ?? null,
            'ContentType is documented as an honoured override of the detected type'
        );
    }

    public function testCopyRejectsAnOptionsCopySourceThatWouldRedirectTheSource(): void
    {
        $this->installMockS3([new Result([]), new Result([]), new Result([])]);

        $this->assertFalse(
            S3Storage::copy('a/x.pdf', 'a/y.pdf', true, true, [
                'CopySource' => 'someone-elses-bucket/secrets/private.pdf',
            ]),
            "an \$options['CopySource'] re-opened the exact cross-bucket redirect requireBucket() exists to close"
        );
        $this->assertStringContainsString("may not contain 'CopySource'", (string)S3Storage::getLastError());
        $this->assertSame([], $this->awsCommands);
    }

    public function testCopyRejectsEveryOptionItDerivesFromItsOwnArguments(): void
    {
        $owned = [
            'Bucket'            => 'ATTACKER-BUCKET',
            'Key'               => 'somewhere/else.pdf',
            'MetadataDirective' => 'REPLACE', // would contradict $preserveMetadata
            'IfNoneMatch'       => '*',       // would contradict $overwrite
        ];

        foreach ($owned as $name => $value) {
            S3Storage::reset();
            $this->awsCommands = [];
            $this->awsParams = [];
            $this->installMockS3([new Result([]), new Result([]), new Result([])]);

            $this->assertFalse(
                S3Storage::copy('a/x.pdf', 'a/y.pdf', true, true, [$name => $value]),
                "\$options['{$name}'] would override a copy() argument that was already validated"
            );
            $this->assertStringContainsString("may not contain '{$name}'", (string)S3Storage::getLastError());
            $this->assertSame([], $this->awsCommands, "a rejected '{$name}' must not reach AWS");
        }
    }

    public function testCopySendsTheValidatedBucketsAndStillPassesGenuineExtraOptionsThrough(): void
    {
        $this->installMockS3([
            new Result(['ContentType' => 'application/pdf']), // headObject
            new Result([]),                                   // copyObject
        ]);

        $this->assertTrue(S3Storage::copy('a/x.pdf', 'b/y.pdf', true, true, ['StorageClass' => 'GLACIER']));
        $this->assertSame(['HeadObject', 'CopyObject'], $this->awsCommands, 'no implicit HeadBucket/CreateBucket');

        $copy = $this->awsParams['CopyObject'][0];
        $this->assertSame(self::TEST_BUCKET, $copy['Bucket'] ?? null, 'the destination on the wire is the validated one');
        $this->assertSame(
            self::TEST_BUCKET . '/a/x.pdf',
            $copy['CopySource'] ?? null,
            'CopySource must be built from the validated source bucket, not from $options'
        );
        $this->assertSame('GLACIER', $copy['StorageClass'] ?? null, 'a genuine extra option must still reach S3');
    }

    public function testMoveRejectsReservedOptionsBeforeCopyingOrDeletingAnything(): void
    {
        $this->installMockS3([new Result([]), new Result([]), new Result([]), new Result([])]);

        $this->assertFalse(S3Storage::move('a/x.pdf', 'a/y.pdf', true, true, ['Bucket' => 'elsewhere']));
        $this->assertSame(
            [],
            $this->awsCommands,
            'move() forwards $options to copy(), which must reject before anything is copied or deleted'
        );
        $this->assertStringContainsString('copy()', (string)S3Storage::getLastError());
    }

    // ---------------------------------------------------------------------
    // setEndpoint(): the host shape is a config error the caller can still act on.
    // ---------------------------------------------------------------------

    public function testSetEndpointRejectsHostsWithSpacesOrControlCharacters(): void
    {
        // parse_url() parses every one of these WITHOUT complaint, and the raw string —
        // control bytes and all — is what gets stored and baked into the client. Accepting
        // them here deferred a detectable config error to every later call.
        $junk = [
            'http://minio internal:9000',
            "http://minio\ninternal:9000",
            "http://host\r\nX-Injected: 1",
            "http://mi\tnio.internal",
            "http://minio\x00.internal",
            "http://\x07host.internal",
        ];

        foreach ($junk as $endpoint) {
            S3Storage::reset();

            $this->assertFalse(
                S3Storage::setEndpoint($endpoint),
                'an endpoint carrying spaces/control characters must be rejected at the setter'
            );
            $this->assertStringContainsString(
                'must not contain spaces or control characters',
                (string)S3Storage::getLastError()
            );
            $this->assertNull(S3Storage::getEndpoint(), 'a rejected endpoint must not be stored');
        }
    }

    public function testSetEndpointDoesNotEchoRawControlBytesIntoTheErrorMessage(): void
    {
        $this->assertFalse(S3Storage::setEndpoint("http://host\r\nX-Injected: 1"));

        $error = (string)S3Storage::getLastError();
        $this->assertStringNotContainsString(
            "\r",
            $error,
            'a raw CR in getLastError() is a log injection in whatever writes the message out'
        );
        $this->assertStringNotContainsString("\n", $error);
        $this->assertStringContainsString('\r\n', $error, 'the offending value is still reported, escaped');
    }

    public function testSetEndpointRejectsAStructurallyInvalidHost(): void
    {
        foreach ([
            'http://-bad.example.com',
            'http://bad-.example.com',
            'http://a..b',
            'http://[:::1]:9000',
            'http://[::1',
        ] as $endpoint) {
            S3Storage::reset();

            $this->assertFalse(S3Storage::setEndpoint($endpoint), "'{$endpoint}' is not a usable host");
            $this->assertNull(S3Storage::getEndpoint());
        }
    }

    public function testSetEndpointAcceptsTheHostsRealDeploymentsActuallyUse(): void
    {
        // Guards the shape check against over-strictness: each of these is legitimate, and
        // rejecting any would break a supported deployment to enforce a rule nothing needs.
        foreach ([
            'http://127.0.0.1:9000',
            'http://localhost:9000',
            'http://minio_1:9000',                // Docker service name: underscores are not
                                                  // legal DNS but this host really answers
            'http://[::1]:9000',                  // IPv6 literal
            'https://gw.example.com/s3',          // gateway exposing S3 under a prefix
            'https://nyc3.digitaloceanspaces.com',
            'https://xn--mnchen-3ya.de',          // IDN, punycoded as the SDK requires
            'http://minio.internal.',             // FQDN root
        ] as $endpoint) {
            S3Storage::reset();

            $this->assertTrue(
                S3Storage::setEndpoint($endpoint),
                "'{$endpoint}' is a legitimate endpoint and must be accepted"
            );
        }
    }

    // =====================================================================
    // Regression pins for the logic fixes of this pass (offline, MockHandler).
    // =====================================================================

    /**
     * FINDING (fixed): every upload first called createBucket() (a HeadBucket needing
     * s3:ListBucket, and a CreateBucket for a typo'd name) and sent ACL=private, which buckets
     * with ACLs disabled — the S3 default since 2023 — may refuse outright.
     */
    public function testUploadIssuesOnlyPutObjectAndSendsNoAclByDefault(): void
    {
        $this->installMockS3([new Result([])]);

        $this->assertNotFalse(S3Storage::upload('a/b.txt', $this->tempFile()));

        $this->assertSame(['PutObject'], $this->awsCommands, 'no implicit HeadBucket/CreateBucket');
        $this->assertArrayNotHasKey('ACL', $this->awsParams['PutObject'][0]);
    }

    public function testAnExplicitAclIsStillSent(): void
    {
        $this->installMockS3([new Result([])]);

        S3Storage::upload('a/b.txt', $this->tempFile(), true, ['ACL' => 'bucket-owner-full-control']);

        $this->assertSame('bucket-owner-full-control', $this->awsParams['PutObject'][0]['ACL'] ?? null);
    }

    /**
     * FINDING (fixed): copy() ltrim()-ed '/' off the source key for CopySource only, so copying
     * "/a/x.pdf" HEAD-ed "/a/x.pdf" but copied the DIFFERENT object "a/x.pdf".
     */
    public function testCopyUsesTheSourceKeyVerbatimIncludingALeadingSlash(): void
    {
        $this->installMockS3([new Result([]), new Result([])]);

        $this->assertTrue(S3Storage::copy('/a/x.pdf', 'b/y.pdf', true));

        $this->assertSame('/a/x.pdf', $this->awsParams['HeadObject'][0]['Key']);
        $this->assertSame(self::TEST_BUCKET . '//a/x.pdf', $this->awsParams['CopyObject'][0]['CopySource']);
        $this->assertArrayNotHasKey('ACL', $this->awsParams['CopyObject'][0]);
    }

    private static function listPage(array $keys, ?string $nextToken): Result
    {
        $contents = [];
        foreach ($keys as $key) {
            $contents[] = ['Key' => $key, 'Size' => 1, 'LastModified' => new \DateTimeImmutable('2024-01-01')];
        }

        return new Result(array_filter([
            'Contents' => $contents,
            'IsTruncated' => $nextToken !== null,
            'NextContinuationToken' => $nextToken,
        ], static fn ($v) => $v !== null));
    }

    /**
     * FINDING (fixed): the whole listing was sent as ONE DeleteObjects request, which S3 refuses
     * above 1000 keys — a prefix with more than 1000 objects could never be deleted.
     */
    public function testRecursiveDeleteSendsAtMost1000KeysPerRequestAcrossPages(): void
    {
        $keys = array_map(static fn (int $i): string => sprintf('p/%04d.txt', $i), range(1, 2500));
        $this->installMockS3([
            self::listPage(array_slice($keys, 0, 1000), 't2'),
            new Result([]),
            // An S3-compatible server may ignore the 1000-key page ceiling.
            self::listPage(array_slice($keys, 1000, 1500), null),
            new Result([]),
            new Result([]),
        ]);

        $this->assertTrue(S3Storage::delete('p/', true));

        $this->assertSame(
            ['ListObjectsV2', 'DeleteObjects', 'ListObjectsV2', 'DeleteObjects', 'DeleteObjects'],
            $this->awsCommands
        );
        $sent = [];
        foreach ($this->awsParams['DeleteObjects'] as $params) {
            $this->assertLessThanOrEqual(1000, count($params['Delete']['Objects']));
            $this->assertTrue($params['Delete']['Quiet'] ?? false);
            $sent = array_merge($sent, array_column($params['Delete']['Objects'], 'Key'));
        }
        $this->assertSame($keys, $sent, 'every key exactly once');
        $this->assertSame('t2', $this->awsParams['ListObjectsV2'][1]['ContinuationToken'] ?? null);
    }

    /**
     * FINDING (fixed): DeleteObjects reports per-key failures in an HTTP 200 body; they were
     * ignored and the call returned true with the objects still there.
     */
    public function testRecursiveDeleteReportsPerKeyFailuresInsteadOfClaimingSuccess(): void
    {
        $this->installMockS3([
            self::listPage(['p/a.txt', 'p/b.txt', 'p/c.txt'], null),
            new Result(['Errors' => [['Key' => 'p/b.txt', 'Code' => 'AccessDenied', 'Message' => 'Access Denied']]]),
        ]);

        $this->assertFalse(S3Storage::delete('p/', true));

        $error = (string)S3Storage::getLastError();
        $this->assertStringContainsString('1 object(s)', $error);
        $this->assertStringContainsString('(2 were)', $error);
        $this->assertStringContainsString("'p/b.txt' — AccessDenied", $error);
    }

    public function testATruncatedListingWithoutAContinuationTokenIsAnError(): void
    {
        $this->installMockS3([new Result(['Contents' => [], 'IsTruncated' => true])]);
        $this->assertFalse(S3Storage::list('p/'), 'a partial listing must not be returned as complete');

        S3Storage::reset();
        $this->awsCommands = [];
        $this->installMockS3([new Result(['Contents' => [], 'IsTruncated' => true])]);
        $this->assertFalse(S3Storage::delete('p/', true));
    }

    /**
     * FINDING (fixed): with $preserveMetadata = false a self-copy is legal for S3, and move()
     * then deleted the "source" — the only copy.
     */
    public function testMoveOntoItselfIsRefusedBeforeAnyRequest(): void
    {
        $this->installMockS3([new Result([]), new Result([]), new Result([])]);

        $this->assertFalse(S3Storage::move('a/x.pdf', 'a/x.pdf', true, false));
        $this->assertFalse(S3Storage::rename('a/x.pdf', 'a/x.pdf', true));

        $this->assertSame([], $this->awsCommands);
        $this->assertStringContainsString('same object', (string)S3Storage::getLastError());
    }

    public function testMoveToTheSameKeyInAnotherBucketIsAllowed(): void
    {
        $this->installMockS3([new Result([]), new Result([]), new Result([])]);

        $this->assertTrue(S3Storage::move('a/x.pdf', 'a/x.pdf', true, true, [], self::TEST_BUCKET, 'other-bucket'));
        $this->assertSame(['HeadObject', 'CopyObject', 'DeleteObject'], $this->awsCommands);
    }

    /** It used to copy first and only then discover that delete() would refuse the source. */
    public function testMoveRejectsAnExtensionlessSourceBeforeCopying(): void
    {
        $this->installMockS3([new Result([]), new Result([]), new Result([])]);

        $this->assertFalse(S3Storage::move('uploads/9f2c1a3e', 'uploads/9f2c1a3e.pdf'));

        $this->assertSame([], $this->awsCommands, 'nothing may be copied');
        $this->assertStringContainsString('must end with an extension', (string)S3Storage::getLastError());
    }

    public function testDownloadStreamChunkSizeMustBeAnIntegerFrom1To64(): void
    {
        S3Storage::setNoOperation(true);

        foreach (['DOWNLOAD_STREAM:0', 'DOWNLOAD_STREAM:65', 'DOWNLOAD_STREAM:1.5', 'DOWNLOAD_STREAM:abc', 'DOWNLOAD_STREAM:99999'] as $mode) {
            $this->assertFalse(S3Storage::download('a/b.txt', $mode), $mode);
            $this->assertStringContainsString('chunk size in MiB', (string)S3Storage::getLastError());
        }

        foreach (['DOWNLOAD_STREAM', 'DOWNLOAD_STREAM:', 'DOWNLOAD_STREAM:1', 'DOWNLOAD_STREAM:64'] as $mode) {
            $this->assertTrue(S3Storage::download('a/b.txt', $mode), $mode);
        }
    }

    /** Collects the '.part' siblings download() may have left in a directory. */
    private static function partialFilesIn(string $dir): array
    {
        return glob($dir . DIRECTORY_SEPARATOR . '*.part') ?: [];
    }

    /**
     * FINDING (fixed): the SDK was handed the destination itself as its HTTP sink, and the HTTP
     * layer writes whatever body comes back into the sink — so a failed download replaced the
     * caller's existing file with S3's XML error document. The mock reproduces exactly that
     * write before failing.
     */
    public function testAFailedSaveLeavesTheExistingFileUntouchedAndNoPartialFileBehind(): void
    {
        $destination = $this->tempFile('.pdf');
        file_put_contents($destination, 'precious previous version');

        $this->installMockS3([
            static function ($cmd, $req) {
                file_put_contents($cmd['@http']['sink'], '<Error><Code>NoSuchKey</Code></Error>');

                return new S3Exception('Not Found', $cmd, ['response' => new Response(404)]);
            },
        ]);

        $this->assertFalse(S3Storage::download('reports/x.pdf', 'SAVE:[' . $destination . ']'));

        $this->assertSame('precious previous version', file_get_contents($destination));
        $this->assertSame([], self::partialFilesIn(dirname($destination)));
        $this->assertStringContainsString('Error downloading', (string)S3Storage::getLastError());
    }

    public function testASuccessfulSaveMovesTheCompleteObjectIntoPlace(): void
    {
        $destination = $this->tempFile('.pdf');
        file_put_contents($destination, 'old');

        $this->installMockS3([
            static function ($cmd, $req) {
                file_put_contents($cmd['@http']['sink'], 'new object bytes');

                return new Result([]);
            },
        ]);

        $this->assertTrue(S3Storage::download('reports/x.pdf', 'SAVE:[' . $destination . ']'));

        $this->assertSame('new object bytes', file_get_contents($destination));
        $this->assertSame([], self::partialFilesIn(dirname($destination)));
    }

    public function testASaveOntoADirectoryFailsCleanly(): void
    {
        $dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 's3storage_dir_' . bin2hex(random_bytes(6)) . '.pdf';
        mkdir($dir);
        try {
            $this->installMockS3([
                static function ($cmd, $req) {
                    file_put_contents($cmd['@http']['sink'], 'bytes');

                    return new Result([]);
                },
            ]);

            $this->assertFalse(S3Storage::download('reports/x.pdf', 'SAVE:[' . $dir . ']'));
            $this->assertStringContainsString('could not be moved into place', (string)S3Storage::getLastError());
            $this->assertDirectoryExists($dir);
            $this->assertSame([], self::partialFilesIn(dirname($dir)));
        } finally {
            @rmdir($dir);
        }
    }

    /**
     * FINDING (fixed): the key's last segment was interpolated raw into filename="…", so a '"' in
     * a key (legal in S3) closed the quoted value and let the key append parameters.
     */
    public function testTheAttachmentDispositionCannotBeBrokenOutOfByAKey(): void
    {
        $build = new \ReflectionMethod(S3Storage::class, 'attachmentDisposition');

        $header = $build->invoke(null, "evil\"; filename=\"x.exe\\\r\n.pdf");
        $this->assertSame(
            // ';' and '=' are inert INSIDE the quoted string; '"', '\', CR and LF are what escaped it.
            'attachment; filename="evil_; filename=_x.exe___.pdf"; filename*=UTF-8\'\''
                . rawurlencode("evil\"; filename=\"x.exe\\\r\n.pdf"),
            $header
        );
        $this->assertSame(2, substr_count($header, '"'), 'only the two quotes that delimit the value');

        $this->assertSame(
            'attachment; filename="relat__rio.pdf"; filename*=UTF-8\'\'relat%C3%B3rio.pdf',
            $build->invoke(null, 'relatório.pdf')
        );
        $this->assertStringStartsWith('attachment; filename="download"', $build->invoke(null, ''));
    }

    /** basename() split on '\' on Windows only, so an item's 'name' depended on the host OS. */
    public function testTheItemNameSplitsOnlyOnForwardSlashes(): void
    {
        $this->installMockS3([new Result(['ContentLength' => 1])]);

        $item = S3Storage::find('dir/sub\\file.txt');

        $this->assertSame('sub\\file.txt', $item['name']);
    }

    public function testSetEndpointRejectsUserinfoWithoutEchoingTheSecret(): void
    {
        foreach (['https://AKIDEXAMPLE:s3cr3t-value@minio.example.com:9000', 'ftp://user:s3cr3t-value@host'] as $endpoint) {
            S3Storage::reset();

            $this->assertFalse(S3Storage::setEndpoint($endpoint));
            $this->assertStringContainsString('must not carry credentials', (string)S3Storage::getLastError());
            $this->assertStringNotContainsString('s3cr3t-value', (string)S3Storage::getLastError());
            $this->assertNull(S3Storage::getEndpoint());
        }
    }

    public function testSetBucketEnforcesTheEdgeAndAdjacentPeriodRules(): void
    {
        foreach (['-abc', 'abc-', '.abc', 'abc.', 'ab..cd'] as $bad) {
            $this->assertFalse(S3Storage::setBucket($bad), $bad);
        }
        $this->assertTrue(S3Storage::setBucket('a.b-c'));
    }

    public function testCreateBucketTreatsBucketAlreadyOwnedByYouAsSuccess(): void
    {
        $this->installMockS3([
            self::awsFailure(404),
            static fn ($cmd, $req) => new S3Exception('exists', $cmd, [
                'code' => 'BucketAlreadyOwnedByYou',
                'response' => new Response(409),
            ]),
        ]);

        $this->assertTrue(S3Storage::createBucket());
    }

    public function testARejectedControlCharacterEndpointLeavesTheWorkingOneAndTheClientIntact(): void
    {
        $this->assertTrue(S3Storage::setEndpoint('https://minio.example.com:9000'));
        self::buildClientOffline();
        $this->assertNotNull(self::peekClient(), 'precondition: a client is cached');

        $this->assertFalse(S3Storage::setEndpoint('http://minio internal:9000'));

        $this->assertSame(
            'https://minio.example.com:9000',
            S3Storage::getEndpoint(),
            'a rejected endpoint must not clobber the working one'
        );
        $this->assertNotNull(self::peekClient(), 'nothing changed, so there is nothing to rebuild');
    }

    // =====================================================================
    // Presigned URLs. Built locally: no AWS command may be issued, so every
    // test below that presigns also asserts the mock saw nothing.
    // =====================================================================

    /** Installs a client addressed like Cloudflare R2: region "auto", custom endpoint, path-style. */
    private function installR2Client(): void
    {
        $client = new S3Client([
            'region' => 'auto',
            'version' => 'latest',
            'credentials' => ['key' => self::TEST_ID, 'secret' => self::TEST_TOKEN],
            'endpoint' => 'https://0123456789abcdef.r2.cloudflarestorage.com',
            'use_path_style_endpoint' => true,
            'handler' => new MockHandler(),
            'retries' => 0,
        ]);
        S3Storage::setBucket(self::TEST_BUCKET);
        (new \ReflectionProperty(S3Storage::class, 'client'))->setValue(null, $client);
    }

    /** @return array<string, string> The decoded query parameters of $url. */
    private static function queryOf(string $url): array
    {
        $query = [];
        foreach (explode('&', (string) parse_url($url, PHP_URL_QUERY)) as $pair) {
            [$name, $value] = array_pad(explode('=', $pair, 2), 2, '');
            $query[rawurldecode($name)] = rawurldecode($value);
        }

        return $query;
    }

    /**
     * Checks a SigV4 presigned (query-signed) URL independently of the SDK: rebuilds the canonical
     * request from the URL and the headers a client would send, and recomputes the signature with
     * the secret. TRUE only when they match — i.e. when S3 would accept exactly this request.
     *
     * @param array<string, string> $headers The headers the client sends besides Host.
     */
    private static function signatureMatches(string $method, string $url, array $headers, string $secret = self::TEST_TOKEN): bool
    {
        $parts = parse_url($url);
        $query = self::queryOf($url);
        $signature = $query['X-Amz-Signature'] ?? '';
        unset($query['X-Amz-Signature']);

        $encoded = [];
        foreach ($query as $name => $value) {
            $encoded[rawurlencode($name)] = rawurlencode($value);
        }
        uksort($encoded, 'strcmp');
        $canonicalQuery = implode('&', array_map(static fn ($k, $v) => $k . '=' . $v, array_keys($encoded), $encoded));

        $sent = ['host' => $parts['host'] . (isset($parts['port']) ? ':' . $parts['port'] : '')];
        foreach ($headers as $name => $value) {
            $sent[strtolower($name)] = trim(preg_replace('/\s+/', ' ', $value));
        }
        $canonicalHeaders = '';
        foreach (explode(';', $query['X-Amz-SignedHeaders']) as $name) {
            if (!isset($sent[$name])) {
                return false; // a signed header the client would not send
            }
            $canonicalHeaders .= $name . ':' . $sent[$name] . "\n";
        }

        $creq = $method . "\n" . $parts['path'] . "\n" . $canonicalQuery . "\n" . $canonicalHeaders . "\n"
            . $query['X-Amz-SignedHeaders'] . "\n" . ($query['X-Amz-Content-Sha256'] ?? 'UNSIGNED-PAYLOAD');

        [, $date, $region, $service] = explode('/', $query['X-Amz-Credential']);
        $scope = "{$date}/{$region}/{$service}/aws4_request";
        $toSign = "AWS4-HMAC-SHA256\n{$query['X-Amz-Date']}\n{$scope}\n" . hash('sha256', $creq);

        $key = hash_hmac('sha256', $date, 'AWS4' . $secret, true);
        $key = hash_hmac('sha256', $region, $key, true);
        $key = hash_hmac('sha256', $service, $key, true);
        $key = hash_hmac('sha256', 'aws4_request', $key, true);

        return hash_equals(hash_hmac('sha256', $toSign, $key), $signature);
    }

    public function testPresignedGetUrlIsAValidQuerySignatureForTheObject(): void
    {
        $this->installMockS3([]);

        $url = S3Storage::presignedGetUrl('docs/report 2026.pdf', 600);

        $this->assertIsString($url);
        $this->assertSame('https', parse_url($url, PHP_URL_SCHEME));
        $this->assertSame(self::TEST_BUCKET . '.s3.amazonaws.com', parse_url($url, PHP_URL_HOST));
        $this->assertSame('/docs/report%202026.pdf', parse_url($url, PHP_URL_PATH));
        $query = self::queryOf($url);
        $this->assertSame('AWS4-HMAC-SHA256', $query['X-Amz-Algorithm']);
        $this->assertSame('600', $query['X-Amz-Expires'], 'exactly the requested lifetime');
        $this->assertSame('host', $query['X-Amz-SignedHeaders'], 'any client can use it');
        $this->assertStringStartsWith(self::TEST_ID . '/', $query['X-Amz-Credential']);
        $this->assertStringEndsWith('/us-east-1/s3/aws4_request', $query['X-Amz-Credential']);
        $this->assertMatchesRegularExpression('/^\d{8}T\d{6}Z$/', $query['X-Amz-Date']);
        $this->assertStringNotContainsString(self::TEST_TOKEN, $url, 'the secret never appears');
        $this->assertTrue(self::signatureMatches('GET', $url, []));
        $this->assertFalse(self::signatureMatches('PUT', $url, []), 'a GET URL does not authorize a PUT');
        $this->assertFalse(self::signatureMatches('GET', str_replace('report%202026', 'other', $url), []), 'nor another key');
        $this->assertSame([], $this->awsCommands, 'presigning sends nothing');
    }

    public function testPresignedGetUrlSignsTheResponseOverridesAndChangesWithEverySignedField(): void
    {
        $this->installMockS3([]);

        $plain = S3Storage::presignedGetUrl('a/x.pdf', 600);
        $download = S3Storage::presignedGetUrl('a/x.pdf', 600, ['ResponseContentDisposition' => 'attachment; filename="x.pdf"']);

        $this->assertSame('attachment; filename="x.pdf"', self::queryOf($download)['response-content-disposition']);
        $this->assertTrue(self::signatureMatches('GET', $download, []));
        $this->assertNotSame(self::queryOf($plain)['X-Amz-Signature'], self::queryOf($download)['X-Amz-Signature']);
        $this->assertNotSame(self::queryOf($plain)['X-Amz-Signature'], self::queryOf(S3Storage::presignedGetUrl('a/x.pdf', 601))['X-Amz-Signature']);
        $this->assertNotSame(self::queryOf($plain)['X-Amz-Signature'], self::queryOf(S3Storage::presignedGetUrl('a/y.pdf', 600))['X-Amz-Signature']);
    }

    public function testPresignExpiryIsBoundedByTheSigV4Maximum(): void
    {
        $this->installMockS3([]);

        $this->assertSame('1', self::queryOf(S3Storage::presignedGetUrl('a/x.pdf', 1))['X-Amz-Expires']);
        $this->assertSame('604800', self::queryOf(S3Storage::presignedGetUrl('a/x.pdf', 604800))['X-Amz-Expires']);

        foreach ([0, -1, 604801, PHP_INT_MAX] as $seconds) {
            $this->assertFalse(S3Storage::presignedGetUrl('a/x.pdf', $seconds), (string) $seconds);
            $this->assertStringContainsString('604800', (string) S3Storage::getLastError());
            $this->assertFalse(S3Storage::presignedPutRequest('a/x.pdf', $seconds), (string) $seconds);
            $this->assertFalse(S3Storage::presignedUploadPartUrl('a/x.pdf', 'upload-1', 1, $seconds), (string) $seconds);
        }
        $this->assertSame([], $this->awsCommands);
    }

    /** A presigned GET of "" would address the bucket itself: a presigned ListObjects. */
    public function testPresignedGetUrlRefusesAnEmptyKeyAndReservedOptions(): void
    {
        $this->installMockS3([]);

        $this->assertFalse(S3Storage::presignedGetUrl(''));
        $this->assertStringContainsString('cannot be empty', (string) S3Storage::getLastError());
        $this->assertFalse(S3Storage::presignedGetUrl('a/x.pdf', 60, ['Bucket' => 'other-bucket']));
        $this->assertFalse(S3Storage::presignedGetUrl('a/x.pdf', 60, ['key' => 'b/y.pdf']));
        $this->assertFalse(S3Storage::presignedGetUrl('a/x.pdf', 60, [], 'Not_A_Bucket!'));
    }

    /**
     * The point of binding Content-Type: the URL accepts the upload only with that exact type, so a
     * client cannot store text/html in a slot meant for an image.
     */
    public function testPresignedPutBindsTheContentTypeAndMetadataIntoTheSignature(): void
    {
        $this->installMockS3([]);

        $put = S3Storage::presignedPutRequest('avatars/42.png', 300, 'image/png', ['Owner' => '42']);

        $this->assertIsArray($put);
        $this->assertSame('PUT', $put['method']);
        $this->assertSame(['Content-Type' => 'image/png', 'x-amz-meta-owner' => '42'], $put['headers']);
        $query = self::queryOf($put['url']);
        $this->assertSame('content-type;host;x-amz-meta-owner', $query['X-Amz-SignedHeaders']);
        $this->assertSame('42', $query['x-amz-meta-owner'], 'metadata keys are lowercased, as S3 stores them');
        $this->assertSame('300', $query['X-Amz-Expires']);
        $this->assertSame('/avatars/42.png', parse_url($put['url'], PHP_URL_PATH));

        $this->assertTrue(self::signatureMatches('PUT', $put['url'], $put['headers']), 'the request as returned is accepted');
        $this->assertFalse(self::signatureMatches('PUT', $put['url'], ['Content-Type' => 'text/html'] + $put['headers']), 'another type is refused');
        $this->assertFalse(self::signatureMatches('PUT', $put['url'], ['x-amz-meta-owner' => '43'] + $put['headers']), 'other metadata is refused');
        $this->assertFalse(self::signatureMatches('PUT', $put['url'], ['x-amz-meta-owner' => '42']), 'leaving the type out is refused');
        $this->assertSame([], $this->awsCommands);
    }

    public function testPresignedPutUrlChangesWhenASignedFieldChanges(): void
    {
        $this->installMockS3([]);
        $signature = static fn (array|false $put): string => self::queryOf($put['url'])['X-Amz-Signature'];

        $base = S3Storage::presignedPutRequest('a/x.png', 300, 'image/png', ['owner' => '42']);

        $this->assertNotSame($signature($base), $signature(S3Storage::presignedPutRequest('a/x.png', 300, 'image/jpeg', ['owner' => '42'])));
        $this->assertNotSame($signature($base), $signature(S3Storage::presignedPutRequest('a/x.png', 300, 'image/png', ['owner' => '43'])));
        $this->assertNotSame($signature($base), $signature(S3Storage::presignedPutRequest('a/x.png', 300, 'image/png', ['owner' => '42', 'v' => '1'])));
        $this->assertNotSame($signature($base), $signature(S3Storage::presignedPutRequest('a/x.png', 300, null, ['owner' => '42'])));
    }

    /** Without $contentType the client chooses it: only host is signed and nothing must be sent. */
    public function testPresignedPutWithoutAContentTypeSignsOnlyTheHost(): void
    {
        $this->installMockS3([]);

        $put = S3Storage::presignedPutRequest('a/x.bin', 60);

        $this->assertSame([], $put['headers']);
        $this->assertSame('host', self::queryOf($put['url'])['X-Amz-SignedHeaders']);
        $this->assertTrue(self::signatureMatches('PUT', $put['url'], []));
        $this->assertTrue(self::signatureMatches('PUT', $put['url'], ['Content-Type' => 'text/html']), 'which is why binding it matters');
    }

    public function testPresignedUrlsWorkAgainstAnR2StyleEndpoint(): void
    {
        $this->installR2Client();

        $get = S3Storage::presignedGetUrl('a/x.pdf', 60);
        $put = S3Storage::presignedPutRequest('a/x.png', 60, 'image/png');

        foreach ([$get, $put['url']] as $url) {
            $this->assertSame('0123456789abcdef.r2.cloudflarestorage.com', parse_url($url, PHP_URL_HOST));
            $this->assertStringStartsWith('/' . self::TEST_BUCKET . '/a/x.', (string) parse_url($url, PHP_URL_PATH), 'path-style');
            $this->assertStringEndsWith('/auto/s3/aws4_request', self::queryOf($url)['X-Amz-Credential']);
        }
        $this->assertTrue(self::signatureMatches('GET', $get, []));
        $this->assertTrue(self::signatureMatches('PUT', $put['url'], $put['headers']));
        $this->assertSame('content-type;host', self::queryOf($put['url'])['X-Amz-SignedHeaders']);
    }

    /** @return array<string, array{0: string, 1: ?string, 2: array, 3: array}> key, content type, metadata, options */
    public static function refusedPresignedPuts(): array
    {
        return [
            'key without extension'   => ['a/x', 'image/png', [], []],
            'empty content type'      => ['a/x.png', '', [], []],
            'content type, no slash'  => ['a/x.png', 'image', [], []],
            'content type with crlf'  => ['a/x.png', "image/png\r\nX-Amz-Acl: public-read", [], []],
            'content type with space' => ['a/x.png', 'image /png', [], []],
            'reserved ContentType'    => ['a/x.png', null, [], ['ContentType' => 'text/html']],
            'reserved Metadata'       => ['a/x.png', null, [], ['Metadata' => ['a' => 'b']]],
            'reserved Body'           => ['a/x.png', null, [], ['Body' => 'x']],
            'reserved Key'            => ['a/x.png', null, [], ['Key' => 'b/y.png']],
            'metadata non-ascii'      => ['a/x.png', null, ['name' => 'relatório'], []],
            'metadata crlf'           => ['a/x.png', null, ['name' => "x\r\nX-Amz-Acl: public-read"], []],
            'metadata bad key'        => ['a/x.png', null, ['a b' => 'x'], []],
            'metadata list'           => ['a/x.png', null, ['x', 'y'], []],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('refusedPresignedPuts')]
    public function testPresignedPutRefusesInvalidInputLocally(string $key, ?string $contentType, array $metadata, array $options): void
    {
        $this->installMockS3([]);

        $this->assertFalse(S3Storage::presignedPutRequest($key, 60, $contentType, $metadata, $options));
        $this->assertNotNull(S3Storage::getLastError());
        $this->assertStringNotContainsString("\r", (string) S3Storage::getLastError(), 'no raw control character reaches the log');
    }

    public function testPresignedPutAcceptsAMediaTypeWithParameters(): void
    {
        $this->installMockS3([]);

        $put = S3Storage::presignedPutRequest('a/x.txt', 60, 'text/plain; charset=utf-8');

        $this->assertSame('text/plain; charset=utf-8', $put['headers']['Content-Type']);
        $this->assertTrue(self::signatureMatches('PUT', $put['url'], $put['headers']));
    }

    public function testPresignedUploadPartUrlCarriesTheUploadAndPartNumber(): void
    {
        $this->installMockS3([]);

        $url = S3Storage::presignedUploadPartUrl('videos/v.mp4', 'upl+1/2=', 7, 900);

        $query = self::queryOf($url);
        $this->assertSame('upl+1/2=', $query['uploadId']);
        $this->assertSame('7', $query['partNumber']);
        $this->assertSame('host', $query['X-Amz-SignedHeaders']);
        $this->assertSame('900', $query['X-Amz-Expires']);
        $this->assertTrue(self::signatureMatches('PUT', $url, []));
        $this->assertFalse(self::signatureMatches('PUT', str_replace('partNumber=7', 'partNumber=8', $url), []), 'the part number is signed');
        $this->assertSame([], $this->awsCommands);
    }

    public function testPresignedUploadPartUrlBoundsThePartNumberAndTheUploadId(): void
    {
        $this->installMockS3([]);

        $this->assertIsString(S3Storage::presignedUploadPartUrl('a/v.mp4', 'u', 1));
        $this->assertIsString(S3Storage::presignedUploadPartUrl('a/v.mp4', 'u', 10000));
        foreach ([0, -1, 10001] as $part) {
            $this->assertFalse(S3Storage::presignedUploadPartUrl('a/v.mp4', 'u', $part), (string) $part);
        }
        $this->assertFalse(S3Storage::presignedUploadPartUrl('a/v.mp4', '', 1));
        $this->assertFalse(S3Storage::presignedUploadPartUrl('a/v.mp4', "u\nx", 1));
        $this->assertFalse(S3Storage::presignedUploadPartUrl('', 'u', 1));
    }

    // ---------------------------------------------------------------------
    // No-op and missing configuration
    // ---------------------------------------------------------------------

    public function testTheNewMethodsReturnBenignValuesInNoOperationMode(): void
    {
        S3Storage::setNoOperation(true);

        $this->assertSame('', S3Storage::presignedGetUrl('a/x.pdf'));
        $this->assertSame([], S3Storage::presignedPutRequest('a/x.pdf'));
        $this->assertSame('', S3Storage::createMultipartUpload('a/x.pdf'));
        $this->assertSame('', S3Storage::presignedUploadPartUrl('a/x.pdf', 'u', 1));
        $this->assertSame([], S3Storage::listUploadedParts('a/x.pdf', 'u'));
        $this->assertTrue(S3Storage::completeMultipartUpload('a/x.pdf', 'u', [['PartNumber' => 1, 'ETag' => 'e']]));
        $this->assertTrue(S3Storage::abortMultipartUpload('a/x.pdf', 'u'));
        $this->assertSame([], S3Storage::getMetadata('a/x.pdf'));
        $this->assertTrue(S3Storage::setMetadata('a/x.pdf', ['a' => 'b']));
        $this->assertNull(S3Storage::getLastError());
    }

    public function testTheNewMethodsHardFailWithoutCredentials(): void
    {
        $this->assertFalse(S3Storage::presignedGetUrl('a/x.pdf'));
        $this->assertStringContainsString('not configured', (string) S3Storage::getLastError());
        $this->assertFalse(S3Storage::presignedPutRequest('a/x.pdf'));
        $this->assertFalse(S3Storage::createMultipartUpload('a/x.pdf'));
        $this->assertFalse(S3Storage::presignedUploadPartUrl('a/x.pdf', 'u', 1));
        $this->assertFalse(S3Storage::listUploadedParts('a/x.pdf', 'u'));
        $this->assertFalse(S3Storage::completeMultipartUpload('a/x.pdf', 'u', [['PartNumber' => 1, 'ETag' => 'e']]));
        $this->assertFalse(S3Storage::abortMultipartUpload('a/x.pdf', 'u'));
        $this->assertFalse(S3Storage::getMetadata('a/x.pdf'));
        $this->assertFalse(S3Storage::setMetadata('a/x.pdf', ['a' => 'b']));
    }

    // ---------------------------------------------------------------------
    // Multipart uploads (MockHandler)
    // ---------------------------------------------------------------------

    public function testCreateMultipartUploadReturnsTheUploadIdAndSendsTheServersOptions(): void
    {
        $this->installMockS3([new Result(['UploadId' => 'UPLOAD-1'])]);

        $this->assertSame('UPLOAD-1', S3Storage::createMultipartUpload('videos/v.mp4', ['ContentType' => 'video/mp4', 'Metadata' => ['owner' => '42']]));

        $params = $this->awsParams['CreateMultipartUpload'][0];
        $this->assertSame([self::TEST_BUCKET, 'videos/v.mp4', 'video/mp4', ['owner' => '42']], [$params['Bucket'], $params['Key'], $params['ContentType'], $params['Metadata']]);
        $this->assertArrayNotHasKey('ChecksumAlgorithm', $params, 'presigned parts carry no checksum, so none is required');
    }

    public function testCreateMultipartUploadRefusesBadInputLocallyAndReportsFailures(): void
    {
        $this->installMockS3([new Result([]), self::awsFailure(403, 'Access Denied')]);

        $this->assertFalse(S3Storage::createMultipartUpload('videos/v'), 'no extension');
        $this->assertFalse(S3Storage::createMultipartUpload('videos/v.mp4', ['Bucket' => 'other']));
        $this->assertSame([], $this->awsCommands, 'refused before any request');

        $this->assertFalse(S3Storage::createMultipartUpload('videos/v.mp4'), 'a response without UploadId');
        $this->assertStringContainsString('no UploadId', (string) S3Storage::getLastError());
        $this->assertFalse(S3Storage::createMultipartUpload('videos/v.mp4'));
        $this->assertStringContainsString('Error starting the upload', (string) S3Storage::getLastError());
    }

    public function testListUploadedPartsFollowsEveryPageAndSortsByPartNumber(): void
    {
        $this->installMockS3([
            new Result([
                'Parts' => [
                    ['PartNumber' => 2, 'ETag' => '"e2"', 'Size' => 5242880, 'LastModified' => new \Aws\Api\DateTimeResult('2026-11-05T10:00:00Z')],
                    ['PartNumber' => 1, 'ETag' => '"e1"', 'Size' => 5242880],
                ],
                'IsTruncated' => true,
                'NextPartNumberMarker' => 2,
            ]),
            new Result(['Parts' => [['PartNumber' => 3, 'ETag' => '"e3"', 'Size' => 10]], 'IsTruncated' => false]),
        ]);

        $parts = S3Storage::listUploadedParts('videos/v.mp4', 'UPLOAD-1');

        $this->assertSame([
            ['PartNumber' => 1, 'ETag' => '"e1"', 'Size' => 5242880, 'LastModified' => ''],
            ['PartNumber' => 2, 'ETag' => '"e2"', 'Size' => 5242880, 'LastModified' => '2026-11-05 10:00:00'],
            ['PartNumber' => 3, 'ETag' => '"e3"', 'Size' => 10, 'LastModified' => ''],
        ], $parts);
        $this->assertArrayNotHasKey('PartNumberMarker', $this->awsParams['ListParts'][0]);
        $this->assertSame(2, $this->awsParams['ListParts'][1]['PartNumberMarker']);
        $this->assertSame('UPLOAD-1', $this->awsParams['ListParts'][1]['UploadId']);
    }

    public function testListUploadedPartsNeverReturnsAPartialListAsComplete(): void
    {
        $this->installMockS3([
            new Result(['Parts' => [['PartNumber' => 1, 'ETag' => 'e']], 'IsTruncated' => true]),
            new Result(['Parts' => [['PartNumber' => 1, 'ETag' => 'e']], 'IsTruncated' => true, 'NextPartNumberMarker' => 5]),
            new Result(['Parts' => [['PartNumber' => 6, 'ETag' => 'e']], 'IsTruncated' => true, 'NextPartNumberMarker' => 5]),
            self::awsFailure(404, 'NoSuchUpload'),
        ]);

        $this->assertFalse(S3Storage::listUploadedParts('a/v.mp4', 'u'), 'truncated without a marker');
        $this->assertFalse(S3Storage::listUploadedParts('a/v.mp4', 'u'), 'a marker that does not advance would loop for ever');
        $this->assertStringContainsString('cannot be continued', (string) S3Storage::getLastError());
        $this->assertFalse(S3Storage::listUploadedParts('a/v.mp4', 'u'), 'an unknown upload');
    }

    public function testCompleteMultipartUploadSendsTheValidatedPartsInOrder(): void
    {
        $this->installMockS3([new Result([]), new Result([])]);

        $this->assertTrue(S3Storage::completeMultipartUpload('videos/v.mp4', 'UPLOAD-1', [
            ['PartNumber' => 3, 'ETag' => '"e3"'],
            ['PartNumber' => '1', 'ETag' => 'e1', 'Size' => 5242880],
            ['PartNumber' => 2, 'ETag' => '"e2"', 'unknown' => 'ignored'],
        ]));
        $this->assertSame(
            [['PartNumber' => 1, 'ETag' => 'e1'], ['PartNumber' => 2, 'ETag' => '"e2"'], ['PartNumber' => 3, 'ETag' => '"e3"']],
            $this->awsParams['CompleteMultipartUpload'][0]['MultipartUpload']['Parts']
        );

        // What listUploadedParts() returns can be passed as it is.
        $this->assertTrue(S3Storage::completeMultipartUpload('videos/v.mp4', 'UPLOAD-1', [
            ['PartNumber' => 1, 'ETag' => '"e1"', 'Size' => 10, 'LastModified' => '2026-11-05 10:00:00'],
        ]));
    }

    /** @return array<string, array{0: array}> */
    public static function malformedPartLists(): array
    {
        return [
            'empty'                => [[]],
            'not an array entry'   => [['"e1"']],
            'missing part number'  => [[['ETag' => 'e']]],
            'part number 0'        => [[['PartNumber' => 0, 'ETag' => 'e']]],
            'part number 10001'    => [[['PartNumber' => 10001, 'ETag' => 'e']]],
            'negative string'      => [[['PartNumber' => '-1', 'ETag' => 'e']]],
            'float part number'    => [[['PartNumber' => 1.0, 'ETag' => 'e']]],
            'hex string'           => [[['PartNumber' => '0x1', 'ETag' => 'e']]],
            'missing etag'         => [[['PartNumber' => 1]]],
            'empty etag'           => [[['PartNumber' => 1, 'ETag' => '']]],
            'etag with crlf'       => [[['PartNumber' => 1, 'ETag' => "e\r\n<Part>"]]],
            'etag not a string'    => [[['PartNumber' => 1, 'ETag' => ['e']]]],
            'duplicate part'       => [[['PartNumber' => 1, 'ETag' => 'a'], ['PartNumber' => '1', 'ETag' => 'b']]],
            'too many parts'       => [array_fill(0, 10001, ['PartNumber' => 1, 'ETag' => 'e'])],
        ];
    }

    /** The list comes from the client: a malformed one is refused, never thrown, never sent. */
    #[\PHPUnit\Framework\Attributes\DataProvider('malformedPartLists')]
    public function testCompleteMultipartUploadRefusesAMalformedPartListLocally(array $parts): void
    {
        $this->installMockS3([new Result([])]);

        $this->assertFalse(S3Storage::completeMultipartUpload('a/v.mp4', 'u', $parts));
        $this->assertStringContainsString('Nothing was sent', (string) S3Storage::getLastError());
        $this->assertSame([], $this->awsCommands);
    }

    public function testCompleteMultipartUploadReportsAnAwsRefusal(): void
    {
        $this->installMockS3([self::awsFailure(400, 'InvalidPart')]);

        $this->assertFalse(S3Storage::completeMultipartUpload('a/v.mp4', 'u', [['PartNumber' => 1, 'ETag' => 'e']]));
        $this->assertStringContainsString('Error completing', (string) S3Storage::getLastError());
    }

    public function testAbortMultipartUploadTreatsAnUnknownUploadAsNoLongerPending(): void
    {
        $this->installMockS3([
            new Result([]),
            static fn ($cmd, $req) => new S3Exception('gone', $cmd, ['code' => 'NoSuchUpload', 'response' => new Response(404)]),
            self::awsFailure(500, 'Internal Error'),
        ]);

        $this->assertTrue(S3Storage::abortMultipartUpload('a/v.mp4', 'u'));
        $this->assertSame(['Bucket' => self::TEST_BUCKET, 'Key' => 'a/v.mp4', 'UploadId' => 'u'], array_intersect_key($this->awsParams['AbortMultipartUpload'][0], ['Bucket' => 1, 'Key' => 1, 'UploadId' => 1]));
        $this->assertTrue(S3Storage::abortMultipartUpload('a/v.mp4', 'u'));
        $this->assertStringContainsString('No such upload', (string) S3Storage::getLastError());
        $this->assertFalse(S3Storage::abortMultipartUpload('a/v.mp4', 'u'));
    }

    // ---------------------------------------------------------------------
    // User metadata (MockHandler)
    // ---------------------------------------------------------------------

    public function testGetMetadataReturnsTheUserMetadataNullWhenMissingFalseOnError(): void
    {
        $this->installMockS3([
            new Result(['Metadata' => ['owner' => '42', 'Source' => 'upload'], 'ContentType' => 'image/png']),
            self::awsFailure(404, 'Not Found'),
            self::awsFailure(403, 'Forbidden'),
        ]);

        $this->assertSame(['owner' => '42', 'source' => 'upload'], S3Storage::getMetadata('a/x.png'));
        $this->assertNull(S3Storage::getMetadata('a/missing.png'));
        $this->assertFalse(S3Storage::getMetadata('a/denied.png'));
        $this->assertFalse(S3Storage::getMetadata(''));
    }

    public function testSetMetadataIsAConditionalCopyToSelfThatKeepsTheSystemHeaders(): void
    {
        $this->installMockS3([
            new Result([
                'ETag' => '"etag-1"',
                'ContentType' => 'image/png',
                'CacheControl' => 'max-age=3600',
                'ContentDisposition' => 'inline',
                'ContentLanguage' => 'pt-BR',
                'StorageClass' => 'STANDARD_IA',
                'ServerSideEncryption' => 'AES256',
                'Metadata' => ['old' => 'gone'],
            ]),
            new Result([]),
        ]);

        $this->assertTrue(S3Storage::setMetadata('a/b c.png', ['Owner' => '42', 'version' => 3]));

        $this->assertSame(['HeadObject', 'CopyObject'], $this->awsCommands);
        $copy = $this->awsParams['CopyObject'][0];
        $this->assertSame(self::TEST_BUCKET, $copy['Bucket']);
        $this->assertSame('a/b c.png', $copy['Key']);
        $this->assertSame(self::TEST_BUCKET . '/a/b%20c.png', $copy['CopySource']);
        $this->assertSame('REPLACE', $copy['MetadataDirective']);
        $this->assertSame(['owner' => '42', 'version' => '3'], $copy['Metadata'], 'replaced, not merged; keys lowercased');
        $this->assertSame('"etag-1"', $copy['CopySourceIfMatch'], 'an object replaced in between is not overwritten');
        $this->assertSame(['image/png', 'max-age=3600', 'inline', 'pt-BR', 'STANDARD_IA'], [$copy['ContentType'], $copy['CacheControl'], $copy['ContentDisposition'], $copy['ContentLanguage'], $copy['StorageClass']]);
        $this->assertArrayNotHasKey('ServerSideEncryption', $copy, 'SSE-S3 comes back from the bucket default');
        $this->assertArrayNotHasKey('ChecksumAlgorithm', $copy, 'R2 does not support it on CopyObject');
    }

    public function testSetMetadataKeepsAnSseKmsKeyAndLetsOptionsOverrideCarriedHeaders(): void
    {
        $this->installMockS3([
            new Result(['ETag' => '"e"', 'ContentType' => 'image/png', 'StorageClass' => 'STANDARD', 'ServerSideEncryption' => 'aws:kms', 'SSEKMSKeyId' => 'arn:aws:kms:us-east-1:111122223333:key/k', 'BucketKeyEnabled' => true]),
            new Result([]),
        ]);

        $this->assertTrue(S3Storage::setMetadata('a/x.png', [], ['ContentType' => 'image/webp', 'CopySourceIfMatch' => '"read-earlier"']));

        $copy = $this->awsParams['CopyObject'][0];
        $this->assertSame([], $copy['Metadata'], '[] removes every entry');
        $this->assertSame('image/webp', $copy['ContentType']);
        $this->assertSame('"read-earlier"', $copy['CopySourceIfMatch']);
        $this->assertSame(['aws:kms', 'arn:aws:kms:us-east-1:111122223333:key/k', true], [$copy['ServerSideEncryption'], $copy['SSEKMSKeyId'], $copy['BucketKeyEnabled']]);
        $this->assertArrayNotHasKey('StorageClass', $copy, 'STANDARD is the default');
    }

    public function testSetMetadataReportsAMissingOrChangedObject(): void
    {
        $this->installMockS3([
            self::awsFailure(404, 'Not Found'),
            new Result(['ETag' => '"e"']),
            self::awsFailure(412, 'Precondition Failed'),
        ]);

        $this->assertFalse(S3Storage::setMetadata('a/missing.png', ['a' => 'b']));
        $this->assertStringContainsString('does not exist', (string) S3Storage::getLastError());
        $this->assertSame(['HeadObject'], $this->awsCommands, 'nothing is copied');

        $this->assertFalse(S3Storage::setMetadata('a/x.png', ['a' => 'b']));
        $this->assertStringContainsString('changed while', (string) S3Storage::getLastError());
    }

    /** @return array<string, array{0: array, 1: array}> metadata, options */
    public static function refusedMetadataWrites(): array
    {
        return [
            'non-ascii value'        => [['name' => 'relatório.pdf'], []],
            'crlf in value'          => [['name' => "x\r\nx-amz-acl: public-read"], []],
            'nul in value'           => [['name' => "x\0y"], []],
            'leading space'          => [['name' => ' x'], []],
            'trailing space'         => [['name' => 'x '], []],
            'array value'            => [['name' => ['x']], []],
            'null value'             => [['name' => null], []],
            'bool value'             => [['name' => true], []],
            'key with space'         => [['a b' => 'x'], []],
            'key with colon'         => [['a:b' => 'x'], []],
            'key with crlf'          => [["a\r\nb" => 'x'], []],
            'non-ascii key'          => [['relatório' => 'x'], []],
            'empty key'              => [['' => 'x'], []],
            'list instead of map'    => [['x'], []],
            'same key, two cases'    => [['Owner' => '1', 'owner' => '2'], []],
            'over 2 KB'              => [['k' => str_repeat('v', 2048)], []],
            'reserved Metadata'      => [[], ['Metadata' => ['a' => 'b']]],
            'reserved CopySource'    => [[], ['CopySource' => 'other-bucket/secret.pdf']],
            'reserved Directive'     => [[], ['metadatadirective' => 'COPY']],
            'reserved Bucket'        => [[], ['Bucket' => 'other-bucket']],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('refusedMetadataWrites')]
    public function testSetMetadataRefusesInvalidInputBeforeAnyRequest(array $metadata, array $options): void
    {
        $this->installMockS3([new Result(['ETag' => '"e"']), new Result([])]);

        $this->assertFalse(S3Storage::setMetadata('a/x.png', $metadata, $options));
        $this->assertSame([], $this->awsCommands);
        $this->assertStringNotContainsString("\n", (string) S3Storage::getLastError(), 'no raw line break reaches the log');
    }

    public function testSetMetadataAcceptsExactly2048Bytes(): void
    {
        $this->installMockS3([new Result(['ETag' => '"e"']), new Result([])]);

        $this->assertTrue(S3Storage::setMetadata('a/x.png', ['k' => str_repeat('v', 2047)]));
    }

    // ---------------------------------------------------------------------
    // The CopyObject checksum algorithm. copy() always sent ChecksumAlgorithm=SHA256, and
    // move()/rename() go through it; Cloudflare R2's S3 API compatibility list marks
    // x-amz-checksum-algorithm as not implemented on CopyObject. AWS (and every other
    // endpoint) keeps SHA-256; an R2 S3 API host gets none; setCopyChecksumAlgorithm()
    // overrides both.
    // ---------------------------------------------------------------------

    /** Points the class at an R2 S3 API endpoint (region "auto"). Call before installMockS3(). */
    private static function useR2Endpoint(string $endpoint = self::R2_ENDPOINT): void
    {
        self::assertTrue(S3Storage::setEndpoint($endpoint), 'precondition: a valid endpoint');
        S3Storage::setRegion('auto');
    }

    /** The parameters of the $index-th CopyObject, without the SDK's own '@' entries. */
    private function copyObjectParams(int $index = 0): array
    {
        return array_filter(
            $this->awsParams['CopyObject'][$index] ?? [],
            static fn ($name): bool => !str_starts_with((string) $name, '@'),
            ARRAY_FILTER_USE_KEY
        );
    }

    /** The x-amz-checksum-algorithm header the $index-th CopyObject carried ('' when none). */
    private function copyObjectChecksumHeader(int $index = 0): string
    {
        return $this->awsRequests['CopyObject'][$index]->getHeaderLine('x-amz-checksum-algorithm');
    }

    /**
     * The exact CopyObject parameters of copy('a/x.pdf', 'b/y.pdf') with its defaults. On R2 the
     * no-overwrite condition is R2's own header, added by a middleware, so no IfNoneMatch.
     */
    private static function expectedCopyParams(?string $checksumAlgorithm, bool $onR2 = false): array
    {
        $params = [
            'Bucket'            => self::TEST_BUCKET,
            'Key'               => 'b/y.pdf',
            'CopySource'        => self::TEST_BUCKET . '/a/x.pdf',
            'MetadataDirective' => 'COPY',
        ];
        if ($checksumAlgorithm !== null) {
            $params['ChecksumAlgorithm'] = $checksumAlgorithm;
        }
        $params['ContentType'] = 'application/pdf';
        if (!$onR2) {
            $params['IfNoneMatch'] = '*';
        }

        return $params;
    }

    /**
     * The destination-condition headers the $index-th CopyObject carried on the wire: the
     * standard If-None-Match and R2's cf-copy-destination-if-none-match, null when absent.
     *
     * @return array{if-none-match: ?string, cf-copy-destination-if-none-match: ?string}
     */
    private function copyObjectDestinationHeaders(int $index = 0): array
    {
        $request = $this->awsRequests['CopyObject'][$index];
        $headers = [];
        foreach (['if-none-match', 'cf-copy-destination-if-none-match'] as $name) {
            $headers[$name] = $request->hasHeader($name) ? $request->getHeaderLine($name) : null;
        }

        return $headers;
    }

    /** What copyObjectDestinationHeaders() gives for a no-overwrite copy to AWS / any non-R2 endpoint. */
    private const AWS_NO_OVERWRITE_HEADERS = ['if-none-match' => '*', 'cf-copy-destination-if-none-match' => null];

    /** What copyObjectDestinationHeaders() gives for a no-overwrite copy to an R2 S3 API endpoint. */
    private const R2_NO_OVERWRITE_HEADERS = ['if-none-match' => null, 'cf-copy-destination-if-none-match' => '*'];

    /** What copyObjectDestinationHeaders() gives for an overwriting copy, on any endpoint. */
    private const NO_DESTINATION_CONDITION = ['if-none-match' => null, 'cf-copy-destination-if-none-match' => null];

    public function testCopyToAwsSendsExactlyTheParametersItAlwaysHasSha256Included(): void
    {
        $this->installMockS3([new Result(['ContentType' => 'application/pdf']), new Result([])]);

        $this->assertTrue(S3Storage::copy('a/x.pdf', 'b/y.pdf'));

        $this->assertSame(['HeadObject', 'CopyObject'], $this->awsCommands);
        $this->assertSame(self::expectedCopyParams('SHA256'), $this->copyObjectParams());
        $this->assertSame('SHA256', $this->copyObjectChecksumHeader());
        $this->assertStringEndsWith('.amazonaws.com', $this->awsRequests['CopyObject'][0]->getUri()->getHost());
    }

    /** @return array<string, array{0: string}> */
    public static function r2Endpoints(): array
    {
        return [
            'account host'                 => [self::R2_ENDPOINT],
            'EU jurisdiction'              => ['https://0123456789abcdef.eu.r2.cloudflarestorage.com'],
            'FedRAMP jurisdiction'         => ['https://0123456789abcdef.fedramp.r2.cloudflarestorage.com'],
            'upper case, trailing FQDN dot' => ['https://0123456789ABCDEF.R2.CloudflareStorage.com.'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('r2Endpoints')]
    public function testCopyToAnR2EndpointSendsNoChecksumAlgorithm(string $endpoint): void
    {
        self::useR2Endpoint($endpoint);
        $this->installMockS3([new Result(['ContentType' => 'application/pdf']), new Result([])]);

        $this->assertNull(S3Storage::getCopyChecksumAlgorithm());
        $this->assertTrue(S3Storage::copy('a/x.pdf', 'b/y.pdf'));

        $this->assertSame(self::expectedCopyParams(null, true), $this->copyObjectParams());
        $this->assertSame('', $this->copyObjectChecksumHeader(), 'and nothing on the wire');
        $this->assertSame(self::R2_NO_OVERWRITE_HEADERS, $this->copyObjectDestinationHeaders());
        $this->assertSame(
            strtolower(rtrim((string) parse_url($endpoint, PHP_URL_HOST), '.')),
            strtolower(rtrim($this->awsRequests['CopyObject'][0]->getUri()->getHost(), '.')),
            'the request really went to the R2 host'
        );
    }

    /** @return array<string, array{0: string}> */
    public static function nonR2Endpoints(): array
    {
        return [
            'MinIO'                     => ['http://127.0.0.1:9000'],
            'R2 bucket custom domain'   => ['https://files.example.com'],
            'R2 public r2.dev URL'      => ['https://pub-0123456789abcdef.r2.dev'],
            'look-alike suffix'         => ['https://0123.r2.cloudflarestorage.com.example.com'],
            'look-alike label'          => ['https://0123.notr2.cloudflarestorage.com'],
            'R2 domain without a label' => ['https://r2.cloudflarestorage.com'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('nonR2Endpoints')]
    public function testCopyToAnyOtherEndpointStillSendsSha256(string $endpoint): void
    {
        $this->assertTrue(S3Storage::setEndpoint($endpoint));
        $this->installMockS3([new Result(['ContentType' => 'application/pdf']), new Result([])]);

        $this->assertSame('SHA256', S3Storage::getCopyChecksumAlgorithm());
        $this->assertTrue(S3Storage::copy('a/x.pdf', 'b/y.pdf'));

        $this->assertSame(self::expectedCopyParams('SHA256'), $this->copyObjectParams());
        $this->assertSame('SHA256', $this->copyObjectChecksumHeader());
        $this->assertSame(self::AWS_NO_OVERWRITE_HEADERS, $this->copyObjectDestinationHeaders());
    }

    public function testSetCopyChecksumAlgorithmNullSendsNoneEvenToAws(): void
    {
        $this->assertTrue(S3Storage::setCopyChecksumAlgorithm(null));
        $this->installMockS3([new Result(['ContentType' => 'application/pdf']), new Result([])]);

        $this->assertNull(S3Storage::getCopyChecksumAlgorithm());
        $this->assertTrue(S3Storage::copy('a/x.pdf', 'b/y.pdf'));

        $this->assertSame(self::expectedCopyParams(null), $this->copyObjectParams());
        $this->assertSame('', $this->copyObjectChecksumHeader());
    }

    public function testAnExplicitCopyChecksumAlgorithmIsSentEvenToR2(): void
    {
        self::useR2Endpoint();
        $this->assertTrue(S3Storage::setCopyChecksumAlgorithm(' crc32 '));
        $this->installMockS3([new Result(['ContentType' => 'application/pdf']), new Result([])]);

        $this->assertSame('CRC32', S3Storage::getCopyChecksumAlgorithm(), 'trimmed and upper-cased');
        $this->assertTrue(S3Storage::copy('a/x.pdf', 'b/y.pdf'));

        $this->assertSame(self::expectedCopyParams('CRC32', true), $this->copyObjectParams());
        $this->assertSame('CRC32', $this->copyObjectChecksumHeader());
    }

    public function testCopyChecksumAlgorithmResolvesFromTheEndpointUntilSetAndResetRestoresAuto(): void
    {
        $this->assertSame('SHA256', S3Storage::getCopyChecksumAlgorithm(), 'default: AWS');

        $this->assertTrue(S3Storage::setEndpoint(self::R2_ENDPOINT));
        $this->assertNull(S3Storage::getCopyChecksumAlgorithm(), 'auto on R2: none');
        $this->assertTrue(S3Storage::setEndpoint(null));
        $this->assertSame('SHA256', S3Storage::getCopyChecksumAlgorithm(), 'back on AWS');

        $this->assertTrue(S3Storage::setCopyChecksumAlgorithm('SHA1'));
        $this->assertTrue(S3Storage::setEndpoint(self::R2_ENDPOINT));
        $this->assertSame('SHA1', S3Storage::getCopyChecksumAlgorithm(), 'an explicit setting ignores the endpoint');

        $this->assertTrue(S3Storage::setCopyChecksumAlgorithm(' Auto '));
        $this->assertNull(S3Storage::getCopyChecksumAlgorithm(), "'auto' (any case) restores the automatic rule");

        S3Storage::setCopyChecksumAlgorithm(null);
        S3Storage::reset();
        $this->assertSame('SHA256', S3Storage::getCopyChecksumAlgorithm(), 'reset() restores auto (and AWS)');
    }

    public function testSetCopyChecksumAlgorithmKeepsTheCachedClient(): void
    {
        self::buildClientOffline();
        $before = self::peekClient();
        $this->assertNotNull($before, 'precondition: a client was built');

        $this->assertTrue(S3Storage::setCopyChecksumAlgorithm(null));

        $this->assertSame($before, self::peekClient(), 'the algorithm is per request, not baked into the client');
    }

    /** The ChecksumAlgorithm enum of CopyObject in the installed SDK's S3 API model. @return string[] */
    private static function sdkCopyChecksumAlgorithms(): array
    {
        $client = new S3Client(['region' => 'us-east-1', 'version' => 'latest', 'credentials' => false]);
        $shape = $client->getApi()->getOperation('CopyObject')->getInput()->getMember('ChecksumAlgorithm');

        return $shape['enum'];
    }

    public function testTheAcceptedCopyChecksumAlgorithmsAreExactlyTheSdkModelsCopyObjectEnum(): void
    {
        $accepted = (new \ReflectionClassConstant(S3Storage::class, 'COPY_CHECKSUM_ALGORITHMS'))->getValue();
        $model = self::sdkCopyChecksumAlgorithms();

        $this->assertSame($model, $accepted, 'an SDK upgrade that changes the enum must be mirrored, in the same order');
        $this->assertContains('CRC64NVME', $accepted);
        $this->assertNotContains('NONE', $accepted);
    }

    /** @return array<string, array{0: string}> */
    public static function sdkModelCopyChecksumAlgorithms(): array
    {
        $cases = [];
        foreach (self::sdkCopyChecksumAlgorithms() as $algorithm) {
            $cases[$algorithm] = [$algorithm];
        }

        return $cases;
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('sdkModelCopyChecksumAlgorithms')]
    public function testSetCopyChecksumAlgorithmAcceptsEveryModelAlgorithmInAnyCaseAndStoresItUpperCase(string $algorithm): void
    {
        $this->assertTrue(S3Storage::setCopyChecksumAlgorithm($algorithm));
        $this->assertSame($algorithm, S3Storage::getCopyChecksumAlgorithm());

        $this->assertTrue(S3Storage::setCopyChecksumAlgorithm(' ' . strtolower($algorithm) . "\n"));
        $this->assertSame($algorithm, S3Storage::getCopyChecksumAlgorithm(), 'trimmed, any case, stored upper-case');
    }

    /** @return array<string, array{0: string}> */
    public static function refusedCopyChecksumAlgorithms(): array
    {
        return [
            'empty'                 => [''],
            'spaces only'           => ['   '],
            'none as a word'        => ['none'],
            'NONE'                  => ['NONE'],
            'hyphenated'            => ['SHA-256'],
            'inner space'           => ['SHA 256'],
            'not an S3 algorithm'   => ['SHA384'],
            'truncated name'        => ['CRC64'],
            'auto with a suffix'    => ['auto2'],
            'letters only, 32'      => [str_repeat('A', 32)],
            'header splice'         => ["SHA256\r\nX-Amz-Acl: public-read"],
            'over 32 chars'         => [str_repeat('A', 33)],
            'non-ascii'             => ['SHA256é'],
            'NUL inside'            => ["SHA\x00256"],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('refusedCopyChecksumAlgorithms')]
    public function testSetCopyChecksumAlgorithmRefusesAnythingButTheModelAlgorithmsAndKeepsThePreviousOne(string $algorithm): void
    {
        foreach (['CRC32C', 'auto', null] as $previous) {
            $this->assertTrue(S3Storage::setCopyChecksumAlgorithm($previous));
            $before = S3Storage::getCopyChecksumAlgorithm();

            $this->assertFalse(S3Storage::setCopyChecksumAlgorithm($algorithm));

            $this->assertSame($before, S3Storage::getCopyChecksumAlgorithm(), 'the previous setting is kept: ' . var_export($previous, true));
            $error = (string) S3Storage::getLastError();
            $this->assertStringContainsString('[AWS S3] setCopyChecksumAlgorithm():', $error);
            $this->assertStringContainsString('CRC32, CRC32C, SHA1, SHA256, CRC64NVME', $error, 'the message lists what is accepted');
            $this->assertDoesNotMatchRegularExpression('/[\x00-\x1F\x7F]/', $error, 'no raw control byte reaches the log');
        }
    }

    public function testCopyOptionsChecksumAlgorithmReplacesTheDefaultForThatCallOnly(): void
    {
        $this->installMockS3([
            new Result(['ContentType' => 'application/pdf']), new Result([]),
            new Result(['ContentType' => 'application/pdf']), new Result([]),
            new Result(['ContentType' => 'application/pdf']), new Result([]),
        ]);

        $this->assertTrue(S3Storage::copy('a/x.pdf', 'b/y.pdf', false, true, ['ChecksumAlgorithm' => null]));
        $this->assertTrue(S3Storage::copy('a/x.pdf', 'b/y.pdf', false, true, ['ChecksumAlgorithm' => 'CRC32C']));
        $this->assertTrue(S3Storage::copy('a/x.pdf', 'b/y.pdf'));

        $this->assertSame(self::expectedCopyParams(null), $this->copyObjectParams(0), 'null: none, and no null key either');
        $this->assertSame('', $this->copyObjectChecksumHeader(0));
        $this->assertSame(self::expectedCopyParams('CRC32C'), $this->copyObjectParams(1));
        $this->assertSame('CRC32C', $this->copyObjectChecksumHeader(1));
        $this->assertSame(self::expectedCopyParams('SHA256'), $this->copyObjectParams(2), 'the next call is back to the default');
    }

    /** @return array<string, array{0: ?string, 1: string, 2: string}> endpoint, per-call value, header sent */
    public static function perCallChecksumAlgorithmsInAnyCase(): array
    {
        return [
            'AWS, lower case'          => [null, 'crc32', 'CRC32'],
            'AWS, mixed case, padded'  => [null, " Sha1\t", 'SHA1'],
            'AWS, newer algorithm'     => [null, 'xxhash128', 'XXHASH128'],
            'R2, lower case'           => [self::R2_ENDPOINT, 'sha256', 'SHA256'],
            'MinIO, lower case'        => ['http://127.0.0.1:9000', 'crc64nvme', 'CRC64NVME'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('perCallChecksumAlgorithmsInAnyCase')]
    public function testCopyOptionsChecksumAlgorithmIsMatchedInAnyCaseAndSentUpperCase(?string $endpoint, string $value, string $sent): void
    {
        if ($endpoint !== null) {
            $this->assertTrue(S3Storage::setEndpoint($endpoint));
        }
        $this->installMockS3([new Result(['ContentType' => 'application/pdf']), new Result([])]);

        $this->assertTrue(S3Storage::copy('a/x.pdf', 'b/y.pdf', false, true, ['ChecksumAlgorithm' => $value]));

        $this->assertSame($sent, $this->copyObjectParams()['ChecksumAlgorithm'] ?? null);
        $this->assertSame($sent, $this->copyObjectChecksumHeader());
    }

    /** @return array<string, array{0: mixed}> */
    public static function refusedPerCallChecksumAlgorithms(): array
    {
        return [
            'empty string'         => [''],
            'spaces only'          => ['  '],
            'none as a word'       => ['none'],
            'auto (setter only)'   => ['auto'],
            'hyphenated'           => ['SHA-256'],
            'not an S3 algorithm'  => ['SHA384'],
            'header splice'        => ["SHA256\r\nX-Amz-Acl: public-read"],
            'false'                => [false],
            'integer'              => [256],
            'array'                => [['SHA256']],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('refusedPerCallChecksumAlgorithms')]
    public function testCopyRefusesAnInvalidOptionsChecksumAlgorithmBeforeAnyRequest(mixed $value): void
    {
        foreach ([null, self::R2_ENDPOINT] as $endpoint) {
            $this->assertTrue(S3Storage::setEndpoint($endpoint));
            $this->awsCommands = [];
            $this->installMockS3([new Result(['ContentType' => 'application/pdf']), new Result([]), new Result([])]);

            $this->assertFalse(S3Storage::copy('a/x.pdf', 'b/y.pdf', false, true, ['ChecksumAlgorithm' => $value]));
            $this->assertFalse(S3Storage::move('a/x.pdf', 'b/y.pdf', false, true, ['ChecksumAlgorithm' => $value]));

            $this->assertSame([], $this->awsCommands, 'nothing was sent: no HeadObject, no CopyObject, no DeleteObject');
            $error = (string) S3Storage::getLastError();
            $this->assertStringContainsString("[AWS S3] copy(): \$options['ChecksumAlgorithm']", $error);
            $this->assertStringContainsString('CRC32, CRC32C, SHA1, SHA256, CRC64NVME', $error);
            $this->assertDoesNotMatchRegularExpression('/[\x00-\x1F\x7F]/', $error, 'no raw control byte reaches the log');
        }
    }

    public function testAnInvalidOptionsChecksumAlgorithmDoesNotChangeTheSetting(): void
    {
        $this->assertTrue(S3Storage::setCopyChecksumAlgorithm('CRC32C'));
        $this->installMockS3([new Result(['ContentType' => 'application/pdf']), new Result([])]);

        $this->assertFalse(S3Storage::copy('a/x.pdf', 'b/y.pdf', false, true, ['ChecksumAlgorithm' => '']));
        $this->assertTrue(S3Storage::copy('a/x.pdf', 'b/y.pdf'));

        $this->assertSame('CRC32C', S3Storage::getCopyChecksumAlgorithm());
        $this->assertSame(['HeadObject', 'CopyObject'], $this->awsCommands, 'only the valid call reached AWS');
        $this->assertSame('CRC32C', $this->copyObjectChecksumHeader());
    }

    /**
     * @return array<string, array{0: ?string, 1: string|null, 2: ?string, 3: bool}> endpoint,
     *         setting ('auto' = untouched), expected algorithm, whether the endpoint is R2
     */
    public static function moveAndRenameChecksumCases(): array
    {
        return [
            'AWS, default'            => [null, 'auto', 'SHA256', false],
            'R2, default'             => [self::R2_ENDPOINT, 'auto', null, true],
            'R2 EU, default'          => ['https://0123456789abcdef.eu.r2.cloudflarestorage.com', 'auto', null, true],
            'AWS, setter null'        => [null, null, null, false],
            'R2, setter SHA256'       => [self::R2_ENDPOINT, 'SHA256', 'SHA256', true],
            'MinIO, default'          => ['http://127.0.0.1:9000', 'auto', 'SHA256', false],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('moveAndRenameChecksumCases')]
    public function testMoveAndRenameSendTheResolvedCopyChecksumAlgorithm(?string $endpoint, ?string $setting, ?string $expected, bool $onR2): void
    {
        if ($endpoint !== null) {
            $this->assertTrue(S3Storage::setEndpoint($endpoint));
        }
        $this->assertTrue(S3Storage::setCopyChecksumAlgorithm($setting));
        $this->installMockS3([
            new Result(['ContentType' => 'application/pdf']), new Result([]), new Result([]), // move()
            new Result(['ContentType' => 'application/pdf']), new Result([]), new Result([]), // rename()
        ]);

        $this->assertTrue(S3Storage::move('a/x.pdf', 'b/y.pdf'));
        $this->assertTrue(S3Storage::rename('b/y.pdf', 'b/z.pdf'));

        $this->assertSame(
            ['HeadObject', 'CopyObject', 'DeleteObject', 'HeadObject', 'CopyObject', 'DeleteObject'],
            $this->awsCommands,
            'each copy succeeded, so each source was deleted'
        );
        $this->assertSame(self::expectedCopyParams($expected, $onR2), $this->copyObjectParams(0), 'move()');
        $this->assertSame(
            array_replace(self::expectedCopyParams($expected, $onR2), ['Key' => 'b/z.pdf', 'CopySource' => self::TEST_BUCKET . '/b/y.pdf']),
            $this->copyObjectParams(1),
            'rename()'
        );
        $this->assertSame((string) $expected, $this->copyObjectChecksumHeader(0));
        $this->assertSame((string) $expected, $this->copyObjectChecksumHeader(1));
        $destination = $onR2 ? self::R2_NO_OVERWRITE_HEADERS : self::AWS_NO_OVERWRITE_HEADERS;
        $this->assertSame($destination, $this->copyObjectDestinationHeaders(0), 'move() guards the destination');
        $this->assertSame($destination, $this->copyObjectDestinationHeaders(1), 'rename() guards the destination');
        $this->assertSame(['a/x.pdf', 'b/y.pdf'], array_column($this->awsParams['DeleteObject'], 'Key'));
    }

    public function testSetMetadataSendsNoChecksumAlgorithmWhateverTheCopySetting(): void
    {
        $this->assertTrue(S3Storage::setCopyChecksumAlgorithm('SHA256'));
        $this->installMockS3([new Result(['ETag' => '"e"', 'ContentType' => 'image/png']), new Result([])]);

        $this->assertTrue(S3Storage::setMetadata('a/x.png', ['owner' => '42']));

        $this->assertArrayNotHasKey('ChecksumAlgorithm', $this->copyObjectParams());
        $this->assertSame('', $this->copyObjectChecksumHeader());
    }

    /**
     * What else goes to R2, with the installed SDK's default flexible checksums
     * (request_checksum_calculation = when_supported): upload() sends the SHA-256 it computes
     * (R2 supports SHA-256 on PutObject) and the SDK adds no CRC32 next to it; CreateMultipartUpload
     * and CompleteMultipartUpload carry no checksum header; presigned PUT and UploadPart URLs carry
     * no checksum parameter or header (the SDK leaves its checksum step out of a presign). Pinned
     * so an SDK upgrade that changes any of this shows up here.
     */
    public function testOtherR2WritesCarryNoChecksumBeyondTheUploadSha256(): void
    {
        self::useR2Endpoint();
        $this->installMockS3([
            new Result([]),                    // PutObject
            new Result(['UploadId' => 'up-1']), // CreateMultipartUpload
            new Result([]),                    // CompleteMultipartUpload
        ]);
        $checksumHeaders = static function (\Psr\Http\Message\RequestInterface|array $request): array {
            $names = array_keys($request instanceof \Psr\Http\Message\RequestInterface ? $request->getHeaders() : $request);

            return array_values(array_filter(
                array_map('strtolower', $names),
                static fn (string $name): bool => str_starts_with($name, 'x-amz-checksum-') || str_starts_with($name, 'x-amz-sdk-checksum-') || $name === 'x-amz-trailer'
            ));
        };

        $this->assertIsString(S3Storage::upload('a/b.txt', $this->tempFile()));
        $this->assertSame('up-1', S3Storage::createMultipartUpload('v/big.mp4'));
        $this->assertTrue(S3Storage::completeMultipartUpload('v/big.mp4', 'up-1', [['PartNumber' => 1, 'ETag' => '"e1"']]));
        $put = S3Storage::presignedPutRequest('a/x.png', 60, 'image/png');
        $part = S3Storage::presignedUploadPartUrl('v/big.mp4', 'up-1', 1, 60);

        $putHeaders = $checksumHeaders($this->awsRequests['PutObject'][0]);
        sort($putHeaders);
        $this->assertSame(['x-amz-checksum-sha256', 'x-amz-sdk-checksum-algorithm'], $putHeaders);
        $this->assertSame('SHA256', $this->awsRequests['PutObject'][0]->getHeaderLine('x-amz-sdk-checksum-algorithm'));
        $this->assertSame([], $checksumHeaders($this->awsRequests['CreateMultipartUpload'][0]));
        $this->assertSame([], $checksumHeaders($this->awsRequests['CompleteMultipartUpload'][0]));
        $this->assertSame([], $checksumHeaders($put['headers']));
        $this->assertSame([], $checksumHeaders(self::queryOf($put['url'])));
        $this->assertSame([], $checksumHeaders(self::queryOf($part)));
        $this->assertSame(['PutObject', 'CreateMultipartUpload', 'CompleteMultipartUpload'], $this->awsCommands, 'presigning sent nothing');
    }

    // ---------------------------------------------------------------------
    // R2 detection follows the client that sends the request: an R2 endpoint the SDK configured
    // by itself (AWS_ENDPOINT_URL_S3, AWS_ENDPOINT_URL, endpoint_url in the shared config) used
    // to be missed, because only setEndpoint()'s value was looked at.
    // ---------------------------------------------------------------------

    /** @return array<string, array{0: array<string, string>, 1: ?string, 2: string}> env, config ini, R2 host */
    public static function sdkConfiguredR2Endpoints(): array
    {
        return [
            'AWS_ENDPOINT_URL_S3'           => [['AWS_ENDPOINT_URL_S3' => self::R2_ENDPOINT], null, '0123456789abcdef.r2.cloudflarestorage.com'],
            'AWS_ENDPOINT_URL (EU)'         => [['AWS_ENDPOINT_URL' => 'https://0123456789abcdef.eu.r2.cloudflarestorage.com/'], null, '0123456789abcdef.eu.r2.cloudflarestorage.com'],
            'endpoint_url in the profile'   => [[], "[default]\nendpoint_url = " . self::R2_ENDPOINT . "\n", '0123456789abcdef.r2.cloudflarestorage.com'],
            'endpoint_url under services s3' => [[], "[default]\nservices = r2\n\n[services r2]\ns3 =\n  endpoint_url = https://0123456789ABCDEF.R2.cloudflarestorage.com\n", '0123456789abcdef.r2.cloudflarestorage.com'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('sdkConfiguredR2Endpoints')]
    public function testAnR2EndpointConfiguredThroughTheSdkIsDetected(array $env, ?string $configIni, string $host): void
    {
        $this->isolateAwsConfiguration($configIni);
        foreach ($env as $name => $value) {
            $this->setEnv($name, $value);
        }
        S3Storage::setRegion('auto');

        $this->assertNull(S3Storage::getEndpoint(), 'precondition: setEndpoint() was never called');
        $this->assertNull(S3Storage::getCopyChecksumAlgorithm(), 'before any client exists');
        $this->installMockOnTheClassClient([new Result(['ContentType' => 'application/pdf']), new Result([])]);
        $this->assertNull(S3Storage::getCopyChecksumAlgorithm(), 'from the cached client');

        $this->assertTrue(S3Storage::copy('a/x.pdf', 'b/y.pdf'));

        // No setEndpoint(), so virtual-host style: the bucket is in front of the R2 host.
        $this->assertSame(self::TEST_BUCKET . '.' . $host, strtolower($this->awsRequests['CopyObject'][0]->getUri()->getHost()), 'the request really went to R2');
        $this->assertSame(self::expectedCopyParams(null, true), $this->copyObjectParams());
        $this->assertFalse($this->awsRequests['CopyObject'][0]->hasHeader('x-amz-checksum-algorithm'));
        $this->assertSame(self::R2_NO_OVERWRITE_HEADERS, $this->copyObjectDestinationHeaders());
    }

    public function testTheAnswerFollowsTheCachedClientUntilItIsRebuilt(): void
    {
        $this->isolateAwsConfiguration();
        $this->setEnv('AWS_ENDPOINT_URL_S3', self::R2_ENDPOINT);
        $this->installMockOnTheClassClient([]);

        $this->setEnv('AWS_ENDPOINT_URL_S3', null);
        $this->assertNull(S3Storage::getCopyChecksumAlgorithm(), 'the cached client still sends to R2');

        S3Storage::setRegion('us-east-1'); // drops the client
        $this->assertSame('SHA256', S3Storage::getCopyChecksumAlgorithm(), 'the next client goes to AWS');
    }

    /** @return array<string, array{0: array<string, string>, 1: ?string, 2: string}> env, setEndpoint(), host suffix */
    public static function sdkConfiguredNonR2Cases(): array
    {
        return [
            'look-alike host in AWS_ENDPOINT_URL_S3' => [['AWS_ENDPOINT_URL_S3' => 'https://0123.r2.cloudflarestorage.com.example.com'], null, '.example.com'],
            'MinIO in AWS_ENDPOINT_URL'              => [['AWS_ENDPOINT_URL' => 'http://127.0.0.1:9000'], null, '127.0.0.1'],
            'setEndpoint() wins over an R2 env'      => [['AWS_ENDPOINT_URL_S3' => self::R2_ENDPOINT], 'http://127.0.0.1:9000', '127.0.0.1'],
            'configured endpoints ignored'           => [['AWS_ENDPOINT_URL_S3' => self::R2_ENDPOINT, 'AWS_IGNORE_CONFIGURED_ENDPOINT_URLS' => 'true'], null, '.amazonaws.com'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('sdkConfiguredNonR2Cases')]
    public function testAnSdkConfiguredEndpointThatIsNotR2KeepsTheAwsBehaviour(array $env, ?string $endpoint, string $hostSuffix): void
    {
        $this->isolateAwsConfiguration();
        foreach ($env as $name => $value) {
            $this->setEnv($name, $value);
        }
        if ($endpoint !== null) {
            $this->assertTrue(S3Storage::setEndpoint($endpoint));
        }

        $this->assertSame('SHA256', S3Storage::getCopyChecksumAlgorithm(), 'before any client exists');
        $this->installMockOnTheClassClient([new Result(['ContentType' => 'application/pdf']), new Result([])]);
        $this->assertSame('SHA256', S3Storage::getCopyChecksumAlgorithm(), 'from the cached client');

        $this->assertTrue(S3Storage::copy('a/x.pdf', 'b/y.pdf'));

        $this->assertStringEndsWith($hostSuffix, $this->awsRequests['CopyObject'][0]->getUri()->getHost());
        $this->assertSame(self::expectedCopyParams('SHA256'), $this->copyObjectParams());
        $this->assertSame('SHA256', $this->copyObjectChecksumHeader());
        $this->assertSame(self::AWS_NO_OVERWRITE_HEADERS, $this->copyObjectDestinationHeaders());
    }

    // ---------------------------------------------------------------------
    // setEndpoint() stores the scheme lower-case. It used to lower-case it only to validate it
    // and store the raw value, so "HTTPS://host" was accepted and then refused by the SDK
    // ("not a valid URI") on every call.
    // ---------------------------------------------------------------------

    /** @return array<string, array{0: string, 1: string}> given, stored */
    public static function upperCaseSchemeEndpoints(): array
    {
        return [
            'HTTPS, R2'                  => ['HTTPS://0123456789abcdef.r2.cloudflarestorage.com', self::R2_ENDPOINT],
            'mixed case, host kept'      => ['HtTpS://0123456789ABCDEF.R2.CloudflareStorage.com/', 'https://0123456789ABCDEF.R2.CloudflareStorage.com'],
            'HTTP, port and path prefix' => ['HTTP://Minio.Internal:9000/S3/', 'http://Minio.Internal:9000/S3'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('upperCaseSchemeEndpoints')]
    public function testSetEndpointStoresTheSchemeLowerCaseSoTheSdkAcceptsIt(string $given, string $stored): void
    {
        $this->assertTrue(S3Storage::setEndpoint($given));
        $this->assertSame($stored, S3Storage::getEndpoint());

        $client = $this->installMockOnTheClassClient([new Result(['ContentType' => 'application/pdf']), new Result([])]);
        $this->assertSame(strtolower($stored), strtolower(rtrim((string) $client->getEndpoint(), '/')), 'the SDK took the endpoint (it lower-cases the host itself)');

        $this->assertTrue(S3Storage::copy('a/x.pdf', 'b/y.pdf'), (string) S3Storage::getLastError());
        $this->assertSame(strtolower((string) parse_url($stored, PHP_URL_HOST)), strtolower($this->awsRequests['CopyObject'][0]->getUri()->getHost()));
    }

    // ---------------------------------------------------------------------
    // The no-overwrite condition of copy()/move()/rename() on R2. R2's S3 API compatibility list
    // does not list If-None-Match for CopyObject; R2 documents its own (beta)
    // cf-copy-destination-if-none-match instead. An R2 endpoint gets that header INSTEAD of
    // If-None-Match; AWS and every other endpoint are unchanged.
    // ---------------------------------------------------------------------

    /**
     * The headers of a request without the ones that vary per run or per client (signature,
     * date, user agent, invocation id, retry counter, payload hash), names lower-case, sorted.
     *
     * @return array<string, string>
     */
    private static function stableWireHeaders(\Psr\Http\Message\RequestInterface $request): array
    {
        $volatile = ['authorization', 'x-amz-date', 'user-agent', 'x-amz-user-agent', 'amz-sdk-invocation-id', 'aws-sdk-invocation-id', 'amz-sdk-request', 'aws-sdk-retry', 'x-amz-content-sha256'];
        $headers = [];
        foreach ($request->getHeaders() as $name => $values) {
            if (!in_array(strtolower($name), $volatile, true)) {
                $headers[strtolower($name)] = implode(', ', $values);
            }
        }
        ksort($headers);

        return $headers;
    }

    public function testANoOverwriteCopyToR2SendsCloudflaresDestinationHeaderInsteadOfIfNoneMatch(): void
    {
        self::useR2Endpoint();
        $this->installMockOnTheClassClient([
            new Result(['ContentType' => 'application/pdf']), new Result([]),
            new Result(['ContentType' => 'application/pdf']), new Result([]),
        ]);

        $this->assertTrue(S3Storage::copy('a/x.pdf', 'b/y.pdf'));
        $this->assertTrue(S3Storage::copy('a/x.pdf', 'b/y.pdf', true));

        $this->assertSame([
            'cf-copy-destination-if-none-match' => '*',
            'content-type'                      => 'application/pdf',
            'host'                              => '0123456789abcdef.r2.cloudflarestorage.com',
            'x-amz-copy-source'                 => self::TEST_BUCKET . '/a/x.pdf',
            'x-amz-metadata-directive'          => 'COPY',
        ], self::stableWireHeaders($this->awsRequests['CopyObject'][0]), 'no-overwrite: the cf header, no If-None-Match');
        $this->assertStringContainsString(
            'cf-copy-destination-if-none-match;',
            $this->awsRequests['CopyObject'][0]->getHeaderLine('Authorization'),
            'added before signing, so it is a signed header'
        );
        $this->assertSame(self::expectedCopyParams(null, true), $this->copyObjectParams(0));
        $this->assertSame(self::NO_DESTINATION_CONDITION, $this->copyObjectDestinationHeaders(1), 'overwrite: neither header');
    }

    /** @return array<string, array{0: ?string, 1: string}> endpoint, host */
    public static function nonR2DestinationConditionEndpoints(): array
    {
        return [
            'AWS'        => [null, self::TEST_BUCKET . '.s3.amazonaws.com'],
            'MinIO'      => ['http://127.0.0.1:9000', '127.0.0.1:9000'],
            'look-alike' => ['https://0123.r2.cloudflarestorage.com.example.com', '0123.r2.cloudflarestorage.com.example.com'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('nonR2DestinationConditionEndpoints')]
    public function testANoOverwriteCopyToAnyOtherEndpointStillSendsOnlyIfNoneMatch(?string $endpoint, string $host): void
    {
        $this->isolateAwsConfiguration();
        if ($endpoint !== null) {
            $this->assertTrue(S3Storage::setEndpoint($endpoint));
        }
        $this->installMockOnTheClassClient([
            new Result(['ContentType' => 'application/pdf']), new Result([]),
            new Result(['ContentType' => 'application/pdf']), new Result([]),
        ]);

        $this->assertTrue(S3Storage::copy('a/x.pdf', 'b/y.pdf'));
        $this->assertTrue(S3Storage::copy('a/x.pdf', 'b/y.pdf', true));

        $this->assertSame([
            'content-type'             => 'application/pdf',
            'host'                     => $host,
            'if-none-match'            => '*',
            'x-amz-checksum-algorithm' => 'SHA256',
            'x-amz-copy-source'        => self::TEST_BUCKET . '/a/x.pdf',
            'x-amz-metadata-directive' => 'COPY',
        ], self::stableWireHeaders($this->awsRequests['CopyObject'][0]), 'exactly the headers copy() has always sent');
        $this->assertSame(self::expectedCopyParams('SHA256'), $this->copyObjectParams(0));
        $this->assertSame(self::NO_DESTINATION_CONDITION, $this->copyObjectDestinationHeaders(1), 'overwrite: neither header');
    }

    public function testR2RefusingTheDestinationConditionIsAnExistingDestinationAndKeepsTheSource(): void
    {
        self::useR2Endpoint();
        $this->installMockS3([
            new Result(['ContentType' => 'application/pdf']), self::awsFailure(412, 'PreconditionFailed'), // copy()
            new Result(['ContentType' => 'application/pdf']), self::awsFailure(412, 'PreconditionFailed'), // move()
            new Result(['ContentType' => 'application/pdf']), self::awsFailure(412, 'PreconditionFailed'), // rename()
            new Result([]), new Result([]),                                                                // a DeleteObject, were one ever sent
        ]);

        $this->assertFalse(S3Storage::copy('a/x.pdf', 'b/y.pdf'));
        $this->assertStringContainsString("The object 'b/y.pdf' in bucket '" . self::TEST_BUCKET . "' already exists and overwrite is disabled", (string) S3Storage::getLastError());
        $this->assertFalse(S3Storage::move('a/x.pdf', 'b/y.pdf'));
        $this->assertStringContainsString('already exists and overwrite is disabled', (string) S3Storage::getLastError());
        $this->assertFalse(S3Storage::rename('a/x.pdf', 'b/y.pdf'));

        $this->assertNotContains('DeleteObject', $this->awsCommands, 'the source is never deleted');
        foreach ([0, 1, 2] as $index) {
            $this->assertSame(self::R2_NO_OVERWRITE_HEADERS, $this->copyObjectDestinationHeaders($index));
        }
    }

    public function testAnR2ConflictIsStillAnErrorThatKeepsTheSource(): void
    {
        // 409 (ConditionalRequestConflict: a concurrent write) is not the "destination exists"
        // case: copy() reports the service's error, as it always has, and move() keeps the source.
        self::useR2Endpoint();
        $this->installMockS3([
            new Result(['ContentType' => 'application/pdf']), self::awsFailure(409, 'ConditionalRequestConflict'),
            new Result(['ContentType' => 'application/pdf']), self::awsFailure(409, 'ConditionalRequestConflict'), new Result([]),
        ]);

        $this->assertFalse(S3Storage::copy('a/x.pdf', 'b/y.pdf'));
        $error = (string) S3Storage::getLastError();
        $this->assertStringContainsString("[AWS S3] copy(): Error copying 'a/x.pdf'", $error);
        $this->assertStringNotContainsString('already exists', $error);
        $this->assertFalse(S3Storage::move('a/x.pdf', 'b/y.pdf'));
        $this->assertNotContains('DeleteObject', $this->awsCommands);
    }

    public function testTheR2DestinationHeaderStaysOnItsOwnCommandAndCall(): void
    {
        $this->isolateAwsConfiguration();
        self::useR2Endpoint();
        $client = $this->installMockOnTheClassClient([
            new Result(['ContentType' => 'application/pdf']), new Result([]), new Result([]), // move(): Head, Copy, Delete
            new Result(['ETag' => '"e"', 'ContentType' => 'image/png']), new Result([]),     // setMetadata(): Head, Copy
            new Result(['ContentType' => 'application/pdf']), new Result([]),               // copy() overwriting
            new Result([]),                                                                 // delete()
        ]);
        $handlersBefore = (string) $client->getHandlerList();

        $this->assertTrue(S3Storage::move('a/x.pdf', 'b/y.pdf'));
        $this->assertTrue(S3Storage::setMetadata('a/x.png', ['owner' => '42']));
        $this->assertTrue(S3Storage::copy('a/x.pdf', 'b/z.pdf', true));
        $this->assertTrue(S3Storage::delete('b/z.pdf'));

        $this->assertSame($handlersBefore, (string) $client->getHandlerList(), "the client's own handler list is untouched");
        $this->assertStringNotContainsString('r2_copy_destination_if_none_match', $handlersBefore);
        $this->assertSame(self::R2_NO_OVERWRITE_HEADERS, $this->copyObjectDestinationHeaders(0), 'move()');
        $this->assertSame(self::NO_DESTINATION_CONDITION, $this->copyObjectDestinationHeaders(1), 'setMetadata() (its own CopyObject)');
        $this->assertSame(self::NO_DESTINATION_CONDITION, $this->copyObjectDestinationHeaders(2), 'the overwriting copy() after it');
        foreach (['HeadObject', 'DeleteObject'] as $command) {
            foreach ($this->awsRequests[$command] as $request) {
                $this->assertFalse($request->hasHeader('cf-copy-destination-if-none-match'), $command);
            }
        }

        // The very next call to a non-R2 endpoint, in the same process.
        $this->assertTrue(S3Storage::setEndpoint(null));
        S3Storage::setRegion('us-east-1');
        $this->awsParams = [];
        $this->awsRequests = [];
        $this->installMockOnTheClassClient([new Result(['ContentType' => 'application/pdf']), new Result([])]);

        $this->assertTrue(S3Storage::copy('a/x.pdf', 'b/y.pdf'));

        $this->assertSame(self::AWS_NO_OVERWRITE_HEADERS, $this->copyObjectDestinationHeaders(0), 'AWS: If-None-Match only');
        $this->assertSame(self::expectedCopyParams('SHA256'), $this->copyObjectParams(0));
    }

    // =====================================================================
    // Connection hardening: setFollowRedirects() / setPinnedAddresses(). What they do on the wire
    // is in S3StorageConnectionTest (a loopback server); here, the settings themselves.
    // =====================================================================

    public function testRedirectsAreFollowedByDefaultAndTheSettersDropTheCachedClient(): void
    {
        $this->assertTrue(S3Storage::getFollowRedirects(), "the SDK's default");
        $this->assertNull(S3Storage::getPinnedAddresses());

        self::buildClientOffline();
        S3Storage::setFollowRedirects(false);
        $this->assertNull(self::peekClient(), 'the HTTP handler is baked into the client');
        $this->assertFalse(S3Storage::getFollowRedirects());

        self::buildClientOffline();
        $this->assertTrue(S3Storage::setPinnedAddresses(['s3.example.com:443:203.0.113.9']));
        $this->assertNull(self::peekClient());

        S3Storage::reset();
        $this->assertTrue(S3Storage::getFollowRedirects(), 'reset() restores the default');
        $this->assertNull(S3Storage::getPinnedAddresses(), 'reset() unpins');
    }

    public function testPinningTurnsRedirectsOffWhateverSetFollowRedirectsSays(): void
    {
        S3Storage::setFollowRedirects(true);
        $this->assertTrue(S3Storage::setPinnedAddresses([]));
        $this->assertFalse(S3Storage::getFollowRedirects());

        $this->assertTrue(S3Storage::setPinnedAddresses(null));
        $this->assertTrue(S3Storage::getFollowRedirects());
    }

    public function testThePinsOfResolvePublicUrlAreTakenAsTheyAre(): void
    {
        $target = \VD\PHPHelper\HTTP::resolvePublicUrl('https://S3.Example.com/', [
            'resolver' => static fn (string $host): array => ['8.8.8.8', '2001:4860:4860::8888'],
        ]);

        $this->assertTrue(S3Storage::setPinnedAddresses($target['curlResolve']));
        $this->assertSame(['s3.example.com:443:8.8.8.8,[2001:4860:4860::8888]'], S3Storage::getPinnedAddresses());
    }

    public function testPinnedAddressesAreStoredWithALowercaseHost(): void
    {
        $this->assertTrue(S3Storage::setPinnedAddresses([
            'Bucket.S3.Example.COM:443:203.0.113.9',
            'minio_1:9000:10.0.0.5,10.0.0.6',
        ]));

        $this->assertSame(['bucket.s3.example.com:443:203.0.113.9', 'minio_1:9000:10.0.0.5,10.0.0.6'], S3Storage::getPinnedAddresses());
    }

    /** @return array<string, array{0: mixed}> */
    public static function invalidPinProvider(): array
    {
        return [
            'not a string'               => [443],
            'no address'                 => ['s3.example.com:443:'],
            'no port'                    => ['s3.example.com::203.0.113.9'],
            'only host and port'         => ['s3.example.com:443'],
            'port 0'                     => ['s3.example.com:0:203.0.113.9'],
            'port over 65535'            => ['s3.example.com:65536:203.0.113.9'],
            'port with a leading zero'   => ['s3.example.com:0443:203.0.113.9'],
            'curl removal form'          => ['-s3.example.com:443'],
            'curl timeout form'          => ['+s3.example.com:443:203.0.113.9'],
            'wildcard host'              => ['*:443:203.0.113.9'],
            'host with a space'          => ['s3 example.com:443:203.0.113.9'],
            'host with a CRLF'           => ["s3.example.com\r\n:443:203.0.113.9"],
            'IP address as host'         => ['203.0.113.1:443:203.0.113.9'],
            'IPv6 literal as host'       => ['[2001:db8::1]:443:203.0.113.9'],
            'IPv6 address unbracketed'   => ['s3.example.com:443:2001:db8::9'],
            'not an address'             => ['s3.example.com:443:s3.internal'],
            'empty address in the list'  => ['s3.example.com:443:203.0.113.9,'],
            'IPv4 in brackets'           => ['s3.example.com:443:[203.0.113.9]'],
            'trailing newline'           => ["s3.example.com:443:203.0.113.9\n"],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('invalidPinProvider')]
    public function testAnInvalidPinIsRefusedAndThePreviousPinsKept(mixed $entry): void
    {
        $this->assertTrue(S3Storage::setPinnedAddresses(['s3.example.com:443:203.0.113.9']));

        $this->assertFalse(S3Storage::setPinnedAddresses(['other.example.com:443:203.0.113.10', $entry]));
        $error = (string) S3Storage::getLastError();
        $this->assertStringStartsWith('[AWS S3] setPinnedAddresses(): Entry 1 ', $error);
        $this->assertStringEndsWith('Nothing was changed.', $error);
        $this->assertStringNotContainsString("\n", $error, 'one log line');
        $this->assertSame(['s3.example.com:443:203.0.113.9'], S3Storage::getPinnedAddresses());
    }

    public function testTheSameHostAndPortCannotBePinnedTwice(): void
    {
        $this->assertFalse(S3Storage::setPinnedAddresses(['s3.example.com:443:203.0.113.9', 'S3.example.com:443:203.0.113.10']));
        $this->assertStringContainsString("pins 's3.example.com:443' a second time", (string) S3Storage::getLastError());
        $this->assertNull(S3Storage::getPinnedAddresses());

        $this->assertTrue(S3Storage::setPinnedAddresses(['s3.example.com:443:203.0.113.9', 's3.example.com:8443:203.0.113.9']), 'another port is another entry');
    }

    // =====================================================================
    // upload() of a file above the multipart threshold (MockHandler)
    // =====================================================================

    /** S3's smallest part, the lowest multipart threshold. */
    private const FIVE_MIB = 5242880;

    /** upload()'s part size. */
    private const PART_BYTES = 8388608;

    /** The URL the SDK builds for 'big.bin' in the test bucket (getObjectUrl()). */
    private const BIG_BIN_URL = 'https://' . self::TEST_BUCKET . '.s3.amazonaws.com/big.bin';

    /** The completion's <Location> is the server's text: never what upload() returns. */
    public function testAMultipartUploadReturnsTheUrlTheSdkBuildsNeverTheServersLocation(): void
    {
        $this->assertTrue(S3Storage::setMultipartThreshold(self::FIVE_MIB));
        $this->installMockS3([
            new Result(['UploadId' => 'MPU-1']), self::uploadPartResult(),
            new Result(['Location' => "javascript:alert(1)//\r\nX-Injected: 1"]),
        ]);

        $this->assertSame(self::BIG_BIN_URL, S3Storage::upload('big.bin', $this->bigTempFile(self::FIVE_MIB + 1)));
    }

    /** A temp file of $bytes deterministic bytes; no two 64 KiB blocks of it are equal. */
    private function bigTempFile(int $bytes): string
    {
        $path = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 's3storage_test_' . bin2hex(random_bytes(8)) . '.bin';
        $this->tempFiles[] = $path;
        $handle = fopen($path, 'wb');
        $block = '';
        for ($i = 0; strlen($block) < 65536; $i++) {
            $block .= hash('sha512', 'block|' . $i, true);
        }
        for ($n = 0, $left = $bytes; $left > 0; $n++, $left -= strlen($block)) {
            $numbered = pack('N', $n) . substr($block, 4);
            fwrite($handle, $left >= strlen($numbered) ? $numbered : substr($numbered, 0, $left));
        }
        fclose($handle);

        return $path;
    }

    /** An UploadPart answer: an ETag per part, and the checksum the request carried (as S3 echoes it). */
    private static function uploadPartResult(): \Closure
    {
        return static fn ($cmd, $req) => new Result([
            'ETag' => '"etag-' . $cmd['PartNumber'] . '"',
            'ChecksumSHA256' => $req->getHeaderLine('x-amz-checksum-sha256'),
        ]);
    }

    public function testTheMultipartThresholdDefaultsToThePutObjectLimitAndIsBounded(): void
    {
        $this->assertSame(5368709120, S3Storage::getMultipartThreshold());

        $this->assertFalse(S3Storage::setMultipartThreshold(self::FIVE_MIB - 1));
        $this->assertStringContainsString('must be from 5242880 (5 MiB) to 5368709120', (string) S3Storage::getLastError());
        $this->assertFalse(S3Storage::setMultipartThreshold(5368709121), 'above what one PutObject may store');
        $this->assertSame(5368709120, S3Storage::getMultipartThreshold(), 'a refused value keeps the previous one');

        $this->assertTrue(S3Storage::setMultipartThreshold(self::FIVE_MIB));
        $this->assertSame(self::FIVE_MIB, S3Storage::getMultipartThreshold());
        S3Storage::reset();
        $this->assertSame(5368709120, S3Storage::getMultipartThreshold());

        $this->assertTrue(S3Storage::setMultipartThreshold(self::FIVE_MIB));
        $this->assertTrue(S3Storage::setMultipartThreshold(null));
        $this->assertSame(5368709120, S3Storage::getMultipartThreshold());
    }

    public function testAFileAtTheThresholdIsOnePutObjectAndOneByteMoreGoesMultipart(): void
    {
        $this->assertTrue(S3Storage::setMultipartThreshold(self::FIVE_MIB));
        $this->installMockS3([
            new Result([]),                                   // PutObject
            new Result(['UploadId' => 'MPU-1']), self::uploadPartResult(), new Result(['Location' => 'https://x/big.bin']),
        ]);

        $this->assertIsString(S3Storage::upload('big.bin', $this->bigTempFile(self::FIVE_MIB)));
        $this->assertSame(['PutObject'], $this->awsCommands);

        $this->assertSame(self::BIG_BIN_URL, S3Storage::upload('big.bin', $this->bigTempFile(self::FIVE_MIB + 1)));
        $this->assertSame(['PutObject', 'CreateMultipartUpload', 'UploadPart', 'CompleteMultipartUpload'], $this->awsCommands);
    }

    public function testAMultipartUploadSendsEveryPartWithItsOwnChecksumAndCompletesWithThem(): void
    {
        $this->assertTrue(S3Storage::setMultipartThreshold(self::FIVE_MIB));
        $file = $this->bigTempFile(2 * self::PART_BYTES + 1000);
        $this->installMockS3([
            new Result(['UploadId' => 'MPU-1']),
            self::uploadPartResult(), self::uploadPartResult(), self::uploadPartResult(),
            new Result(['Location' => 'https://' . self::TEST_BUCKET . '.s3.amazonaws.com/videos/big.bin']),
        ]);

        $url = S3Storage::upload('videos/big.bin', $file, true, ['ContentType' => 'video/mp4', 'Metadata' => ['owner' => '42'], 'StorageClass' => 'STANDARD_IA']);

        $this->assertSame('https://' . self::TEST_BUCKET . '.s3.amazonaws.com/videos/big.bin', $url);
        $this->assertSame(['CreateMultipartUpload', 'UploadPart', 'UploadPart', 'UploadPart', 'CompleteMultipartUpload'], $this->awsCommands);
        $this->assertNull(S3Storage::getLastError());

        $create = $this->awsRequests['CreateMultipartUpload'][0];
        $this->assertSame('SHA256', $create->getHeaderLine('x-amz-checksum-algorithm'));
        $this->assertSame('video/mp4', $create->getHeaderLine('Content-Type'));
        $this->assertSame('42', $create->getHeaderLine('x-amz-meta-owner'));
        $this->assertSame('STANDARD_IA', $create->getHeaderLine('x-amz-storage-class'));
        $this->assertStringEndsWith('/videos/big.bin?uploads', (string) $create->getUri());

        $bytes = (string) file_get_contents($file);
        $expectedParts = [];
        foreach ($this->awsRequests['UploadPart'] as $i => $request) {
            $number = $i + 1;
            $slice = substr($bytes, $i * self::PART_BYTES, self::PART_BYTES);
            $checksum = base64_encode(hash('sha256', $slice, true));
            $this->assertSame($number, $this->awsParams['UploadPart'][$i]['PartNumber']);
            $this->assertSame('MPU-1', $this->awsParams['UploadPart'][$i]['UploadId']);
            $this->assertSame((string) strlen($slice), $request->getHeaderLine('Content-Length'), "part {$number}");
            $this->assertSame($checksum, $request->getHeaderLine('x-amz-checksum-sha256'), "part {$number} carries the SHA-256 of its own bytes");
            $this->assertFalse($request->hasHeader('x-amz-meta-owner'), 'metadata belongs to the upload, not the parts');
            $this->assertFalse($request->hasHeader('If-None-Match'));
            $expectedParts[] = ['PartNumber' => $number, 'ETag' => '"etag-' . $number . '"', 'ChecksumSHA256' => $checksum];
        }
        $this->assertSame([self::PART_BYTES, self::PART_BYTES, 1000], array_map(static fn (array $p): int => $p['ContentLength'], $this->awsParams['UploadPart']));

        $this->assertCount(3, array_unique(array_column($expectedParts, 'ChecksumSHA256')), 'premise: three different parts');
        $complete = $this->awsParams['CompleteMultipartUpload'][0];
        $this->assertSame($expectedParts, array_values($complete['MultipartUpload']['Parts']));
        $completeBody = (string) $this->awsRequests['CompleteMultipartUpload'][0]->getBody();
        foreach ($expectedParts as $part) {
            $this->assertStringContainsString('<Part><PartNumber>' . $part['PartNumber'] . '</PartNumber><ETag>&quot;etag-' . $part['PartNumber'] . '&quot;</ETag><ChecksumSHA256>' . $part['ChecksumSHA256'] . '</ChecksumSHA256></Part>', $completeBody);
        }
        $this->assertSame('MPU-1', $complete['UploadId']);
        $this->assertArrayNotHasKey('IfNoneMatch', $complete, 'overwriting: no condition');
        $this->assertArrayNotHasKey('PutObject', $this->awsParams);
    }

    public function testANoOverwriteMultipartUploadConditionsTheCompletionOnly(): void
    {
        $this->assertTrue(S3Storage::setMultipartThreshold(self::FIVE_MIB));
        $this->installMockS3([new Result(['UploadId' => 'MPU-1']), self::uploadPartResult(), new Result(['Location' => 'https://x/big.bin'])]);

        $this->assertSame(self::BIG_BIN_URL, S3Storage::upload('big.bin', $this->bigTempFile(self::FIVE_MIB + 1), false));

        $this->assertSame('*', $this->awsRequests['CompleteMultipartUpload'][0]->getHeaderLine('If-None-Match'));
        $this->assertFalse($this->awsRequests['CreateMultipartUpload'][0]->hasHeader('If-None-Match'));
        $this->assertFalse($this->awsRequests['UploadPart'][0]->hasHeader('If-None-Match'));
    }

    /** As with one PutObject, an existing key under no-overwrite is a benign true — and the parts go. */
    public function testAnExistingKeyUnderNoOverwriteReturnsTrueAndAbortsTheUpload(): void
    {
        $this->assertTrue(S3Storage::setMultipartThreshold(self::FIVE_MIB));
        $this->installMockS3([
            new Result(['UploadId' => 'MPU-1']), self::uploadPartResult(),
            self::awsFailure(412, 'Precondition Failed'), // CompleteMultipartUpload
            new Result([]),                               // AbortMultipartUpload
        ]);

        $this->assertTrue(S3Storage::upload('big.bin', $this->bigTempFile(self::FIVE_MIB + 1), false));

        $this->assertSame(['CreateMultipartUpload', 'UploadPart', 'CompleteMultipartUpload', 'AbortMultipartUpload'], $this->awsCommands);
        $this->assertSame('MPU-1', $this->awsParams['AbortMultipartUpload'][0]['UploadId']);
        $this->assertSame(
            "[AWS S3] upload(): Upload error: The object 'big.bin' in bucket '" . self::TEST_BUCKET . "' already exists and overwrite is disabled. The incomplete upload was aborted; no part of it is left stored.",
            S3Storage::getLastError()
        );
    }

    public function testAFailedPartFailsTheUploadAndAbortsIt(): void
    {
        $this->assertTrue(S3Storage::setMultipartThreshold(self::FIVE_MIB));
        $this->installMockS3([
            new Result(['UploadId' => 'MPU-1']),
            self::uploadPartResult(), self::awsFailure(500, 'Internal Error'), self::uploadPartResult(),
            new Result([]), // AbortMultipartUpload
        ]);

        $this->assertFalse(S3Storage::upload('big.bin', $this->bigTempFile(2 * self::PART_BYTES + 1000)));

        $this->assertSame(['CreateMultipartUpload', 'UploadPart', 'UploadPart', 'UploadPart', 'AbortMultipartUpload'], $this->awsCommands);
        $this->assertArrayNotHasKey('CompleteMultipartUpload', $this->awsParams, 'never completed with a part missing');
        $error = (string) S3Storage::getLastError();
        $this->assertStringStartsWith("[AWS S3] upload(): Error uploading 'big.bin' to bucket '" . self::TEST_BUCKET . "' (multipart upload): ", $error);
        $this->assertStringContainsString('Part 2', $error);
        $this->assertStringEndsWith('The incomplete upload was aborted; no part of it is left stored.', $error);
        $this->assertStringNotContainsString("\n", $error, 'one log line');
    }

    public function testAnUploadThatCannotBeAbortedSaysSo(): void
    {
        $this->assertTrue(S3Storage::setMultipartThreshold(self::FIVE_MIB));
        $this->installMockS3([
            new Result(['UploadId' => 'MPU-7']),
            self::uploadPartResult(),
            self::awsFailure(500, 'We encountered an internal error'), // CompleteMultipartUpload
            self::awsFailure(403, 'Access Denied'),                     // AbortMultipartUpload
        ]);

        $this->assertFalse(S3Storage::upload('big.bin', $this->bigTempFile(self::FIVE_MIB + 1)));

        $error = (string) S3Storage::getLastError();
        $this->assertStringContainsString('(multipart upload): We encountered an internal error', $error);
        $this->assertStringContainsString("The incomplete upload 'MPU-7' could NOT be aborted (Access Denied); remove it with abortMultipartUpload() or a lifecycle rule.", $error);
    }

    public function testAFailedStartAbortsNothing(): void
    {
        $this->assertTrue(S3Storage::setMultipartThreshold(self::FIVE_MIB));
        $this->installMockS3([self::awsFailure(403, 'Access Denied')]);

        $this->assertFalse(S3Storage::upload('big.bin', $this->bigTempFile(self::FIVE_MIB + 1)));
        $this->assertSame(['CreateMultipartUpload'], $this->awsCommands);
        $this->assertStringEndsWith('(multipart upload): Access Denied', (string) S3Storage::getLastError());
    }

    /** @return array<string, array{0: string}> */
    public static function wholeFileChecksumProvider(): array
    {
        return [
            'ChecksumSHA256'          => ['ChecksumSHA256'],
            'ChecksumCRC32'           => ['ChecksumCRC32'],
            'ChecksumCRC64NVME'       => ['ChecksumCRC64NVME'],
            'ContentMD5'              => ['ContentMD5'],
            'lowercase checksumsha1'  => ['checksumsha1'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('wholeFileChecksumProvider')]
    public function testAWholeFileChecksumValueIsRefusedForAMultipartUpload(string $option): void
    {
        $this->assertTrue(S3Storage::setMultipartThreshold(self::FIVE_MIB));
        $this->installMockS3([]);
        $file = $this->bigTempFile(self::FIVE_MIB + 1);

        $this->assertFalse(S3Storage::upload('big.bin', $file, true, [$option => 'AAAA']));
        $this->assertStringContainsString("\$options['{$option}'] is a checksum of the whole file, which a multipart upload cannot carry", (string) S3Storage::getLastError());
        $this->assertStringEndsWith('Nothing was uploaded.', (string) S3Storage::getLastError());
        $this->assertSame([], $this->awsCommands, 'refused before any request');
    }

    public function testTheChecksumAlgorithmAndTypeOfAMultipartUploadCanBeChosen(): void
    {
        $this->assertTrue(S3Storage::setMultipartThreshold(self::FIVE_MIB));
        $this->installMockS3([new Result(['UploadId' => 'MPU-1']), static fn ($cmd, $req) => new Result(['ETag' => '"e1"']), new Result([])]);

        $this->assertSame(self::BIG_BIN_URL, S3Storage::upload('big.bin', $this->bigTempFile(self::FIVE_MIB + 1), true, ['ChecksumAlgorithm' => 'CRC32', 'ChecksumType' => 'FULL_OBJECT']));

        $create = $this->awsRequests['CreateMultipartUpload'][0];
        $this->assertSame('CRC32', $create->getHeaderLine('x-amz-checksum-algorithm'));
        $this->assertSame('FULL_OBJECT', $create->getHeaderLine('x-amz-checksum-type'));
        $this->assertTrue($this->awsRequests['UploadPart'][0]->hasHeader('x-amz-checksum-crc32'));
        $this->assertFalse($this->awsRequests['UploadPart'][0]->hasHeader('x-amz-checksum-sha256'));
    }

    public function testServerSideEncryptionOptionsGoWhereS3NeedsThem(): void
    {
        $this->assertTrue(S3Storage::setMultipartThreshold(self::FIVE_MIB));
        $file = $this->bigTempFile(self::FIVE_MIB + 1);
        $customerKey = str_repeat('k', 32);
        $this->installMockS3([
            new Result(['UploadId' => 'MPU-1']), self::uploadPartResult(), new Result([]),
            new Result(['UploadId' => 'MPU-2']), self::uploadPartResult(), new Result([]),
        ]);

        // SSE-KMS: an attribute of the upload, set once.
        $this->assertSame(self::BIG_BIN_URL, S3Storage::upload('big.bin', $file, true, ['ServerSideEncryption' => 'aws:kms', 'SSEKMSKeyId' => 'alias/files', 'BucketKeyEnabled' => true]));
        $this->assertSame('aws:kms', $this->awsRequests['CreateMultipartUpload'][0]->getHeaderLine('x-amz-server-side-encryption'));
        $this->assertSame('alias/files', $this->awsRequests['CreateMultipartUpload'][0]->getHeaderLine('x-amz-server-side-encryption-aws-kms-key-id'));
        $this->assertFalse($this->awsRequests['UploadPart'][0]->hasHeader('x-amz-server-side-encryption'));

        // SSE-C: the key must accompany every part and the completion as well.
        $this->assertSame(self::BIG_BIN_URL, S3Storage::upload('big.bin', $file, true, ['SSECustomerAlgorithm' => 'AES256', 'SSECustomerKey' => $customerKey]));
        foreach (['CreateMultipartUpload', 'UploadPart', 'CompleteMultipartUpload'] as $command) {
            $request = $this->awsRequests[$command][1];
            $this->assertSame('AES256', $request->getHeaderLine('x-amz-server-side-encryption-customer-algorithm'), $command);
            $this->assertSame(base64_encode($customerKey), $request->getHeaderLine('x-amz-server-side-encryption-customer-key'), $command);
        }
    }

    public function testAMultipartUploadStillRefusesReservedOptionsAndAMissingExtension(): void
    {
        $this->assertTrue(S3Storage::setMultipartThreshold(self::FIVE_MIB));
        $this->installMockS3([]);
        $file = $this->bigTempFile(self::FIVE_MIB + 1);

        $this->assertFalse(S3Storage::upload('big.bin', $file, false, ['IfNoneMatch' => '*']));
        $this->assertStringStartsWith("[AWS S3] upload(): \$options may not contain 'IfNoneMatch'", (string) S3Storage::getLastError());
        $this->assertFalse(S3Storage::upload('big.bin', $file, true, ['Bucket' => 'other-bucket']));
        $this->assertStringStartsWith("[AWS S3] upload(): \$options may not contain 'Bucket'", (string) S3Storage::getLastError());
        $this->assertFalse(S3Storage::upload('big', $file));
        $this->assertSame("[AWS S3] upload(): The key 'big' in bucket '" . self::TEST_BUCKET . "' must end with an extension.", S3Storage::getLastError());
        $this->assertSame([], $this->awsCommands, 'refused before any request');
    }

    // =====================================================================
    // deleteAllVersions() (MockHandler)
    // =====================================================================

    /** The DeleteObjects entries of call $i. @return list<array{Key: string, VersionId: string}> */
    private function deletedVersions(int $i): array
    {
        return $this->awsParams['DeleteObjects'][$i]['Delete']['Objects'];
    }

    public function testDeleteAllVersionsRemovesEveryVersionAndDeleteMarkerOfTheExactKeyOnly(): void
    {
        $this->installMockS3([
            new Result([
                'Versions' => [
                    ['Key' => 'a.pdf', 'VersionId' => 'v3', 'IsLatest' => true],
                    ['Key' => 'a.pdf', 'VersionId' => 'v2'],
                    ['Key' => 'a.pdf.bak', 'VersionId' => 'b1'],
                    ['Key' => 'a.pdf/inner.txt', 'VersionId' => 'i1'],
                ],
                'DeleteMarkers' => [
                    ['Key' => 'a.pdf', 'VersionId' => 'd1'],
                    ['Key' => 'a.pdf.bak', 'VersionId' => 'd2'],
                ],
                'IsTruncated' => false,
            ]),
            new Result([]), // DeleteObjects
            new Result(['IsTruncated' => false]), // the confirmation listing
        ]);

        $this->assertTrue(S3Storage::deleteAllVersions('a.pdf'));

        $this->assertSame(['ListObjectVersions', 'DeleteObjects', 'ListObjectVersions'], $this->awsCommands);
        foreach ($this->awsParams['ListObjectVersions'] as $listing) {
            $this->assertSame(['Bucket' => self::TEST_BUCKET, 'Prefix' => 'a.pdf', 'MaxKeys' => 1000], array_intersect_key($listing, ['Bucket' => 1, 'Prefix' => 1, 'MaxKeys' => 1, 'KeyMarker' => 1, 'VersionIdMarker' => 1]));
        }
        $this->assertSame([
            ['Key' => 'a.pdf', 'VersionId' => 'v3'],
            ['Key' => 'a.pdf', 'VersionId' => 'v2'],
            ['Key' => 'a.pdf', 'VersionId' => 'd1'],
        ], $this->deletedVersions(0));
        $this->assertTrue($this->awsParams['DeleteObjects'][0]['Delete']['Quiet']);
        $this->assertNull(S3Storage::getLastError());
    }

    public function testDeleteAllVersionsFollowsThePagesWhileTheyAreStillOnTheKey(): void
    {
        $this->installMockS3([
            new Result([
                'Versions' => [['Key' => 'a.pdf', 'VersionId' => 'v4'], ['Key' => 'a.pdf', 'VersionId' => 'v3']],
                'IsTruncated' => true, 'NextKeyMarker' => 'a.pdf', 'NextVersionIdMarker' => 'v3',
            ]),
            new Result([]),
            new Result([
                'Versions' => [['Key' => 'a.pdf', 'VersionId' => 'v2'], ['Key' => 'a.pdf.x', 'VersionId' => 'x1']],
                'DeleteMarkers' => [['Key' => 'a.pdf', 'VersionId' => 'd1']],
                // Past the key: a.pdf has nothing left to list, whatever follows.
                'IsTruncated' => true, 'NextKeyMarker' => 'a.pdf.x', 'NextVersionIdMarker' => 'x1',
            ]),
            new Result([]),
            // The confirmation: from the start of the key, which has nothing left.
            new Result(['Versions' => [['Key' => 'a.pdf.x', 'VersionId' => 'x1']], 'IsTruncated' => true, 'NextKeyMarker' => 'a.pdf.x', 'NextVersionIdMarker' => 'x1']),
        ]);

        $this->assertTrue(S3Storage::deleteAllVersions('a.pdf'));

        $this->assertSame(['ListObjectVersions', 'DeleteObjects', 'ListObjectVersions', 'DeleteObjects', 'ListObjectVersions'], $this->awsCommands, 'no page past the key is asked for');
        $this->assertSame(['a.pdf', 'v3'], [$this->awsParams['ListObjectVersions'][1]['KeyMarker'], $this->awsParams['ListObjectVersions'][1]['VersionIdMarker']]);
        $this->assertArrayNotHasKey('KeyMarker', $this->awsParams['ListObjectVersions'][2], 'the confirmation starts over');
        $this->assertArrayNotHasKey('VersionIdMarker', $this->awsParams['ListObjectVersions'][2]);
        $this->assertSame([1000, 1000, 1000], array_column($this->awsParams['ListObjectVersions'], 'MaxKeys'));
        $this->assertSame([['Key' => 'a.pdf', 'VersionId' => 'v4'], ['Key' => 'a.pdf', 'VersionId' => 'v3']], $this->deletedVersions(0));
        $this->assertSame([['Key' => 'a.pdf', 'VersionId' => 'v2'], ['Key' => 'a.pdf', 'VersionId' => 'd1']], $this->deletedVersions(1));
    }

    public function testDeleteAllVersionsOfAKeyWithNoVersionDeletesNothingAndSucceeds(): void
    {
        $this->installMockS3([new Result(['Versions' => [['Key' => 'a.pdf.bak', 'VersionId' => 'b1']], 'IsTruncated' => false])]);

        $this->assertTrue(S3Storage::deleteAllVersions('a.pdf'));
        $this->assertSame(['ListObjectVersions'], $this->awsCommands);
    }

    public function testDeleteAllVersionsSendsAtMost1000VersionsPerRequest(): void
    {
        $versions = [];
        for ($i = 0; $i < 1001; $i++) {
            $versions[] = ['Key' => 'a.pdf', 'VersionId' => 'v' . $i];
        }
        $this->installMockS3([new Result(['Versions' => $versions, 'IsTruncated' => false]), new Result([]), new Result([]), new Result(['IsTruncated' => false])]);

        $this->assertTrue(S3Storage::deleteAllVersions('a.pdf'));
        $this->assertSame(['ListObjectVersions', 'DeleteObjects', 'DeleteObjects', 'ListObjectVersions'], $this->awsCommands);
        $this->assertCount(1000, $this->deletedVersions(0));
        $this->assertSame([['Key' => 'a.pdf', 'VersionId' => 'v1000']], $this->deletedVersions(1));
    }

    public function testDeleteAllVersionsReportsTheVersionsS3RefusedToDelete(): void
    {
        $this->installMockS3([
            new Result(['Versions' => [['Key' => 'a.pdf', 'VersionId' => 'v2'], ['Key' => 'a.pdf', 'VersionId' => 'v1']], 'IsTruncated' => false]),
            new Result(['Errors' => [['Key' => 'a.pdf', 'VersionId' => 'v1', 'Code' => 'AccessDenied', 'Message' => 'Object is WORM protected']]]),
        ]);

        $this->assertFalse(S3Storage::deleteAllVersions('a.pdf'));
        $this->assertSame(
            "[AWS S3] deleteAllVersions(): 1 version(s) of 'a.pdf' in bucket '" . self::TEST_BUCKET . "' could NOT be deleted (1 were); first failure: version 'v1' — AccessDenied: Object is WORM protected",
            S3Storage::getLastError()
        );
    }

    public function testDeleteAllVersionsNeverReturnsTrueOnAListingItCannotContinue(): void
    {
        $this->installMockS3([
            new Result(['Versions' => [['Key' => 'a.pdf', 'VersionId' => 'v2']], 'IsTruncated' => true]),
            new Result([]),
            new Result(['Versions' => [['Key' => 'a.pdf', 'VersionId' => 'v2']], 'IsTruncated' => true, 'NextKeyMarker' => 'a.pdf', 'NextVersionIdMarker' => 'v2']),
            new Result([]),
            new Result(['Versions' => [], 'IsTruncated' => true, 'NextKeyMarker' => 'a.pdf', 'NextVersionIdMarker' => 'v2']),
        ]);

        $this->assertFalse(S3Storage::deleteAllVersions('a.pdf'), 'truncated without a NextKeyMarker');
        $this->assertStringContainsString('truncated but carries no NextKeyMarker', (string) S3Storage::getLastError());

        $this->assertFalse(S3Storage::deleteAllVersions('a.pdf'), 'a marker that does not move would loop for ever');
        $this->assertStringContainsString('truncated but cannot be continued', (string) S3Storage::getLastError());
    }

    public function testDeleteAllVersionsRefusesAnEmptyKeyAndReportsFailures(): void
    {
        $this->installMockS3([self::awsFailure(501, 'NotImplemented')]);

        $this->assertFalse(S3Storage::deleteAllVersions(''));
        $this->assertSame([], $this->awsCommands, 'an empty prefix would list the whole bucket');

        $this->assertFalse(S3Storage::deleteAllVersions('a.pdf'));
        $this->assertSame("[AWS S3] deleteAllVersions(): Error deleting the versions of 'a.pdf' from bucket '" . self::TEST_BUCKET . "': NotImplemented", S3Storage::getLastError());

        S3Storage::setNoOperation(true);
        $this->assertTrue(S3Storage::deleteAllVersions('a.pdf'));
    }

    // =====================================================================
    // deleteAllVersions() confirms by listing the key again (MockHandler)
    // =====================================================================

    /** $count entries of $key with VersionIds "{$prefix}{$from}" onwards. @return list<array{Key: string, VersionId: string}> */
    private static function versionEntries(string $key, string $prefix, int $from, int $count): array
    {
        $entries = [];
        for ($i = $from; $i < $from + $count; $i++) {
            $entries[] = ['Key' => $key, 'VersionId' => $prefix . $i];
        }

        return $entries;
    }

    /** Every entry the DeleteObjects requests carried, in order. @return list<array{Key: string, VersionId: string}> */
    private function allDeletedVersions(): array
    {
        return array_merge([], ...array_map(static fn (array $p): array => $p['Delete']['Objects'], $this->awsParams['DeleteObjects'] ?? []));
    }

    /**
     * S3Mock 5.2.3, a key with 1050 versions and a delete marker: the first page holds MaxKeys + 1
     * versions (and the marker) with IsTruncated=false while 49 versions remain. That page is not
     * the last: the next listing finds the 49, and only a listing with nothing of the key ends it.
     */
    public function testDeleteAllVersionsDoesNotTrustAPageLongerThanTheMaxKeysAsked(): void
    {
        $this->installMockS3([
            new Result(['Versions' => self::versionEntries('a.pdf', 'v', 0, 1001), 'DeleteMarkers' => [['Key' => 'a.pdf', 'VersionId' => 'd0']], 'IsTruncated' => false]),
            new Result([]),
            new Result([]),
            new Result(['Versions' => self::versionEntries('a.pdf', 'v', 1001, 49), 'IsTruncated' => false]),
            new Result([]),
            new Result(['IsTruncated' => false]),
        ]);

        $this->assertTrue(S3Storage::deleteAllVersions('a.pdf'));
        $this->assertNull(S3Storage::getLastError());

        $this->assertSame(
            ['ListObjectVersions', 'DeleteObjects', 'DeleteObjects', 'ListObjectVersions', 'DeleteObjects', 'ListObjectVersions'],
            $this->awsCommands
        );
        foreach ($this->awsParams['ListObjectVersions'] as $listing) {
            $this->assertSame(1000, $listing['MaxKeys']);
            $this->assertArrayNotHasKey('KeyMarker', $listing, 'each listing starts from the key');
        }
        $this->assertSame([1000, 2, 49], array_map(static fn (array $p): int => count($p['Delete']['Objects']), $this->awsParams['DeleteObjects']));
        $this->assertSame(
            array_merge(self::versionEntries('a.pdf', 'v', 0, 1001), [['Key' => 'a.pdf', 'VersionId' => 'd0']], self::versionEntries('a.pdf', 'v', 1001, 49)),
            $this->allDeletedVersions(),
            'all 1050 versions and the delete marker, each once'
        );
    }

    /** @return array<string, array{0: \Closure(int): Result}> */
    public static function versionsThatKeepComingBackProvider(): array
    {
        return [
            // DeleteObjects answers success and removes nothing.
            'a delete that does nothing' => [static fn (int $listing): Result => new Result([
                'Versions' => [['Key' => 'a.pdf', 'VersionId' => 'v1']],
                'DeleteMarkers' => [['Key' => 'a.pdf', 'VersionId' => 'd1']],
                'IsTruncated' => false,
            ])],
            // Something keeps writing the key.
            'new versions keep coming' => [static fn (int $listing): Result => new Result([
                'Versions' => [['Key' => 'a.pdf', 'VersionId' => 'w' . $listing], ['Key' => 'a.pdf', 'VersionId' => 'x' . $listing]],
                'IsTruncated' => false,
            ])],
        ];
    }

    /** @param \Closure(int): Result $listing */
    #[\PHPUnit\Framework\Attributes\DataProvider('versionsThatKeepComingBackProvider')]
    public function testDeleteAllVersionsReturnsFalseWhenTheKeyIsStillListedAfterTheLastConfirmation(\Closure $listing): void
    {
        $responses = [];
        for ($i = 0; $i < 4; $i++) {
            $responses[] = $listing($i);
            $responses[] = new Result([]);
        }
        $this->installMockS3($responses);

        $this->assertFalse(S3Storage::deleteAllVersions('a.pdf'));
        $this->assertSame(
            "[AWS S3] deleteAllVersions(): Versions of 'a.pdf' in bucket '" . self::TEST_BUCKET . "' were still listed after 3 confirmation listings (2 in the last one, deleted again but not confirmed gone); stopped after deleting 8 version(s). Call it again to go on.",
            S3Storage::getLastError()
        );
        $this->assertSame(array_merge(...array_fill(0, 4, ['ListObjectVersions', 'DeleteObjects'])), $this->awsCommands, 'the deletion pass and 3 confirmations; no fifth listing');
    }

    /** The bound's other side: entries until the second confirmation, none in the third, is true. */
    public function testDeleteAllVersionsSucceedsWhenTheLastConfirmationFindsNothing(): void
    {
        $this->installMockS3([
            new Result(['Versions' => [['Key' => 'a.pdf', 'VersionId' => 'v1']], 'IsTruncated' => false]), new Result([]),
            new Result(['Versions' => [['Key' => 'a.pdf', 'VersionId' => 'v2']], 'IsTruncated' => false]), new Result([]),
            new Result(['Versions' => [['Key' => 'a.pdf', 'VersionId' => 'v3']], 'IsTruncated' => false]), new Result([]),
            new Result(['IsTruncated' => false]),
        ]);

        $this->assertTrue(S3Storage::deleteAllVersions('a.pdf'));
        $this->assertSame(['v1', 'v2', 'v3'], array_column($this->allDeletedVersions(), 'VersionId'));
        $this->assertCount(4, $this->awsParams['ListObjectVersions']);
    }

    /** A confirmation that lists only other keys under the prefix confirms, and none of them is deleted. */
    public function testDeleteAllVersionsConfirmationListingOnlyOtherKeysSucceedsAndDeletesNoneOfThem(): void
    {
        $others = [['Key' => 'a.pdf.bak', 'VersionId' => 'b1'], ['Key' => 'a.pdf/inner.txt', 'VersionId' => 'i1']];
        $this->installMockS3([
            new Result(['Versions' => array_merge([['Key' => 'a.pdf', 'VersionId' => 'v2'], ['Key' => 'a.pdf', 'VersionId' => 'v1']], $others), 'IsTruncated' => false]),
            new Result([]),
            new Result(['Versions' => $others, 'DeleteMarkers' => [['Key' => 'a.pdf.bak', 'VersionId' => 'd2']], 'IsTruncated' => false]),
        ]);

        $this->assertTrue(S3Storage::deleteAllVersions('a.pdf'));
        $this->assertSame(['ListObjectVersions', 'DeleteObjects', 'ListObjectVersions'], $this->awsCommands);
        $this->assertSame([['Key' => 'a.pdf', 'VersionId' => 'v2'], ['Key' => 'a.pdf', 'VersionId' => 'v1']], $this->allDeletedVersions());
    }

    /** A delete marker the confirmation finds (say, a delete() that ran meanwhile) is deleted too, then confirmed. */
    public function testDeleteAllVersionsDeletesTheDeleteMarkersAConfirmationFinds(): void
    {
        $this->installMockS3([
            new Result(['Versions' => [['Key' => 'a.pdf', 'VersionId' => 'v1']], 'IsTruncated' => false]),
            new Result([]),
            new Result(['DeleteMarkers' => [['Key' => 'a.pdf', 'VersionId' => 'm1', 'IsLatest' => true]], 'IsTruncated' => false]),
            new Result([]),
            new Result(['IsTruncated' => false]),
        ]);

        $this->assertTrue(S3Storage::deleteAllVersions('a.pdf'));
        $this->assertSame(['ListObjectVersions', 'DeleteObjects', 'ListObjectVersions', 'DeleteObjects', 'ListObjectVersions'], $this->awsCommands);
        $this->assertSame([['Key' => 'a.pdf', 'VersionId' => 'm1']], $this->deletedVersions(1));
    }

    /**
     * A listing counts what ALL its pages found: the second page holds nothing of the key, but the
     * first one did, so a confirmation listing follows.
     */
    public function testDeleteAllVersionsConfirmsOnlyAfterAWholeListingFoundNothing(): void
    {
        $this->installMockS3([
            new Result(['Versions' => [['Key' => 'a.pdf', 'VersionId' => 'v2'], ['Key' => 'a.pdf', 'VersionId' => 'v1']], 'IsTruncated' => true, 'NextKeyMarker' => 'a.pdf', 'NextVersionIdMarker' => 'v1']),
            new Result([]),
            new Result(['Versions' => [['Key' => 'a.pdf.x', 'VersionId' => 'x1']], 'IsTruncated' => false]),
            new Result(['Versions' => [['Key' => 'a.pdf.x', 'VersionId' => 'x1']], 'IsTruncated' => false]),
        ]);

        $this->assertTrue(S3Storage::deleteAllVersions('a.pdf'));
        $this->assertSame(['ListObjectVersions', 'DeleteObjects', 'ListObjectVersions', 'ListObjectVersions'], $this->awsCommands);
        $this->assertArrayNotHasKey('KeyMarker', $this->awsParams['ListObjectVersions'][2], 'the confirmation starts over');
        $this->assertSame([['Key' => 'a.pdf', 'VersionId' => 'v2'], ['Key' => 'a.pdf', 'VersionId' => 'v1']], $this->allDeletedVersions());
    }

    /** @return array<string, array{0: int, 1: int, 2: bool}> */
    public static function pageLengthProvider(): array
    {
        return [
            'exactly the 1000 asked'           => [1000, 0, true],
            'one more than asked'              => [1001, 0, false],
            'versions and delete markers, 1001' => [600, 401, false],
        ];
    }

    /**
     * Nothing of the key on a page that holds every entry asked for is a confirmation; on a page
     * holding more (versions and delete markers of any key count) it is not, however often it
     * comes back. Nothing of the other keys is deleted.
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('pageLengthProvider')]
    public function testDeleteAllVersionsNeverConfirmsOnAPageLongerThanTheMaxKeysAsked(int $versions, int $deleteMarkers, bool $confirmed): void
    {
        $page = static fn (): Result => new Result([
            'Versions' => self::versionEntries('a.pdf.bak', 'b', 0, $versions),
            'DeleteMarkers' => self::versionEntries('a.pdf.bak', 'm', 0, $deleteMarkers),
            'IsTruncated' => false,
        ]);
        $this->installMockS3([$page(), $page(), $page(), $page()]);

        $this->assertSame($confirmed, S3Storage::deleteAllVersions('a.pdf'));
        $this->assertArrayNotHasKey('DeleteObjects', $this->awsParams);
        if ($confirmed) {
            $this->assertSame(['ListObjectVersions'], $this->awsCommands);
        } else {
            $this->assertSame(array_fill(0, 4, 'ListObjectVersions'), $this->awsCommands);
            $this->assertSame(
                "[AWS S3] deleteAllVersions(): The version listing of 'a.pdf' in bucket '" . self::TEST_BUCKET . "' returned a page of 1001 entries, more than the 1000 asked (MaxKeys), so it cannot confirm that no version is left; stopped after deleting 0 version(s).",
                S3Storage::getLastError()
            );
        }
    }

    /** An entry of the key without a VersionId cannot be deleted, so it is never taken as gone. */
    public function testDeleteAllVersionsNeverTakesAnEntryWithoutAVersionIdAsGone(): void
    {
        $this->installMockS3([
            new Result(['Versions' => [['Key' => 'a.pdf', 'VersionId' => 'v1'], ['Key' => 'a.pdf'], ['Key' => 'a.pdf.bak']], 'IsTruncated' => false]),
            new Result([]),
        ]);

        $this->assertFalse(S3Storage::deleteAllVersions('a.pdf'));
        $this->assertSame(
            "[AWS S3] deleteAllVersions(): The version listing of 'a.pdf' in bucket '" . self::TEST_BUCKET . "' returned an entry of it without a VersionId, which cannot be deleted by version; stopped after deleting 1 version(s).",
            S3Storage::getLastError()
        );
        $this->assertSame(['ListObjectVersions', 'DeleteObjects'], $this->awsCommands);
        $this->assertSame([['Key' => 'a.pdf', 'VersionId' => 'v1']], $this->allDeletedVersions());
    }

    /**
     * setMaxListPages() caps each listing, and each listing has markers of its own: with a cap of 2,
     * the deletion pass follows 2 pages, and so does the confirmation — after the same marker 'v1'
     * (a delete that did nothing), which is not a loop in a new listing.
     */
    public function testThePageCapAppliesToEachListingOfDeleteAllVersions(): void
    {
        $this->assertTrue(S3Storage::setMaxListPages(2));
        $truncatedAtV1 = static fn (): Result => new Result(['Versions' => [['Key' => 'a.pdf', 'VersionId' => 'v1']], 'IsTruncated' => true, 'NextKeyMarker' => 'a.pdf', 'NextVersionIdMarker' => 'v1']);
        $this->installMockS3([
            $truncatedAtV1(), new Result([]), new Result(['IsTruncated' => false]), // page A, its deletion, page B
            $truncatedAtV1(), new Result([]), new Result(['IsTruncated' => false]), // page C, its deletion, page D
            new Result(['IsTruncated' => false]),                                   // page E
        ]);

        $this->assertTrue(S3Storage::deleteAllVersions('a.pdf'), (string) S3Storage::getLastError());
        $this->assertSame(
            ['ListObjectVersions', 'DeleteObjects', 'ListObjectVersions', 'ListObjectVersions', 'DeleteObjects', 'ListObjectVersions', 'ListObjectVersions'],
            $this->awsCommands
        );
        $this->assertSame([null, 'v1', null, 'v1', null], array_map(static fn (array $p): ?string => $p['VersionIdMarker'] ?? null, $this->awsParams['ListObjectVersions']));
    }

    /** @return array<string, array{0: array<string, mixed>, 1: string}> */
    public static function entryOutsideThePrefixProvider(): array
    {
        return [
            'another key'          => [['Key' => 'b.txt', 'VersionId' => 'b1'], "('b.txt')"],
            'a key before it'      => [['Key' => 'a.pd', 'VersionId' => 'p1'], "('a.pd')"],
            'no Key'               => [['VersionId' => 'n1'], '(no Key)'],
            'a Key escaped'        => [['Key' => "z\x1b[2J.txt", 'VersionId' => 'z1'], "('z\\033[2J.txt')"],
        ];
    }

    /**
     * A server that ignores Prefix (or leaves out <Key>): skipping its entries as "another key"
     * would let the next listing — nothing but such entries — confirm while versions of the key
     * may remain. False at the first such entry; the key's own versions on that page are still
     * deleted, the others never.
     *
     * @param array<string, mixed> $outside
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('entryOutsideThePrefixProvider')]
    public function testDeleteAllVersionsFailsOnAnEntryOutsideTheKeysPrefix(array $outside, string $shown): void
    {
        $this->installMockS3([
            new Result(['Versions' => [['Key' => 'a.pdf', 'VersionId' => 'v1'], ['Key' => 'a.pdf.bak', 'VersionId' => 'k1']], 'DeleteMarkers' => [$outside], 'IsTruncated' => false]),
            new Result([]),
            // What a confirmation would get from this server: it would "confirm" if trusted.
            new Result(['DeleteMarkers' => [$outside], 'IsTruncated' => false]),
        ]);

        $this->assertFalse(S3Storage::deleteAllVersions('a.pdf'));
        $this->assertSame(
            "[AWS S3] deleteAllVersions(): The version listing of 'a.pdf' in bucket '" . self::TEST_BUCKET . "' returned an entry outside the key's prefix {$shown}, so it cannot show every version of it; stopped after deleting 1 version(s).",
            S3Storage::getLastError()
        );
        $this->assertSame(['ListObjectVersions', 'DeleteObjects'], $this->awsCommands, 'no confirmation of a listing that cannot be trusted');
        $this->assertSame([['Key' => 'a.pdf', 'VersionId' => 'v1']], $this->allDeletedVersions());
    }

    /** A truncated page whose NextKeyMarker left the prefix would end the listing on a page that proves nothing. */
    public function testDeleteAllVersionsFailsOnANextKeyMarkerOutsideTheKeysPrefix(): void
    {
        $this->installMockS3([
            new Result(['Versions' => [['Key' => 'a.pdf', 'VersionId' => 'v1']], 'IsTruncated' => true, 'NextKeyMarker' => 'b.txt', 'NextVersionIdMarker' => 'b1']),
            new Result([]),
            // What a confirmation would get from this server: it would "confirm" if trusted.
            new Result(['Versions' => [['Key' => 'b.txt', 'VersionId' => 'b1']], 'IsTruncated' => true, 'NextKeyMarker' => 'c.txt', 'NextVersionIdMarker' => 'c1']),
        ]);

        $this->assertFalse(S3Storage::deleteAllVersions('a.pdf'));
        $this->assertSame(
            "[AWS S3] deleteAllVersions(): The version listing of 'a.pdf' in bucket '" . self::TEST_BUCKET . "' is truncated with a NextKeyMarker outside the key's prefix ('b.txt'); stopped after deleting 1 version(s).",
            S3Storage::getLastError()
        );
        $this->assertSame(['ListObjectVersions', 'DeleteObjects'], $this->awsCommands);
    }

    /** A listing that stops early still says which versions S3 had refused to delete in it. */
    public function testDeleteAllVersionsStoppedEarlyStillReportsTheRefusals(): void
    {
        $refusal = new Result(['Errors' => [['Key' => 'a.pdf', 'VersionId' => 'v1', 'Code' => 'AccessDenied', 'Message' => "Object is\r\nWORM protected"]]]);
        $page = new Result(['Versions' => [['Key' => 'a.pdf', 'VersionId' => 'v2'], ['Key' => 'a.pdf', 'VersionId' => 'v1']], 'IsTruncated' => true, 'NextKeyMarker' => 'a.pdf', 'NextVersionIdMarker' => 'v1']);
        $this->installMockS3([
            $page, $refusal, new Result(['Versions' => [['Key' => 'a.pdf', 'VersionId' => 'v0']], 'IsTruncated' => true]), new Result([]),
        ]);

        $this->assertFalse(S3Storage::deleteAllVersions('a.pdf'));
        $this->assertSame(
            "[AWS S3] deleteAllVersions(): The version listing of 'a.pdf' in bucket '" . self::TEST_BUCKET . "' is truncated but carries no NextKeyMarker; stopped after deleting 2 version(s); 1 version(s) could NOT be deleted (first failure: version 'v1' — AccessDenied: Object is WORM protected).",
            S3Storage::getLastError()
        );

        $this->assertTrue(S3Storage::setMaxListPages(1));
        $this->installMockS3([$page, $refusal]);
        $this->assertFalse(S3Storage::deleteAllVersions('a.pdf'));
        $this->assertStringEndsWith(
            "the cap of setMaxListPages(); stopped. 1 version(s) were deleted; 1 version(s) could NOT be deleted (first failure: version 'v1' — AccessDenied: Object is WORM protected).",
            (string) S3Storage::getLastError()
        );
    }

    // =====================================================================
    // download()'s byte limit with a handler that bypasses the sink (MockHandler). The HTTP-level
    // behaviour (Content-Length, a body cut short) is in S3StorageConnectionTest.
    // =====================================================================

    public function testANegativeByteLimitIsRefusedBeforeAnyRequest(): void
    {
        $this->installMockS3([]);

        $this->assertFalse(S3Storage::download('a/b.txt', 'TEXT', '', -1));
        $this->assertSame('[AWS S3] download(): The byte limit must be 0 or more (null for none), got -1.', S3Storage::getLastError());
        $this->assertSame([], $this->awsCommands);
    }

    public function testTheLimitHoldsEvenWhenTheHandlerIgnoresTheSink(): void
    {
        $body = static fn (): Result => new Result(['Body' => \GuzzleHttp\Psr7\Utils::streamFor('0123456789'), 'ContentType' => 'text/plain']);
        $this->installMockS3([$body(), $body(), $body(), $body(), $body()]);

        $this->assertSame('0123456789', S3Storage::download('a/b.txt', 'TEXT', '', 10));
        $this->assertFalse(S3Storage::download('a/b.txt', 'TEXT', '', 9));
        $this->assertStringContainsString('larger than the limit of 9 bytes', (string) S3Storage::getLastError());
        $this->assertFalse(S3Storage::download('a/b.txt', 'STREAM', '', 9));

        $destination = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 's3storage_test_' . bin2hex(random_bytes(8)) . '.txt';
        $this->tempFiles[] = $destination;
        file_put_contents($destination, 'old');
        $this->assertFalse(S3Storage::download('a/b.txt', 'SAVE:[' . $destination . ']', '', 9));
        $this->assertSame('old', file_get_contents($destination));
        $this->assertSame([], glob($destination . '.*.part') ?: [], 'no temporary file is left');

        $this->assertTrue(S3Storage::download('a/b.txt', 'SAVE:[' . $destination . ']', '', 10));
        $this->assertSame('0123456789', file_get_contents($destination));
    }

    public function testAByteLimitChangesNothingInNoOpMode(): void
    {
        S3Storage::setNoOperation(true);

        $this->assertSame('', S3Storage::download('a/b.txt', 'TEXT', '', 0));
        $this->assertTrue(S3Storage::download('a/b.txt', 'SAVE:/tmp/b.txt', '', 0));
    }

    // =====================================================================
    // getLastError() of a failure with no service answer
    // =====================================================================

    /**
     * A refused connection, a pinned host without a pin, an unfollowed redirect: the SDK has no
     * service message for them (getAwsErrorMessage() is null), and the detail used to be EMPTY.
     */
    public function testAFailureWithoutAServiceMessageStillSaysWhatHappened(): void
    {
        $this->installMockS3([
            static fn ($cmd, $req) => new S3Exception(
                'Error executing "HeadObject"; AWS HTTP error: cURL error 7',
                $cmd,
                ['connection_error' => true],
                new \RuntimeException("cURL error 7: Failed to connect to\n127.0.0.1 port 9")
            ),
        ]);

        $this->assertFalse(S3Storage::find('a/b.txt'));
        $this->assertSame(
            "[AWS S3] find(): Error fetching object 'a/b.txt' from bucket '" . self::TEST_BUCKET . "': cURL error 7: Failed to connect to 127.0.0.1 port 9",
            S3Storage::getLastError()
        );
    }

    /** Control bytes of a service's message are escaped: getLastError() is one clean log line. */
    public function testControlBytesOfAServiceMessageAreEscaped(): void
    {
        $this->installMockS3([
            static fn ($cmd, $req) => new S3Exception("Access \x1b[31mDenied\x00\r\nX-Injected: 1", $cmd),
            new Result(['Contents' => [['Key' => 'p/a.txt']], 'IsTruncated' => false]),
            new Result(['Errors' => [['Key' => "p/a\x1b.txt", 'Code' => "Access\x07Denied", 'Message' => "No\r\nX-Injected: 1"]]]),
            new Result(['Versions' => [['Key' => 'a.pdf', 'VersionId' => 'v1']], 'IsTruncated' => false]),
            new Result(['Errors' => [['Key' => 'a.pdf', 'VersionId' => "v1\x1b[0m", 'Code' => "Access\x07Denied", 'Message' => "No\r\nX-Injected: 1"]]]),
        ]);

        $this->assertFalse(S3Storage::find('a/b.txt'));
        $this->assertStringEndsWith(': Access \033[31mDenied\000 X-Injected: 1', (string) S3Storage::getLastError());

        $this->assertFalse(S3Storage::delete('p/', true));
        $this->assertStringEndsWith("first failure: 'p/a\\033.txt' — Access\\aDenied: No\\r\\nX-Injected: 1", (string) S3Storage::getLastError());

        // deleteAllVersions()' failure fields go through oneLine(): the line break becomes a space.
        $this->assertFalse(S3Storage::deleteAllVersions('a.pdf'));
        $this->assertStringEndsWith("first failure: version 'v1\\033[0m' — Access\\aDenied: No X-Injected: 1", (string) S3Storage::getLastError());
    }

    /**
     * A service's text is cut to its first 512 bytes, on a UTF-8 character boundary, and marked
     * "…" — then escaped as before: a hostile or broken server cannot make getLastError() huge.
     */
    public function testAnOverLongServiceMessageIsCappedAndStillEscaped(): void
    {
        // 5 bytes of control sequence, then 600 two-byte characters: byte 512 falls inside one.
        $long = "\x1b[31m" . str_repeat('é', 600);
        $capped = '\033[31m' . str_repeat('é', 253) . '…';
        $this->installMockS3([
            static fn ($cmd, $req) => new S3Exception($long, $cmd),
            new Result(['Versions' => [['Key' => 'a.pdf', 'VersionId' => 'v1']], 'IsTruncated' => false]),
            new Result(['Errors' => [['Key' => 'a.pdf', 'VersionId' => str_repeat('v', 600), 'Code' => 'AccessDenied', 'Message' => $long]]]),
        ]);

        $this->assertFalse(S3Storage::find('a/b.txt'));
        $this->assertSame("[AWS S3] find(): Error fetching object 'a/b.txt' from bucket '" . self::TEST_BUCKET . "': " . $capped, S3Storage::getLastError());
        $this->assertTrue(mb_check_encoding((string) S3Storage::getLastError(), 'UTF-8'), 'never cut inside a character');

        $this->assertFalse(S3Storage::deleteAllVersions('a.pdf'));
        $this->assertStringEndsWith("first failure: version '" . str_repeat('v', 512) . "…' — AccessDenied: " . $capped, (string) S3Storage::getLastError());
        $this->assertTrue(mb_check_encoding((string) S3Storage::getLastError(), 'UTF-8'));

        // At the limit nothing is cut.
        $this->assertSame(str_repeat('x', 512), (new \ReflectionMethod(S3Storage::class, 'oneLine'))->invoke(null, str_repeat('x', 512)));
        $this->assertSame(str_repeat('x', 512) . '…', (new \ReflectionMethod(S3Storage::class, 'oneLine'))->invoke(null, str_repeat('x', 513)));
    }

    // =====================================================================
    // S3 Express One Zone is refused: the SDK would fetch its session credentials through a client
    // of its own, outside every setting of this class (pin, timeouts, credentials).
    // =====================================================================

    /** @return array<string, array{0: string}> */
    public static function unsupportedBucketProvider(): array
    {
        return [
            'S3 Express directory bucket'       => ['data--usw2-az1--x-s3', "ends in '--x-s3', which names an S3 Express One Zone directory bucket; directory buckets are not supported."],
            'S3 Express access point'           => ['data--usw2-az1--xa-s3', "ends in '--xa-s3', which names an access point of an S3 Express One Zone directory bucket; directory buckets are not supported."],
            'upper case, normalised'            => ['DATA--USE1-AZ4--X-S3', "ends in '--x-s3', which names an S3 Express One Zone directory bucket; directory buckets are not supported."],
            'S3 on Outposts access point alias' => ['myap-o0123456789abcde--op-s3', "ends in '--op-s3', which names an S3 on Outposts access point alias, which the SDK sends to an Outposts host of its own; Outposts are not supported."],
        ];
    }

    /**
     * Every method refuses the name before any request. installMockS3()'s recording sentinel makes
     * "no request" checkable, and each refusal is asserted by its message: a plain false could also
     * come from a request that failed.
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('unsupportedBucketProvider')]
    public function testAnUnsupportedBucketNameIsRefusedEverywhereBeforeAnyRequest(string $bucket, string $why): void
    {
        $this->assertFalse(S3Storage::setBucket($bucket));
        $this->assertStringEndsWith($why, (string) S3Storage::getLastError());
        $this->assertNull(S3Storage::getBucket());

        $this->installMockS3([]);
        $file = $this->tempFile();
        $calls = [
            'upload'              => static fn () => S3Storage::upload('a/b.txt', $file, true, [], $bucket),
            'download'            => static fn () => S3Storage::download('a/b.txt', 'TEXT', $bucket),
            'presignedGetUrl'     => static fn () => S3Storage::presignedGetUrl('a/b.txt', 60, [], $bucket),
            'presignedPutRequest' => static fn () => S3Storage::presignedPutRequest('a/b.txt', 60, null, [], [], $bucket),
            'list'                => static fn () => S3Storage::list('', false, $bucket),
            'copy'                => static fn () => S3Storage::copy('a/b.txt', 'a/c.txt', false, true, [], self::TEST_BUCKET, $bucket),
            'deleteAllVersions'   => static fn () => S3Storage::deleteAllVersions('a/b.txt', $bucket),
        ];
        foreach ($calls as $method => $call) {
            $this->assertFalse($call(), $method);
            $this->assertStringStartsWith("[AWS S3] {$method}(): The bucket name", (string) S3Storage::getLastError(), $method);
            $this->assertStringEndsWith($why, (string) S3Storage::getLastError(), $method);
        }
        $this->assertSame([], $this->awsCommands, 'refused before any request');
    }

    /** The recording sentinel itself: a request beyond the queue is recorded, so "no request" can fail. */
    public function testARequestBeyondTheQueuedResponsesIsRecorded(): void
    {
        $this->installMockS3([]);

        $this->assertFalse(S3Storage::find('a/b.txt'));
        $this->assertSame(['HeadObject'], $this->awsCommands);
        $this->assertStringContainsString('Unexpected request: the test queued no response for HeadObject.', (string) S3Storage::getLastError());
    }

    public function testTheClientIsBuiltWithS3ExpressSessionAuthOff(): void
    {
        $client = $this->buildClientWith(static fn () => null);

        $this->assertTrue($client->getConfig('disable_express_session_auth'));
        $this->assertFalse($client->getConfig('s3_express_identity_provider'), 'no provider: no second client is ever built');
    }

    // =====================================================================
    // setTimeouts() / setMaxListPages()
    // =====================================================================

    public function testTimeoutsAreOptInValidatedAndClearedByReset(): void
    {
        $this->assertSame(['connect' => null, 'total' => null, 'lowSpeed' => null], S3Storage::getTimeouts());

        $this->assertTrue(S3Storage::setTimeouts(5, 120, ['seconds' => 30, 'bytes' => 1024]));
        $this->assertSame(['connect' => 5, 'total' => 120, 'lowSpeed' => ['bytes' => 1024, 'seconds' => 30]], S3Storage::getTimeouts());

        foreach ([[0, null, null], [301, null, null], [null, 0, null], [null, 86401, null],
                  [null, null, []], [null, null, ['bytes' => 1024]], [null, null, ['bytes' => 0, 'seconds' => 30]],
                  [null, null, ['bytes' => 1024, 'seconds' => 3601]], [null, null, ['bytes' => '1024', 'seconds' => 30]],
                  [null, null, ['bytes' => 1024, 'seconds' => 30, 'extra' => 1]]] as [$connect, $total, $lowSpeed]) {
            $this->assertFalse(S3Storage::setTimeouts($connect, $total, $lowSpeed), var_export([$connect, $total, $lowSpeed], true));
            $this->assertStringStartsWith('[AWS S3] setTimeouts(): ', (string) S3Storage::getLastError());
        }
        $this->assertSame(['connect' => 5, 'total' => 120, 'lowSpeed' => ['bytes' => 1024, 'seconds' => 30]], S3Storage::getTimeouts(), 'a refused call keeps the bounds');

        self::buildClientOffline();
        $this->assertTrue(S3Storage::setTimeouts(null, null));
        $this->assertNull(self::peekClient(), 'the options are baked into the client');

        $this->assertTrue(S3Storage::setTimeouts(1, 2));
        S3Storage::reset();
        $this->assertSame(['connect' => null, 'total' => null, 'lowSpeed' => null], S3Storage::getTimeouts());
    }

    public function testTheTimeoutsReachEveryRequestOfTheClassClient(): void
    {
        $this->isolateAwsConfiguration();
        $this->assertTrue(S3Storage::setTimeouts(5, 120, ['bytes' => 1024, 'seconds' => 30]));
        $this->installMockOnTheClassClient([new Result(['ContentLength' => 1])]);

        $this->assertIsArray(S3Storage::find('a/b.txt'));

        $http = $this->awsParams['HeadObject'][0]['@http'];
        $this->assertSame(5, $http['connect_timeout']);
        $this->assertSame(120, $http['timeout']);
        $this->assertSame(30, $http['read_timeout'], 'a read of the PHP-stream handler waits at most the smaller bound');
        $this->assertSame([CURLOPT_LOW_SPEED_LIMIT => 1024, CURLOPT_LOW_SPEED_TIME => 30], $http['curl']);
    }

    public function testWithoutTimeoutsTheRequestsCarryNone(): void
    {
        $this->isolateAwsConfiguration();
        $this->installMockOnTheClassClient([new Result(['ContentLength' => 1])]);

        $this->assertIsArray(S3Storage::find('a/b.txt'));

        $http = $this->awsParams['HeadObject'][0]['@http'] ?? [];
        foreach (['connect_timeout', 'timeout', 'read_timeout', 'curl'] as $option) {
            $this->assertArrayNotHasKey($option, $http, 'unchanged default: ' . $option);
        }
    }

    public function testTheListPageCapIsValidatedAndClearedByReset(): void
    {
        $this->assertSame(100000, S3Storage::getMaxListPages());
        $this->assertFalse(S3Storage::setMaxListPages(0));
        $this->assertStringContainsString('must be 1 or more', (string) S3Storage::getLastError());
        $this->assertTrue(S3Storage::setMaxListPages(3));
        $this->assertSame(3, S3Storage::getMaxListPages());
        S3Storage::reset();
        $this->assertSame(100000, S3Storage::getMaxListPages());
    }

    public function testAListingStopsAtThePageCap(): void
    {
        $this->assertTrue(S3Storage::setMaxListPages(2));
        $this->installMockS3([self::listPage(['p/1'], 't1'), self::listPage(['p/2'], 't2'), self::listPage(['p/3'], null)]);

        $this->assertFalse(S3Storage::list('p/'));
        $this->assertSame("[AWS S3] list(): The listing of bucket '" . self::TEST_BUCKET . "', prefix 'p/' is still truncated after 2 pages, the cap of setMaxListPages(); stopped. Refusing to return a partial list as complete.", S3Storage::getLastError());
        $this->assertCount(2, $this->awsCommands);
    }

    public function testAListingThatComesBackToAMarkerIsRefused(): void
    {
        $this->installMockS3([self::listPage(['p/1'], 'A'), self::listPage(['p/2'], 'B'), self::listPage(['p/3'], 'A')]);

        $this->assertFalse(S3Storage::list('p/'));
        $this->assertStringContainsString('came back to a marker it had already followed; refusing to loop', (string) S3Storage::getLastError());
        $this->assertCount(3, $this->awsCommands);
    }

    /** @return array<string, array{0: list<string>, 1: list<string>}> */
    public static function nonAscendingListingProvider(): array
    {
        // [first page, second page, DeleteObjects requests: the first page's, when it is sound]
        return [
            'the same keys again'      => [['p/1', 'p/2'], ['p/1', 'p/2'], 1],
            'a key before the last'    => [['p/1', 'p/5'], ['p/3'], 1],
            'unsorted within a page'   => [['p/2', 'p/1'], ['p/3'], 0],
            'a key outside the prefix' => [['p/1'], ['q/2'], 1],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('nonAscendingListingProvider')]
    public function testAListingThatDoesNotMoveForwardIsRefusedAndNothingOfThatPageDeleted(array $first, array $second, int $deletes): void
    {
        $this->installMockS3([self::listPage($first, 't1'), self::listPage($second, null)]);

        $this->assertFalse(S3Storage::list('p/'));
        $this->assertStringContainsString('returned a key outside the prefix or not after the previous one', (string) S3Storage::getLastError());

        $this->awsCommands = [];
        $this->awsParams = [];
        $this->installMockS3([self::listPage($first, 't1'), new Result([]), self::listPage($second, null)]);
        $this->assertFalse(S3Storage::delete('p/', true));
        $this->assertStringContainsString('returned a key outside the prefix or not after the previous one', (string) S3Storage::getLastError());
        $deleted = array_merge(...array_map(static fn (array $p): array => array_column($p['Delete']['Objects'], 'Key'), $this->awsParams['DeleteObjects'] ?? []));
        $this->assertNotContains('q/2', $deleted, 'a key outside the prefix is never deleted');
        $this->assertCount($deletes, $this->awsParams['DeleteObjects'] ?? [], 'only a sound page is deleted; the bad one never');
        $this->assertSame($deletes === 1 ? $first : [], $deleted);
    }

    public function testDeleteRecursiveStopsAtThePageCapAndSaysWhatWasDeleted(): void
    {
        $this->assertTrue(S3Storage::setMaxListPages(1));
        $this->installMockS3([self::listPage(['p/1'], 't1'), new Result([])]);

        $this->assertFalse(S3Storage::delete('p/', true));
        $this->assertStringEndsWith('the cap of setMaxListPages(); stopped. 1 object(s) were deleted.', (string) S3Storage::getLastError());
    }

    public function testDeleteAllVersionsStopsOnAMarkerSeenBeforeAndAtThePageCap(): void
    {
        $page = static fn (string $version, string $next): Result => new Result([
            'Versions' => [['Key' => 'a.pdf', 'VersionId' => $version]],
            'IsTruncated' => true, 'NextKeyMarker' => 'a.pdf', 'NextVersionIdMarker' => $next,
        ]);
        $this->installMockS3([
            $page('v1', 'A'), new Result([]), $page('v2', 'B'), new Result([]), $page('v3', 'A'), new Result([]),
            $page('v1', 'A'), new Result([]), $page('v2', 'B'), new Result([]),
        ]);

        $this->assertFalse(S3Storage::deleteAllVersions('a.pdf'));
        $this->assertStringContainsString('came back to a marker it had already followed; refusing to loop. 3 version(s) were deleted.', (string) S3Storage::getLastError());

        $this->assertTrue(S3Storage::setMaxListPages(2));
        $this->assertFalse(S3Storage::deleteAllVersions('a.pdf'));
        $this->assertStringContainsString('is still truncated after 2 pages, the cap of setMaxListPages(); stopped. 2 version(s) were deleted.', (string) S3Storage::getLastError());
    }

    /** @return array<string, array{0: mixed}> */
    public static function badPartMarkerProvider(): array
    {
        return [
            'the last part number' => [10000],
            'beyond it'            => [99999999],
            'not a number'         => ['abc'],
            'zero'                 => [0],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('badPartMarkerProvider')]
    public function testAPartListingCannotGoOnPastTheLastPartNumber(mixed $marker): void
    {
        $this->installMockS3([new Result(['Parts' => [['PartNumber' => 1, 'ETag' => '"e1"', 'Size' => 5]], 'IsTruncated' => true, 'NextPartNumberMarker' => $marker])]);

        $this->assertFalse(S3Storage::listUploadedParts('videos/v.mp4', 'UPLOAD-1'));
        $this->assertStringContainsString('is truncated but cannot be continued', (string) S3Storage::getLastError());
        $this->assertCount(1, $this->awsCommands);
    }
}
