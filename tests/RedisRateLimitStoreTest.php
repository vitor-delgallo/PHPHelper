<?php

namespace VD\PHPHelper\Tests;

use InvalidArgumentException;
use PHPUnit\Framework\TestCase;
use VD\PHPHelper\RateLimiter;
use VD\PHPHelper\RedisRateLimitStore;

/**
 * A minimal RESP2 client over a socket, so the integration tests can run the store's Lua scripts
 * against a real Redis where phpredis is not installed. Test-only: no TLS, no pipelining.
 */
final class RespTestConnection
{
    /** @var resource */
    private $socket;

    public function __construct(string $host, int $port, ?string $password, int $database)
    {
        $socket = @stream_socket_client("tcp://{$host}:{$port}", $errno, $errstr, 2.0);
        if (!is_resource($socket)) {
            throw new \RuntimeException("Cannot connect to Redis at {$host}:{$port}: {$errstr}");
        }
        stream_set_timeout($socket, 2);
        $this->socket = $socket;

        if ($password !== null && $password !== '') {
            $this->command('AUTH', $password);
        }
        if ($database !== 0) {
            $this->command('SELECT', (string) $database);
        }
    }

    public function command(string ...$args): mixed
    {
        $out = '*' . count($args) . "\r\n";
        foreach ($args as $arg) {
            $out .= '$' . strlen($arg) . "\r\n" . $arg . "\r\n";
        }
        fwrite($this->socket, $out);

        return $this->reply();
    }

    private function reply(): mixed
    {
        $line = fgets($this->socket);
        if ($line === false) {
            throw new \RuntimeException('Redis closed the connection.');
        }
        $payload = substr($line, 1, -2);

        switch ($line[0]) {
            case '+':
                return $payload;
            case '-':
                throw new \RuntimeException($payload);
            case ':':
                return (int) $payload;
            case '$':
                $length = (int) $payload;
                if ($length < 0) {
                    return null;
                }
                $data = '';
                while (strlen($data) < $length + 2) {
                    $chunk = fread($this->socket, $length + 2 - strlen($data));
                    if ($chunk === false || $chunk === '') {
                        throw new \RuntimeException('Redis closed the connection mid-reply.');
                    }
                    $data .= $chunk;
                }

                return substr($data, 0, $length);
            case '*':
                $count = (int) $payload;
                if ($count < 0) {
                    return null;
                }
                $items = [];
                for ($i = 0; $i < $count; $i++) {
                    $items[] = $this->reply();
                }

                return $items;
        }

        throw new \RuntimeException('Unreadable Redis reply.');
    }
}

/**
 * RedisRateLimitStore: the adapter logic with fake connections (always run), and the Lua scripts
 * against a real Redis (only when REDIS_URL is set, e.g. "redis://127.0.0.1:6379/15"; through
 * phpredis when ext-redis is loaded, otherwise through a minimal RESP client).
 */
final class RedisRateLimitStoreTest extends TestCase
{
    /** @var list<array{script: string, keys: list<string>, args: list<string>}> */
    private array $calls = [];

    /** @var (\Closure(string ...): mixed)|null Raw commands on the live Redis, for setup and assertions. */
    private ?\Closure $raw = null;
    private string $livePrefix = '';

    protected function tearDown(): void
    {
        if ($this->raw !== null && $this->livePrefix !== '') {
            $keys = ($this->raw)('KEYS', $this->livePrefix . '*');
            foreach (is_array($keys) ? $keys : [] as $key) {
                ($this->raw)('DEL', (string) $key);
            }
        }
        $this->raw = null;
    }

    /** A store whose eval records each call and answers with the next of $replies. */
    private function fakeStore(array $replies, ?callable $onError = null, string $prefix = 'rl:'): RedisRateLimitStore
    {
        return new RedisRateLimitStore(function (string $script, array $keys, array $args) use (&$replies): mixed {
            $this->calls[] = ['script' => $script, 'keys' => $keys, 'args' => $args];
            $reply = array_shift($replies);
            if ($reply instanceof \Throwable) {
                throw $reply;
            }

            return $reply;
        }, $prefix, $onError);
    }

    // ---------------------------------------------------------------- the adapter

    public function testIncrementRunsTheScriptOnThePrefixedKeyWithNowAndTheWindow(): void
    {
        $store = $this->fakeStore([1, '7']);

        self::assertSame(1, $store->increment(str_repeat('a', 64), 60, 1_800_000_000));
        self::assertSame(7, $store->increment(str_repeat('a', 64), 60, 1_800_000_001), 'a numeric string reply is read too');

        self::assertSame(['rl:' . str_repeat('a', 64)], $this->calls[0]['keys']);
        self::assertSame(['1800000000', '60'], $this->calls[0]['args']);
    }

    /**
     * The increment and the expiry are one script — one atomic step for Redis. Pinned by shape:
     * the TTL is set in the very script that writes the counter, and the read-only script writes
     * nothing.
     */
    public function testTheIncrementScriptSetsTheExpiryAndTheCountScriptWritesNothing(): void
    {
        $store = $this->fakeStore([1, 0]);
        $store->increment('k', 60, 1);
        $store->count('k', 60, 1);

        [$increment, $count] = [$this->calls[0]['script'], $this->calls[1]['script']];
        self::assertStringContainsString("redis.call('EXPIRE', key, window)", $increment);
        self::assertStringContainsString("redis.call('HSET', key, 'count'", $increment);
        self::assertStringContainsString("redis.call('TTL', key)", $increment, 'a counter found without a TTL gets one');
        foreach (['HSET', 'EXPIRE', 'DEL', 'INCR'] as $write) {
            self::assertStringNotContainsString($write, $count);
        }
    }

    public function testCountReturnsTheRunningCountOrZero(): void
    {
        $store = $this->fakeStore([3, 0, -2]);

        self::assertSame(3, $store->count('k', 60, 1));
        self::assertSame(0, $store->count('k', 60, 1));
        self::assertSame(0, $store->count('k', 60, 1), 'never negative');
    }

    /** Redis down must not take the form down: the hit is allowed, and someone is told. */
    public function testAFailingConnectionFailsOpenAndIsReported(): void
    {
        $errors = [];
        $store = $this->fakeStore(
            [new \RuntimeException('Connection refused'), new \RuntimeException('read error on connection')],
            static function (\Throwable $e) use (&$errors): void {
                $errors[] = $e->getMessage();
            }
        );

        self::assertNull($store->increment('k', 60, 1));
        self::assertSame(0, $store->count('k', 60, 1));
        self::assertSame(['Connection refused', 'read error on connection'], $errors);

        $limiter = RateLimiter::withStore($this->fakeStore([new \RuntimeException('down')]), 'secret');
        self::assertFalse($limiter->hit('x', 0, 60), 'even a limit of 0 lets the hit through when it cannot be counted');
    }

    /** @return array<string, array{0: mixed}> */
    public static function unexpectedReplies(): array
    {
        return [
            'false'      => [false],
            'null'       => [null],
            'array'      => [[1]],
            'float'      => [1.5],
            'text'       => ['OK'],
            'zero'       => [0],
            'negative'   => [-1],
        ];
    }

    /** A reply that is not a count of 1 or more is a failure, not a count. */
    #[\PHPUnit\Framework\Attributes\DataProvider('unexpectedReplies')]
    public function testAnIncrementReplyThatIsNotACountFailsOpen(mixed $reply): void
    {
        $errors = 0;
        $store = $this->fakeStore([$reply], static function () use (&$errors): void {
            $errors++;
        });

        self::assertNull($store->increment('k', 60, 1));
        self::assertSame(1, $errors);
    }

    /** A programming error is not a storage failure: it is not swallowed. */
    public function testAnErrorInTheEvalCallIsNotSwallowed(): void
    {
        $store = new RedisRateLimitStore(static fn (string $script, array $keys, array $args): mixed => throw new \TypeError('bug'));

        $this->expectException(\TypeError::class);
        $store->increment('k', 60, 1);
    }

    public function testInvalidArgumentsAreRefused(): void
    {
        $store = $this->fakeStore([]);
        foreach ([['', 60], ['k', 0], ['k', -5]] as [$key, $window]) {
            foreach (['increment', 'count'] as $method) {
                try {
                    $store->{$method}($key, $window, 1);
                    self::fail("{$method} accepted " . json_encode([$key, $window]));
                } catch (InvalidArgumentException) {
                    $this->addToAssertionCount(1);
                }
            }
        }
        self::assertSame([], $this->calls);
    }

    public function testFromPhpRedisUsesEvalShaAndFallsBackToEvalOnNoScript(): void
    {
        $redis = new class {
            /** @var list<string> */
            public array $log = [];
            private string $lastError = '';
            private bool $loaded = false;

            public function evalSha(string $sha, array $args = [], int $numKeys = 0): mixed
            {
                $this->log[] = "evalSha {$sha} " . json_encode([$args, $numKeys]);
                if (!$this->loaded) {
                    $this->lastError = 'NOSCRIPT No matching script. Please use EVAL.';
                    return false;
                }

                return 2;
            }

            public function eval(string $script, array $args = [], int $numKeys = 0): mixed
            {
                $this->log[] = 'eval ' . sha1($script) . ' ' . json_encode([$args, $numKeys]);
                $this->loaded = true;

                return 1;
            }

            public function getLastError(): ?string
            {
                return $this->lastError === '' ? null : $this->lastError;
            }

            public function clearLastError(): bool
            {
                $this->lastError = '';

                return true;
            }
        };

        $store = RedisRateLimitStore::fromPhpRedis($redis, 'p:');
        self::assertSame(1, $store->increment('k', 60, 100));
        self::assertSame(2, $store->increment('k', 60, 101));

        self::assertCount(3, $redis->log);
        self::assertStringStartsWith('evalSha ', $redis->log[0]);
        self::assertStringStartsWith('eval ', $redis->log[1], 'NOSCRIPT: sent once in full');
        self::assertStringStartsWith('evalSha ', $redis->log[2], 'then by its SHA-1 again');
        self::assertStringContainsString(json_encode([['p:k', '100', '60'], 1]), $redis->log[1], 'keys first, then args; one key');
        self::assertNull($redis->getLastError(), 'the NOSCRIPT error is cleared');
    }

    public function testFromPhpRedisReportsAScriptErrorAndFailsOpen(): void
    {
        $redis = new class {
            public function evalSha(string $sha, array $args = [], int $numKeys = 0): mixed
            {
                return false;
            }

            public function eval(string $script, array $args = [], int $numKeys = 0): mixed
            {
                return false;
            }

            public function getLastError(): ?string
            {
                return 'ERR Error running script';
            }
        };
        $errors = [];

        $store = RedisRateLimitStore::fromPhpRedis($redis, 'p:', static function (\Throwable $e) use (&$errors): void {
            $errors[] = $e->getMessage();
        });

        self::assertNull($store->increment('k', 60, 1));
        self::assertCount(1, $errors);
        self::assertStringContainsString('ERR Error running script', $errors[0]);
    }

    public function testFromPhpRedisRefusesAnObjectThatIsNotAConnection(): void
    {
        $this->expectException(InvalidArgumentException::class);

        RedisRateLimitStore::fromPhpRedis(new \stdClass());
    }

    public function testVarDumpShowsThePrefixOnly(): void
    {
        $secretConnection = new class {
            public string $password = 'redis-password-value';

            public function eval(): mixed
            {
                return 1;
            }

            public function evalSha(): mixed
            {
                return 1;
            }
        };

        $store = RedisRateLimitStore::fromPhpRedis($secretConnection, 'p:');

        self::assertSame(['prefix' => 'p:'], $store->__debugInfo());
        self::assertStringNotContainsString('redis-password-value', print_r($store, true));
    }

    // ---------------------------------------------------------------- a real Redis

    /** A store on the Redis of REDIS_URL, under a prefix of this test only; skips without one. */
    private function liveStore(): RedisRateLimitStore
    {
        $url = getenv('REDIS_URL');
        if (!is_string($url) || $url === '') {
            self::markTestSkipped('Set REDIS_URL (e.g. redis://127.0.0.1:6379/15) to run the store against a real Redis.');
        }
        $parts = parse_url($url);
        if (!is_array($parts) || ($parts['scheme'] ?? '') !== 'redis' || empty($parts['host'])) {
            self::fail('REDIS_URL must look like redis://[:password@]host[:port][/db]');
        }
        $host = $parts['host'];
        $port = (int) ($parts['port'] ?? 6379);
        $password = isset($parts['pass']) ? rawurldecode($parts['pass']) : null;
        $database = (int) ltrim($parts['path'] ?? '', '/');
        $this->livePrefix = 'phphelper-test:' . bin2hex(random_bytes(6)) . ':';

        if (extension_loaded('redis')) {
            $redis = new \Redis();
            $redis->connect($host, $port, 2.0);
            if ($password !== null && $password !== '') {
                $redis->auth($password);
            }
            $redis->select($database);
            $this->raw = static fn (string ...$args): mixed => $redis->rawCommand(...$args);

            return RedisRateLimitStore::fromPhpRedis($redis, $this->livePrefix, static function (\Throwable $e): void {
                throw $e; // a live test must see every failure
            });
        }

        $connection = new RespTestConnection($host, $port, $password, $database);
        $this->raw = static fn (string ...$args): mixed => $connection->command(...$args);

        return new RedisRateLimitStore(
            static fn (string $script, array $keys, array $args): mixed => $connection->command('EVAL', $script, (string) count($keys), ...$keys, ...$args),
            $this->livePrefix,
            static function (\Throwable $e): void {
                throw $e;
            }
        );
    }

    public function testLiveRedisCountsLikeTheFileStore(): void
    {
        $limiter = RateLimiter::withStore($this->liveStore(), 'site-secret');
        $now = time();

        $over = [];
        for ($i = 1; $i <= 5; $i++) {
            $over[] = $limiter->hit('form:ip:203.0.113.9', 3, 3600, $now);
        }
        self::assertSame([false, false, false, true, true], $over);

        self::assertFalse($limiter->hit('b', 1, 60, $now));
        self::assertTrue($limiter->hit('b', 1, 60, $now + 59), 'still the same window');
        self::assertFalse($limiter->hit('b', 1, 60, $now + 60), 'a new window at its end');
        self::assertTrue($limiter->hit('b', 1, 60, $now + 61));

        self::assertFalse($limiter->isOver('n', 1, 60, $now));
        $limiter->hit('n', 1, 60, $now);
        self::assertTrue($limiter->isOver('n', 1, 60, $now + 1));
        self::assertFalse($limiter->isOver('n', 1, 60, $now + 60), 'the window is over');
    }

    /** No key without a TTL, ever: the first hit sets it, and a counter found without one gets one. */
    public function testLiveRedisEveryCounterExpires(): void
    {
        $store = $this->liveStore();
        $key = $this->livePrefix . 'ttl';

        self::assertSame(1, $store->increment('ttl', 120, time()));
        $ttl = ($this->raw)('TTL', $key);
        self::assertGreaterThan(0, $ttl);
        self::assertLessThanOrEqual(120, $ttl);
        self::assertSame(2, $store->increment('ttl', 120, time()));
        self::assertLessThanOrEqual(120, ($this->raw)('TTL', $key), 'an increment does not extend the window');

        ($this->raw)('DEL', $key);
        ($this->raw)('HSET', $key, 'start', (string) time());
        ($this->raw)('HSET', $key, 'count', '4');
        self::assertSame(-1, ($this->raw)('TTL', $key), 'precondition: a counter without a TTL');
        self::assertSame(5, $store->increment('ttl', 120, time()));
        self::assertGreaterThan(0, ($this->raw)('TTL', $key));
    }

    /** A counter that is corrupt or of another type starts over, as a corrupt counter file does. */
    public function testLiveRedisACorruptOrForeignCounterStartsOver(): void
    {
        $store = $this->liveStore();
        $key = $this->livePrefix . 'c';

        ($this->raw)('HSET', $key, 'start', 'yesterday');
        ($this->raw)('HSET', $key, 'count', '-4');
        self::assertSame(1, $store->increment('c', 60, time()));

        ($this->raw)('DEL', $key);
        ($this->raw)('SET', $key, 'a string, not a hash');
        self::assertSame(0, $store->count('c', 60, time()));
        self::assertSame(1, $store->increment('c', 60, time()));
        self::assertSame('hash', ($this->raw)('TYPE', $key));
    }

    public function testLiveRedisCountCreatesNothing(): void
    {
        $store = $this->liveStore();

        self::assertSame(0, $store->count('nothing', 60, time()));
        self::assertSame(0, ($this->raw)('EXISTS', $this->livePrefix . 'nothing'));
    }

    /** The keys in Redis are the prefix and an HMAC: neither the address nor the e-mail is there. */
    public function testLiveRedisKeysCarryNoBucketText(): void
    {
        $limiter = RateLimiter::withStore($this->liveStore(), 'site-secret');
        $limiter->hit('login:203.0.113.9:ana@example.com', 5, 60);

        $keys = ($this->raw)('KEYS', $this->livePrefix . '*');
        self::assertCount(1, $keys);
        self::assertMatchesRegularExpression('/^' . preg_quote($this->livePrefix, '/') . '[0-9a-f]{64}$/D', (string) $keys[0]);
    }
}
