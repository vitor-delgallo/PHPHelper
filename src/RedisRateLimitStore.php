<?php

namespace VD\PHPHelper;

use InvalidArgumentException;

/**
 * RateLimiter counters in Redis, shared by every server that talks to it — the file store of
 * RateLimiter works on one server only.
 *
 * ```php
 * $redis = new \Redis();
 * $redis->connect('127.0.0.1', 6379, 1.0);   // a short timeout: a slow Redis must not hold requests
 * $limiter = RateLimiter::withStore(RedisRateLimitStore::fromPhpRedis($redis), getenv('APP_KEY'));
 * if ($limiter->hit("login:ip:{$ip}", 10, 900)) { ... }   // the same API as with a directory
 * ```
 *
 * - SAME SEMANTICS as the file store: fixed windows that start at a key's first hit, hit() and
 *   isOver() unchanged, the bucket hashed with the limiter's secret before it becomes a key (the
 *   Redis key is "{$prefix}{64 hex characters}", never an address or an e-mail).
 * - ATOMIC: each hit is one Lua script (EVAL), which reads the counter, starts a new window or
 *   increments it, and sets the expiry in one step. No crash between two commands can leave a
 *   counter without a TTL, and two servers counting the same key at once are both counted. A
 *   counter found without a TTL (written by something else) gets one.
 * - EXPIRY: a counter expires $windowSeconds after its window started, so Redis needs no sweep.
 * - The window arithmetic uses the clock of the PHP server ($now, or time()), as the file store
 *   does. Keep the servers' clocks in sync (NTP): a server whose clock is ahead starts a new
 *   window early, by the difference.
 * - FAILS OPEN: when Redis is unreachable, times out or refuses the script, a hit is allowed
 *   (increment() returns NULL) and isOver() says "not over". $onError is told about every such
 *   failure — log it: a rate limit that silently stopped counting is worth knowing about.
 * - Works with Redis 2.6 and later, and with Redis Cluster (each script touches one key).
 *
 * Any client works through the generic constructor, which takes the call that runs a script.
 * With Predis, for example:
 *
 * ```php
 * $store = new RedisRateLimitStore(
 *     static fn (string $script, array $keys, array $args) => $predis->eval($script, count($keys), ...$keys, ...$args)
 * );
 * ```
 */
final class RedisRateLimitStore implements RateLimitStore
{
    /**
     * KEYS[1] the counter (a hash: start, count); ARGV[1] now; ARGV[2] the window. Returns the
     * count after the hit. A counter that is missing, corrupt or not a hash starts a new window.
     */
    private const INCREMENT_SCRIPT = <<<'LUA'
local key = KEYS[1]
local now = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
local start, count
if redis.call('TYPE', key).ok == 'hash' then
  start = tonumber(redis.call('HGET', key, 'start'))
  count = tonumber(redis.call('HGET', key, 'count'))
end
if start == nil or count == nil or count < 0 or start + window <= now then
  redis.call('DEL', key)
  redis.call('HSET', key, 'start', ARGV[1])
  redis.call('HSET', key, 'count', 1)
  redis.call('EXPIRE', key, window)
  return 1
end
count = count + 1
redis.call('HSET', key, 'count', count)
if redis.call('TTL', key) < 0 then
  redis.call('EXPIRE', key, window)
end
return count
LUA;

    /** KEYS[1] the counter; ARGV[1] now; ARGV[2] the window. Returns the running count, or 0. */
    private const COUNT_SCRIPT = <<<'LUA'
local key = KEYS[1]
if redis.call('TYPE', key).ok ~= 'hash' then
  return 0
end
local start = tonumber(redis.call('HGET', key, 'start'))
local count = tonumber(redis.call('HGET', key, 'count'))
if start == nil or count == nil or count < 0 or start + tonumber(ARGV[2]) <= tonumber(ARGV[1]) then
  return 0
end
return count
LUA;

    /** @var callable(string, list<string>, list<string>): mixed */
    private $eval;

    /** @var (callable(\Throwable): void)|null */
    private $onError;

    /**
     * @param callable $eval fn(string $script, list<string> $keys, list<string> $args): mixed — runs
     *        the Lua script with EVAL (or EVALSHA, falling back to EVAL) and returns its reply. It
     *        may throw on a failure; any \Exception is caught (the store fails open).
     * @param string $prefix Put before every key: give the limiter a prefix of its own when the
     *        Redis database holds other data. "" is allowed.
     * @param callable|null $onError fn(\Throwable $error): void, told about every failure the store
     *        swallows (Redis down, a script error, a reply that is not a count). NULL: nobody is
     *        told.
     */
    public function __construct(callable $eval, private readonly string $prefix = 'rate-limit:', ?callable $onError = null)
    {
        $this->eval = $eval;
        $this->onError = $onError;
    }

    /**
     * A store on a phpredis connection (\Redis, \RedisCluster, or any object with phpredis's
     * evalSha()/eval() methods). Scripts run with EVALSHA; when Redis does not know the script yet
     * (NOSCRIPT, e.g. after a restart) it is sent once with EVAL. The connection must not be in
     * MULTI or pipeline mode. Give it a short read timeout: a hit waits for Redis.
     *
     * @param object $redis The phpredis connection.
     * @param string $prefix See the constructor.
     * @param callable|null $onError See the constructor.
     * @throws InvalidArgumentException When $redis has no eval() and evalSha() methods.
     */
    public static function fromPhpRedis(object $redis, string $prefix = 'rate-limit:', ?callable $onError = null): self
    {
        if (!method_exists($redis, 'eval') || !method_exists($redis, 'evalSha')) {
            throw new InvalidArgumentException('$redis must be a phpredis connection (\\Redis or \\RedisCluster): it has no eval()/evalSha().');
        }

        $eval = static function (string $script, array $keys, array $args) use ($redis): mixed {
            $params = array_merge($keys, $args);
            $result = $redis->evalSha(sha1($script), $params, count($keys));
            if ($result === false) {
                $error = method_exists($redis, 'getLastError') ? (string) $redis->getLastError() : '';
                if (str_starts_with($error, 'NOSCRIPT')) {
                    if (method_exists($redis, 'clearLastError')) {
                        $redis->clearLastError();
                    }
                    $result = $redis->eval($script, $params, count($keys));
                    $error = $result === false && method_exists($redis, 'getLastError') ? (string) $redis->getLastError() : '';
                }
                if ($result === false) {
                    throw new \RuntimeException('Redis refused the rate-limit script' . ($error !== '' ? ': ' . $error : '.'));
                }
            }

            return $result;
        };

        return new self($eval, $prefix, $onError);
    }

    /**
     * {@inheritDoc}
     *
     * @throws InvalidArgumentException On an empty $key or a $windowSeconds below 1.
     */
    public function increment(string $key, int $windowSeconds, int $now): ?int
    {
        self::checkArguments($key, $windowSeconds);
        $count = $this->run(self::INCREMENT_SCRIPT, $key, $windowSeconds, $now);
        if ($count !== null && $count < 1) {
            $this->report(new \UnexpectedValueException("The rate-limit script answered {$count}, not a count of 1 or more."));
            return null;
        }

        return $count;
    }

    /**
     * {@inheritDoc}
     *
     * @throws InvalidArgumentException On an empty $key or a $windowSeconds below 1.
     */
    public function count(string $key, int $windowSeconds, int $now): int
    {
        self::checkArguments($key, $windowSeconds);

        return max(0, $this->run(self::COUNT_SCRIPT, $key, $windowSeconds, $now) ?? 0);
    }

    /** Shows the prefix only: the connection stays out of var_dump() and print_r(). */
    public function __debugInfo(): array
    {
        return ['prefix' => $this->prefix];
    }

    /** The script's integer reply; NULL (reported) on a failure or a reply that is not one. */
    private function run(string $script, string $key, int $windowSeconds, int $now): ?int
    {
        try {
            $reply = ($this->eval)($script, [$this->prefix . $key], [(string) $now, (string) $windowSeconds]);
        } catch (\Exception $e) {
            $this->report($e);
            return null;
        }

        if (is_int($reply)) {
            return $reply;
        }
        if (is_string($reply) && preg_match('/^-?[0-9]{1,18}$/D', $reply) === 1) {
            return (int) $reply;
        }

        $this->report(new \UnexpectedValueException('The rate-limit script answered ' . get_debug_type($reply) . ', not an integer.'));
        return null;
    }

    private function report(\Throwable $error): void
    {
        if ($this->onError !== null) {
            ($this->onError)($error);
        }
    }

    private static function checkArguments(string $key, int $windowSeconds): void
    {
        if ($key === '') {
            throw new InvalidArgumentException('$key must not be empty.');
        }
        if ($windowSeconds < 1) {
            throw new InvalidArgumentException('$windowSeconds must be at least 1.');
        }
    }
}
