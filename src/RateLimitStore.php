<?php

namespace VD\PHPHelper;

/**
 * Where a RateLimiter keeps its counters, when not in a directory (RateLimiter::withStore()).
 * RedisRateLimitStore is the one the library ships: a store several servers share.
 *
 * Both methods count in FIXED WINDOWS, exactly as the file store of RateLimiter does: the window
 * of a key starts at its first hit and lasts $windowSeconds; the first hit at or after its end
 * (start + $windowSeconds <= $now) starts a new window with a count of 1. A key whose counter is
 * missing, corrupt or of a foreign shape counts as "no window running".
 *
 * $key is opaque to the store: the limiter passes 64 lowercase hex characters, an HMAC of the
 * bucket under a subkey of its secret, so no bucket name (an address, an e-mail) ever reaches the
 * store.
 *
 * A store FAILS OPEN on a storage failure (unreachable, timed out, refused): increment() returns
 * NULL and count() returns 0, and the limiter then allows the hit, as it does when a counter file
 * cannot be written. An exception a store does throw reaches the caller of hit() / isOver().
 */
interface RateLimitStore
{
    /**
     * Counts one hit of $key at $now, starting a new window when none is running, and returns the
     * count of the window that is running after it (1 for the first hit of a window).
     *
     * The read, the increment and the expiry must be ONE atomic step — two servers counting the
     * same key at once must both be counted — and the counter must expire on its own, no later
     * than $windowSeconds after its window started, so that a crash never leaves a counter that
     * lives for ever.
     *
     * @param string $key           Opaque, non-empty.
     * @param int    $windowSeconds The window, 1 or more.
     * @param int    $now           Unix time of the hit, for the window arithmetic.
     * @return int|null The count, or NULL when the hit could not be counted.
     */
    public function increment(string $key, int $windowSeconds, int $now): ?int;

    /**
     * The count of the window running at $now, without counting anything or creating anything.
     *
     * @param string $key           Opaque, non-empty.
     * @param int    $windowSeconds The window, 1 or more.
     * @param int    $now           Unix time to judge the window by.
     * @return int The count; 0 when no window is running or the counter cannot be read.
     */
    public function count(string $key, int $windowSeconds, int $now): int;
}
