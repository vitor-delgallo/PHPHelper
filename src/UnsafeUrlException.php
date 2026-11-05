<?php

namespace VD\PHPHelper;

/**
 * Thrown by HTTP::resolvePublicUrl() when a URL must not be requested from the server: it is
 * malformed, uses a scheme or port that is not allowed, carries credentials, names a host that is
 * refused outright, cannot be resolved, or resolves to an address that is not public.
 *
 * The URL usually comes from outside (a webhook or avatar URL a user typed), so this is an
 * expected outcome, not a bug: catch it and refuse the URL. getReason() tells the cases apart
 * without parsing the message. The message names neither the resolved addresses nor any
 * credentials; it may quote the host, so escape it before putting it into a page.
 */
final class UnsafeUrlException extends \RuntimeException
{
    /** Not an absolute URL this guard can read: not a string at all, whitespace, control or non-ASCII bytes, a backslash, no "scheme://". */
    public const REASON_SYNTAX = 'syntax';
    /** A scheme other than https (or http, when allowed). */
    public const REASON_SCHEME = 'scheme';
    /** The URL carries "user:password@". */
    public const REASON_USERINFO = 'userinfo';
    /** An empty, malformed or refused host: "localhost", a numeric host that is not a dotted quad ("2130706433", "0x7f.1"). */
    public const REASON_HOST = 'host';
    /** A port outside 1..65535 or outside the allowed list. */
    public const REASON_PORT = 'port';
    /** The host did not resolve to any address (or the resolver returned something that is not one). */
    public const REASON_DNS = 'dns';
    /** At least one address the host resolves to (or the literal address in the URL) is not public. */
    public const REASON_ADDRESS = 'address';

    public function __construct(string $message, private readonly string $reason)
    {
        parent::__construct($message);
    }

    /** One of the REASON_* constants. */
    public function getReason(): string
    {
        return $this->reason;
    }
}
