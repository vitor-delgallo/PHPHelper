<?php

namespace VD\PHPHelper;

class HTTP {
    /**
     * Standard reason phrases, used by sendStatusHeader() when no custom message is supplied.
     */
    private const STATUS_TEXTS = [
        100 => 'Continue',
        101 => 'Switching Protocols',
        102 => 'Processing',
        103 => 'Early Hints',
        200 => 'OK',
        201 => 'Created',
        202 => 'Accepted',
        203 => 'Non-Authoritative Information',
        204 => 'No Content',
        205 => 'Reset Content',
        206 => 'Partial Content',
        207 => 'Multi-Status',
        208 => 'Already Reported',
        226 => 'IM Used',
        300 => 'Multiple Choices',
        301 => 'Moved Permanently',
        302 => 'Found',
        303 => 'See Other',
        304 => 'Not Modified',
        305 => 'Use Proxy',
        307 => 'Temporary Redirect',
        308 => 'Permanent Redirect',
        400 => 'Bad Request',
        401 => 'Unauthorized',
        402 => 'Payment Required',
        403 => 'Forbidden',
        404 => 'Not Found',
        405 => 'Method Not Allowed',
        406 => 'Not Acceptable',
        407 => 'Proxy Authentication Required',
        408 => 'Request Timeout',
        409 => 'Conflict',
        410 => 'Gone',
        411 => 'Length Required',
        412 => 'Precondition Failed',
        413 => 'Request Entity Too Large',
        414 => 'Request-URI Too Long',
        415 => 'Unsupported Media Type',
        416 => 'Requested Range Not Satisfiable',
        417 => 'Expectation Failed',
        418 => "I'm a teapot",
        421 => 'Misdirected Request',
        422 => 'Unprocessable Entity',
        423 => 'Locked',
        424 => 'Failed Dependency',
        425 => 'Too Early',
        426 => 'Upgrade Required',
        428 => 'Precondition Required',
        429 => 'Too Many Requests',
        431 => 'Request Header Fields Too Large',
        451 => 'Unavailable For Legal Reasons',
        500 => 'Internal Server Error',
        501 => 'Not Implemented',
        502 => 'Bad Gateway',
        503 => 'Service Unavailable',
        504 => 'Gateway Timeout',
        505 => 'HTTP Version Not Supported',
        506 => 'Variant Also Negotiates',
        507 => 'Insufficient Storage',
        508 => 'Loop Detected',
        509 => 'Bandwidth Limit Exceeded',
        510 => 'Not Extended',
        511 => 'Network Authentication Required',
    ];

    /**
     * IPv4 blocks that isPublicIp() refuses: every block of the IANA IPv4 Special-Purpose Address
     * Registry that is not globally reachable, plus multicast. Whole blocks on purpose: the few
     * anycast /32s inside 192.0.0.0/24 that the registry marks as global are no webhook target.
     */
    private const NON_PUBLIC_IPV4 = [
        '0.0.0.0/8',       // "this network"; 0.0.0.0 is the unspecified address (RFC 791, 1122)
        '10.0.0.0/8',      // private use (RFC 1918)
        '100.64.0.0/10',   // shared address space, carrier-grade NAT (RFC 6598)
        '127.0.0.0/8',     // loopback (RFC 1122)
        '169.254.0.0/16',  // link-local (RFC 3927): the cloud metadata service is 169.254.169.254
        '172.16.0.0/12',   // private use (RFC 1918)
        '192.0.0.0/24',    // IETF protocol assignments (RFC 6890)
        '192.0.2.0/24',    // documentation, TEST-NET-1 (RFC 5737)
        '192.88.99.0/24',  // deprecated 6to4 relay anycast (RFC 7526)
        '192.168.0.0/16',  // private use (RFC 1918)
        '198.18.0.0/15',   // benchmarking (RFC 2544)
        '198.51.100.0/24', // documentation, TEST-NET-2 (RFC 5737)
        '203.0.113.0/24',  // documentation, TEST-NET-3 (RFC 5737)
        '224.0.0.0/4',     // multicast (RFC 5771)
        '240.0.0.0/4',     // reserved (RFC 1112), which holds 255.255.255.255, the limited broadcast
    ];

    /**
     * IPv6 blocks INSIDE the global unicast space 2000::/3 that isPublicIp() refuses, from the IANA
     * IPv6 Special-Purpose Address Registry. Everything outside 2000::/3 is refused anyway: loopback,
     * unspecified, unique-local fc00::/7, link-local fe80::/10, site-local, multicast ff00::/8,
     * discard-only, segment-routing SIDs and every block IANA has not allocated.
     */
    private const NON_PUBLIC_IPV6 = [
        '2001::/23',     // IETF protocol assignments (RFC 2928): Teredo, benchmarking, ORCHID, ...
        '2001:db8::/32', // documentation (RFC 3849)
        '3fff::/20',     // documentation (RFC 9637)
    ];

    /** The options resolvePublicUrl() and callWebService()'s $ssrfGuard accept. */
    private const SSRF_OPTIONS = ['allowHttp', 'resolver', 'ports', 'allowedRanges'];

    /**
     * Sends an HTTP request using cURL and returns the response body.
     *
     * Static like the rest of the class (it holds no state). It used to be the one instance method,
     * so HTTP::callWebService() died with "Non-static method cannot be called statically"; the old
     * (new HTTP())->callWebService() form still works, since PHP allows calling a static method
     * through an instance.
     *
     * The URL is requested EXACTLY as supplied: no scheme, host, "www." or trailing slash is
     * ever added or removed. Only $queryParams is appended to it.
     *
     * ONLY http:// AND https:// ARE SPOKEN, for the request itself and for every redirect hop.
     * libcurl otherwise honours file://, ftp://, gopher://, dict://, smb:// and more, so a
     * caller-influenced $url used to be a local-file read: callWebService('file:///etc/passwd')
     * handed the file back inside the error envelope's 'response'. Any other scheme now fails
     * with the error envelope (code 0, cURL's "protocol not supported" message).
     *
     * ERROR CHANNEL — this method does not throw on transport or HTTP errors. Whenever the
     * request does not complete with a 2xx status, the returned string is a JSON envelope:
     *
     *     {"cError":{"code":<int>,"msg":"<string>"},"response":<mixed|null>}
     *
     * where `code` is the HTTP status code (0 when no status line was ever received, e.g. DNS
     * failure or connection refused), `msg` is the cURL error message ('' when the transfer
     * itself succeeded but the status was simply not 2xx), and `response` is whatever body was
     * received before the failure — embedded as JSON when it is valid JSON (VERBATIM, so an
     * integer beyond PHP_INT_MAX keeps every digit), as a JSON string otherwise, or null when
     * nothing was received. A caller MUST json_decode() the result and test for the 'cError' key
     * to detect failure; a non-2xx body is never returned on its own.
     *
     * A successful 2xx body is returned VERBATIM and is not wrapped. Note the resulting
     * ambiguity: if the remote endpoint can itself return a top-level "cError" key on success,
     * this envelope cannot be distinguished from it.
     *
     * CALLER ERRORS THROW. Everything above describes the remote side failing. A request that
     * cannot be built as asked — see @throws — is a bug in the calling code, and is reported as
     * an \InvalidArgumentException BEFORE any connection is opened, rather than being sent in
     * some degraded form.
     *
     * @param string $url Request URL, used verbatim. Required. http(s) only, see above.
     * @param string $requestType HTTP method; trimmed and upper-cased before use (GET, POST, PUT,
     *                            DELETE, ...). It must be an RFC 9110 token: libcurl writes it into
     *                            the request line verbatim, so a method carrying CR/LF or a space
     *                            used to smuggle extra headers — or a whole second request line —
     *                            onto the wire. '' lets cURL pick (GET, or POST when a body is set).
     *                            HEAD is sent as a real HEAD (CURLOPT_NOBODY): as a bare custom
     *                            method cURL waited for the body the Content-Length announced, which
     *                            a HEAD response never carries, so every HEAD request "failed".
     * @param array $queryParams Query-string parameters, encoded with http_build_query() and
     *                           joined to $url with '?' or '&' depending on whether $url already
     *                           carries a query string.
     * @param array|string $postData Request body. An array is form-encoded
     *                               (application/x-www-form-urlencoded), or JSON-encoded when
     *                               $useRaw is true, or sent as multipart/form-data when there is at
     *                               least one upload — an entry of $files, or a \CURLFile anywhere in
     *                               $postData itself (it used to be form-encoded instead, which put
     *                               the file's absolute LOCAL PATH in the body and uploaded nothing).
     *                               Nested arrays become bracketed field names ("a[b]") in multipart
     *                               exactly as in the form-encoded body; they used to lose their
     *                               inner keys. A string is sent as a raw body verbatim — including
     *                               "0" — and is ONLY accepted when $files is empty.
     * @param array $files Files to upload, as fieldName => path, or fieldName => \CURLFile when you
     *                     need to choose the uploaded filename or MIME type yourself. Forces $useRaw
     *                     to false and makes the request multipart/form-data. A path is resolved with
     *                     realpath() (falling back to is_uploaded_file() for PHP upload temp names)
     *                     and MUST name a readable regular file — anything else throws, where it used
     *                     to be SILENTLY SKIPPED so the request went out without the upload and still
     *                     reported success. The file is announced under its BASENAME only; the
     *                     absolute local path used to be sent as the multipart filename.
     *                     When EVERY key is an integer, each field name is prefixed with 'f_' — so
     *                     ['/tmp/a.pdf'] is sent under the field name 'f_0'.
     * @param bool $useRaw Send an array $postData as a raw JSON body. A "Content-Type:
     *                     application/json" header is added unless $headers already sets a
     *                     Content-Type; without it cURL labelled the JSON as form-urlencoded. Ignored
     *                     (forced false) when $files is non-empty, since multipart and a raw body are
     *                     exclusive.
     * @param array $headers Headers, as name => value pairs, or as ready-made "Name: value" strings
     *                       under numeric keys (see URL::buildHttpHeaderArray()). Every resulting
     *                       line must be a string free of CR, LF and NUL — libcurl sends header
     *                       lines verbatim, so an embedded line break injected extra headers.
     * @param int|null $timeout Connect and transfer timeout, in seconds. NULL — or any negative
     *                          value, which is coerced to NULL — means no transfer timeout at all
     *                          (and cURL's own 300s connect timeout). 0 means the same to cURL.
     * @param int|null $sslHost CURLOPT_SSL_VERIFYHOST: 0, 1 or 2. Any other value is coerced to 2.
     *                          NULL leaves cURL's default (2) in place. In guarded mode only NULL
     *                          and 2 are accepted: anything else throws (see $ssrfGuard).
     * @param int|null $sslPeer CURLOPT_SSL_VERIFYPEER: 0 disables peer certificate verification,
     *                          any other value enables it. NULL leaves cURL's default (enabled) in
     *                          place. SECURITY: passing 0 disables TLS certificate validation and
     *                          exposes the request to interception — never do this in production.
     * @param int $httpVersion One of the CURL_HTTP_VERSION_* constants.
     * @param string $encoding Accept-Encoding value; '' lets cURL advertise every encoding it supports.
     * @param int $maxRedirects Maximum redirects to follow; 0 — or any negative value, which is
     *                          coerced to 0 — disables redirect following entirely, so a 3xx comes
     *                          back as the error envelope with that status.
     *                          NOTE: redirects are replayed with the same $requestType, because
     *                          CURLOPT_CUSTOMREQUEST survives a redirect. Custom $headers are sent
     *                          to every hop as well (libcurl only withholds Authorization and Cookie
     *                          from a different host), so do not put secrets in other headers of a
     *                          request that may be redirected off-site.
     *                          Ignored in guarded mode, which never follows a redirect.
     * @param array|null $ssrfGuard NULL (the default): no guard, everything above applies as it
     *                          always has. An ARRAY — [] for the defaults — turns on GUARDED MODE,
     *                          for a URL that came from outside (a webhook, an avatar or feed URL):
     *                          - the URL ($queryParams included) goes through resolvePublicUrl(),
     *                            whose options this array holds ('allowHttp', 'resolver', 'ports',
     *                            'allowedRanges'). So https only by default, no credentials in the
     *                            URL, and every address the host resolves to must be public. The
     *                            request goes to the URL as resolvePublicUrl() rebuilt it.
     *                          - the connection is PINNED to the vetted addresses with
     *                            CURLOPT_RESOLVE: cURL does not ask the DNS again, so a name that was
     *                            public when checked cannot be rebound to 127.0.0.1 before the
     *                            connection (DNS rebinding);
     *                          - no proxy is used, not even one set in the environment
     *                            (http_proxy, https_proxy, all_proxy): a proxy would resolve the name
     *                            itself and the pin would mean nothing;
     *                          - redirects are never followed, whatever $maxRedirects says: a 3xx
     *                            comes back as the error envelope with that status. A Location is a
     *                            new URL, to be vetted with a new call;
     *                          - only the allowed schemes are spoken (CURLOPT_PROTOCOLS and the
     *                            redirect protocols);
     *                          - TLS is verified (peer and host name); $sslPeer = 0, or a $sslHost
     *                            that is neither NULL nor 2 (5 included, which the unguarded mode
     *                            coerces to 2), throws instead.
     *                          A refused URL — one resolvePublicUrl() throws UnsafeUrlException for
     *                          — does NOT throw here: it returns the error envelope with code 0 and
     *                          a msg starting "Refused by the SSRF guard: ", like any other request
     *                          that cannot be made. That covers every refusal of the guard, not an
     *                          argument of the wrong type: $url is still a string parameter, so a
     *                          non-string a client sent (an array from "url[]=", null from a missing
     *                          field) raises PHP's \TypeError before the guard runs. Check
     *                          is_string() at the boundary, or vet raw user input with
     *                          resolvePublicUrl() first, which refuses it as REASON_SYNTAX. Keep a
     *                          $timeout: the target is a server someone else chose.
     *
     * @return string The raw 2xx response body, or the JSON error envelope described above.
     *
     * @throws \InvalidArgumentException If $postData is a string while $files is non-empty; if
     *                                   $requestType is not an RFC 9110 token; if a header line is
     *                                   not a string or contains CR/LF/NUL; if an entry of $files is
     *                                   neither a \CURLFile nor a path to a readable regular file;
     *                                   or if $useRaw is set and $postData cannot be JSON-encoded
     *                                   (e.g. invalid UTF-8, NAN) — that used to send an EMPTY body.
     *                                   In guarded mode also on an invalid $ssrfGuard option, when
     *                                   $sslPeer is 0, and when $sslHost is neither NULL nor 2.
     */
    public static function callWebService(
        string $url,
        string $requestType = 'GET',
        array $queryParams = [],
        array|string $postData = [],
        array $files = [],
        bool $useRaw = false,
        array $headers = [],
        ?int $timeout = 60,
        ?int $sslHost = null,
        ?int $sslPeer = null,
        int $httpVersion = CURL_HTTP_VERSION_NONE,
        string $encoding = '',
        int $maxRedirects = 10,
        ?array $ssrfGuard = null
    ): string {
        if (!extension_loaded('curl')) {
            return self::buildErrorEnvelope(0, 'cURL extension not loaded', null);
        }

        // Guarded mode: the caller's own mistakes throw before anything is sent or resolved.
        $guard = $ssrfGuard !== null ? self::ssrfOptions($ssrfGuard) : null;
        if ($guard !== null) {
            // Strict here, where the unguarded mode coerces an out-of-range $sslHost to 2: with the
            // guard, NULL (cURL's default, 2) and 2 are the only values, as documented.
            if ($sslPeer === 0 || ($sslHost !== null && $sslHost !== 2)) {
                throw new \InvalidArgumentException(
                    'callWebService(): the SSRF guard keeps TLS verification on; do not pass $sslPeer = 0, or a $sslHost other than 2, with $ssrfGuard.'
                );
            }
            $maxRedirects = 0;
        }

        // A raw string body cannot be carried by a multipart/form-data request. Reject the
        // combination explicitly instead of letting the file loop fatal on a string offset.
        if (!empty($files) && is_string($postData)) {
            throw new \InvalidArgumentException(
                'callWebService(): $postData must be an array when $files is not empty; '
                . 'a raw string body cannot be sent together with a multipart file upload.'
            );
        }

        $requestType = strtoupper(trim($requestType));
        if ($requestType !== '' && preg_match('/^[!#$%&\'*+.^_`|~0-9A-Z-]+$/', $requestType) !== 1) {
            throw new \InvalidArgumentException(
                'callWebService(): $requestType must be an HTTP method token (letters, digits and '
                . '!#$%&\'*+.^_`|~-); whitespace and line breaks would be written into the request line.'
            );
        }

        if ($timeout !== null && $timeout < 0) {
            $timeout = null;
        }

        if ($sslHost !== null && !in_array($sslHost, [0, 1, 2], true)) {
            $sslHost = 2;
        }

        // CURLOPT_MAXREDIRS reads -1 as "unlimited"; the documented meaning of "not positive" is
        // "do not follow".
        if ($maxRedirects < 0) {
            $maxRedirects = 0;
        }

        if (!empty($files)) {
            $useRaw = false;
        }

        $encoding = strtolower($encoding);
        $headerArray = self::buildHeaderLines($headers);

        $prefix = Validator::isNumericArray($files) ? 'f_' : '';
        $uploads = [];
        foreach ($files as $key => $file) {
            $uploads[$prefix . (string) $key] = self::toCurlFile($file, (string) $key);
        }

        //TODO: Verify using ODATA
        $builtUrl = $url;
        if (!empty($queryParams)) {
            $builtUrl .= (str_contains($url, '?') ? '&' : '?') . http_build_query($queryParams);
        }

        if (is_array($postData) && (!empty($uploads) || self::containsCurlFile($postData))) {
            // Multipart: the payload must stay an array so cURL can emit multipart/form-data, and it
            // must be FLAT — cURL cannot express a nested array and silently dropped the inner keys.
            $postData = self::flattenMultipartFields($postData);
            foreach ($uploads as $field => $curlFile) {
                $postData[$field] = $curlFile;
            }
        } elseif (is_array($postData) && $postData !== []) {
            if ($useRaw) {
                try {
                    $postData = json_encode($postData, JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
                } catch (\JsonException $e) {
                    // json_encode() used to return false here, which the `!empty()` body check read
                    // as "no body": the request went out EMPTY and the caller never knew.
                    throw new \InvalidArgumentException(
                        'callWebService(): $postData could not be JSON-encoded: ' . $e->getMessage(),
                        0,
                        $e
                    );
                }

                if (!self::hasHeaderLine($headerArray, 'Content-Type')) {
                    $headerArray[] = 'Content-Type: application/json';
                }
            } else {
                $postData = http_build_query($postData);
            }
        }

        // Not empty(): the raw string body "0" is a real body.
        $hasBody = is_array($postData) ? $postData !== [] : $postData !== '';

        // Resolved last, right before connecting, so the pinned addresses are as fresh as they
        // can be. Every caller mistake has been reported by now.
        $pinned = [];
        if ($guard !== null) {
            try {
                $target = self::resolvePublicUrl($builtUrl, $ssrfGuard);
            } catch (UnsafeUrlException $e) {
                return self::buildErrorEnvelope(0, 'Refused by the SSRF guard: ' . $e->getMessage(), null);
            }
            $builtUrl = $target['url'];
            $pinned = $target['curlResolve'];
        }

        $ch = curl_init();

        curl_setopt($ch, CURLOPT_URL, $builtUrl);
        curl_setopt($ch, CURLOPT_HTTPAUTH, CURLAUTH_NONE);
        curl_setopt($ch, CURLOPT_ENCODING, $encoding);
        curl_setopt($ch, CURLOPT_HTTP_VERSION, $httpVersion);
        curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);

        $schemes = $guard === null || $guard['allowHttp'] ? ['http', 'https'] : ['https'];
        if (defined('CURLOPT_PROTOCOLS_STR')) {
            curl_setopt($ch, CURLOPT_PROTOCOLS_STR, implode(',', $schemes));
            curl_setopt($ch, CURLOPT_REDIR_PROTOCOLS_STR, implode(',', $schemes));
        } else {
            $mask = in_array('http', $schemes, true) ? CURLPROTO_HTTP | CURLPROTO_HTTPS : CURLPROTO_HTTPS;
            curl_setopt($ch, CURLOPT_PROTOCOLS, $mask);
            curl_setopt($ch, CURLOPT_REDIR_PROTOCOLS, $mask);
        }

        if ($guard !== null) {
            if ($pinned !== []) {
                curl_setopt($ch, CURLOPT_RESOLVE, $pinned);
            }
            // "" disables every proxy, including the ones named by environment variables.
            curl_setopt($ch, CURLOPT_PROXY, '');
            curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true);
            curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 2);
        }

        if ($hasBody) curl_setopt($ch, CURLOPT_POSTFIELDS, $postData);
        if (!empty($headerArray)) curl_setopt($ch, CURLOPT_HTTPHEADER, $headerArray);

        // Set AFTER the body: CURLOPT_POSTFIELDS switches the request to POST, and the method the
        // caller asked for has to win.
        if ($requestType === 'HEAD') {
            curl_setopt($ch, CURLOPT_NOBODY, true);
        } elseif ($requestType !== '') {
            curl_setopt($ch, CURLOPT_CUSTOMREQUEST, $requestType);
        }

        curl_setopt($ch, CURLOPT_MAXREDIRS, $maxRedirects);
        curl_setopt($ch, CURLOPT_FOLLOWLOCATION, $maxRedirects > 0);

        if ($sslHost !== null) curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, $sslHost);
        if ($sslPeer !== null) curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, $sslPeer);

        if ($timeout !== null) {
            curl_setopt($ch, CURLOPT_CONNECTTIMEOUT, $timeout);
            curl_setopt($ch, CURLOPT_TIMEOUT, $timeout);
        }

        $response = curl_exec($ch);
        $httpCode = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $errNo = curl_errno($ch);
        $errMsg = curl_error($ch);
        // No curl_close(): it has been a no-op since PHP 8.0 and is deprecated as of PHP 8.5. The
        // handle is released when the last reference goes.
        unset($ch);

        // CURLINFO_HTTP_CODE is populated as soon as the status line is parsed, so a transfer
        // that dies mid-body still reports 2xx. curl_exec()'s own result is the authority on
        // whether the response is complete.
        if ($response === false || $errNo !== 0 || $httpCode < 200 || $httpCode > 299) {
            return self::buildErrorEnvelope($httpCode, $errMsg, $response);
        }

        return $response;
    }

    /**
     * Builds the JSON error envelope that callWebService() returns for every failed or non-2xx
     * request. This is callWebService()'s only error channel; see its docblock.
     *
     * @param int $code HTTP status code, or 0 when no status line was received.
     * @param string $msg Error message; '' when the transfer succeeded but the status was not 2xx.
     * @param string|false|null $body Body received before the failure, if any. false/null become
     *                                a null 'response'. A valid-JSON body is embedded verbatim.
     * @return string JSON: {"cError":{"code":int,"msg":string},"response":mixed|null}.
     *                Invalid UTF-8 in a non-JSON body is substituted rather than allowed to fail
     *                the encode, so this always returns a valid JSON string.
     */
    private static function buildErrorEnvelope(int $code, string $msg, string|false|null $body): string {
        $flags = JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE;
        $error = json_encode(['code' => $code, 'msg' => $msg], $flags);

        // Spliced in rather than decoded and re-encoded: a round trip turns an integer beyond
        // PHP_INT_MAX into a float, so an order id of 12345678901234567890123 came back as
        // 1.2345678901234568e+22. validateJson() guarantees the splice is well-formed JSON.
        $response = (is_string($body) && Validator::validateJson($body))
            ? trim($body)
            : json_encode(is_string($body) ? $body : null, $flags);

        return '{"cError":' . $error . ',"response":' . $response . '}';
    }

    /**
     * Turns $headers into cURL header lines, refusing any line that could split into two.
     *
     * @param array $headers As accepted by callWebService().
     * @return list<string> "Name: value" lines.
     *
     * @throws \InvalidArgumentException On a non-string line or one containing CR, LF or NUL.
     */
    private static function buildHeaderLines(array $headers): array {
        $lines = array_values(URL::buildHttpHeaderArray($headers));

        foreach ($lines as $line) {
            if (!is_string($line) || strpbrk($line, "\r\n\0") !== false) {
                throw new \InvalidArgumentException(
                    'callWebService(): every header must be a single line of text; CR, LF and NUL '
                    . 'are refused because libcurl would send them verbatim and inject extra headers.'
                );
            }
        }

        return $lines;
    }

    /**
     * Tells whether $lines already sets the header $name (case-insensitively).
     *
     * @param list<string> $lines "Name: value" lines, as produced by buildHeaderLines().
     * @param string $name Header name to look for.
     * @return bool
     */
    private static function hasHeaderLine(array $lines, string $name): bool {
        foreach ($lines as $line) {
            $colon = strpos($line, ':');
            $semicolon = strpos($line, ';');
            // cURL's "Name;" form sends an empty header, so it counts as set too.
            $end = $colon === false ? $semicolon : ($semicolon === false ? $colon : min($colon, $semicolon));
            if ($end !== false && strcasecmp(trim(substr($line, 0, $end)), $name) === 0) {
                return true;
            }
        }

        return false;
    }

    /**
     * Resolves one $files entry into the \CURLFile to upload.
     *
     * @param mixed $file A \CURLFile (used as-is), or a path to a readable regular file.
     * @param string $field The entry's key, for the error message.
     * @return \CURLFile Announced under the file's basename, never its local absolute path.
     *
     * @throws \InvalidArgumentException When $file is neither.
     */
    private static function toCurlFile(mixed $file, string $field): \CURLFile {
        if ($file instanceof \CURLFile) {
            return $file;
        }

        // realpath('') is the current working directory, and a NUL byte makes it throw a
        // ValueError: both are refused before they reach it.
        if (is_string($file) && $file !== '' && !str_contains($file, "\0")) {
            $source = realpath($file);
            if ($source === false && is_uploaded_file($file)) {
                $source = $file;
            }

            if ($source !== false && is_file($source) && is_readable($source)) {
                // CURLFile's postname defaults to the path it was given, so the multipart filename
                // was the ABSOLUTE LOCAL PATH ($_FILES[...]['full_path'] on a PHP receiver).
                return new \CURLFile($source, '', basename($source));
            }
        }

        throw new \InvalidArgumentException(
            "callWebService(): \$files['{$field}'] must be a \\CURLFile or the path of a readable file."
        );
    }

    /**
     * Whether a \CURLFile sits anywhere in $data.
     *
     * @param array $data The request payload.
     * @return bool
     */
    private static function containsCurlFile(array $data): bool {
        foreach ($data as $value) {
            if ($value instanceof \CURLFile || (is_array($value) && self::containsCurlFile($value))) {
                return true;
            }
        }

        return false;
    }

    /**
     * Flattens a multipart payload into the bracketed field names http_build_query() would use.
     *
     * NULL entries are skipped and booleans become '1'/'0', both as in http_build_query(). An
     * object is a \CURLFile (kept), a \Stringable (cast), or anything else (its public properties).
     *
     * @param array $fields The payload.
     * @param string $prefix Field-name prefix for the current nesting level.
     * @return array<string|int, string|\CURLFile>
     */
    private static function flattenMultipartFields(array $fields, string $prefix = ''): array {
        $flat = [];

        foreach ($fields as $key => $value) {
            $name = $prefix === '' ? (string) $key : $prefix . '[' . $key . ']';

            if ($value instanceof \CURLFile) {
                $flat[$name] = $value;
            } elseif (is_array($value) || (is_object($value) && !$value instanceof \Stringable)) {
                foreach (self::flattenMultipartFields(is_array($value) ? $value : get_object_vars($value), $name) as $subName => $subValue) {
                    $flat[$subName] = $subValue;
                }
            } elseif ($value === null) {
                continue;
            } elseif (is_bool($value)) {
                $flat[$name] = $value ? '1' : '0';
            } else {
                $flat[$name] = (string) $value;
            }
        }

        return $flat;
    }

    /**
     * Looks up a single HTTP header, either among the headers this script is about to send or
     * among those returned by a remote URL.
     *
     * The name is matched case-insensitively and ignoring whitespace. The returned value is
     * trimmed of leading/trailing optional whitespace, which RFC 9110 does not consider part of
     * the field value.
     *
     * @param string $headerName Header name to look for. An empty name always returns false.
     * @param string|null $url When null or empty, inspects the headers already set by THIS script
     *                         through headers_list() — which is ALWAYS empty under the CLI SAPI, so
     *                         this always returns false there. When supplied, it must be an http://
     *                         or https:// URL (anything else returns false without any I/O: the
     *                         stream layer would otherwise try whatever wrapper the scheme names),
     *                         and it is fetched VERBATIM with get_headers(): that is a BLOCKING
     *                         NETWORK REQUEST, bounded only by default_socket_timeout, and it
     *                         follows redirects per php.ini's max_redirects. Across a redirect chain
     *                         only the FINAL response is inspected — the one the chain actually
     *                         delivered. (This used to return the FIRST hop's header, i.e. the
     *                         redirect's own Content-Type rather than the resource's.)
     * @return string|false The trimmed header value, or false when the header is absent, when
     *                      $headerName is empty, or when the remote request failed. A header that
     *                      is present but empty returns '' — falsy, yet not false — so callers MUST
     *                      compare with !== false rather than testing truthiness. When the header
     *                      repeats, the first occurrence (of the final response) wins.
     */
    public static function isHeaderPresent(string $headerName, ?string $url = null): string|false {
        if (empty($headerName)) return false;
        $headerName = Str::removeExcessSpaces(Str::strToLower($headerName), false);

        if (!empty($url)) {
            if (preg_match('#^https?://#i', $url) !== 1) return false;

            $headers = @get_headers($url);
            // get_headers() returns false on a failed request; foreach over it would warn.
            if (!is_array($headers)) return false;

            // Every hop contributes its own status line followed by its own headers; keep only the
            // block that starts at the LAST status line.
            $finalStart = 0;
            foreach ($headers as $index => $entry) {
                if (is_string($entry) && preg_match('#^HTTP/\d#i', $entry) === 1) {
                    $finalStart = $index;
                }
            }
            $headers = array_slice($headers, (int) $finalStart);
        } else {
            $headers = headers_list();
        }

        foreach ($headers as $entry) {
            if (!is_string($entry)) continue;

            $parts = explode(':', $entry, 2);
            // get_headers() yields each hop's status line ("HTTP/1.1 200 OK"). It carries no colon,
            // so it has no name/value to compare.
            if (count($parts) < 2) continue;

            if (Str::removeExcessSpaces(Str::strToLower($parts[0]), false) !== $headerName) continue;

            return trim($parts[1]);
        }

        return false;
    }

    /**
     * Sends an HTTP status line to the client, optionally overriding the reason phrase.
     *
     * NO-OP under the CLI SAPI, under any SAPI where the STDIN constant is defined (there is no
     * response to write to), and once the headers have already been sent — calling header() then
     * only raises "headers already sent", which a strict error handler turns into an exception.
     * Under the CGI/FastCGI SAPIs a "Status:" header is sent instead of a status line, as those
     * SAPIs require.
     *
     * @param int $httpCode Status code to send; must be 100–599. A valid code this method does not
     *                      know still goes out, with the reason phrase "Unknown".
     * @param string|null $customMessage Reason phrase to send instead of the standard one. Control
     *                                   characters (CR and LF included) are replaced with spaces:
     *                                   header() REFUSES a line break, so such a message used to
     *                                   send NO status at all and the response went out as 200.
     * @return bool TRUE when the status was handed to header(); FALSE when nothing was sent (CLI,
     *              or headers already sent).
     *
     * @throws \InvalidArgumentException If $httpCode is outside 100–599 — checked under every SAPI,
     *                                   CLI included. (This used to send a 500 and TERMINATE the
     *                                   script with exit(0) for 0, and to emit a malformed status
     *                                   line for any other out-of-range value.)
     *
     * @see https://stackoverflow.com/questions/4162223/how-to-send-500-internal-server-error-error-from-a-php-script
     */
    public static function sendStatusHeader(int $httpCode, ?string $customMessage = null): bool {
        if ($httpCode < 100 || $httpCode > 599) {
            throw new \InvalidArgumentException(
                "sendStatusHeader(): {$httpCode} is not an HTTP status code (expected 100-599)."
            );
        }

        if (PHP_SAPI === 'cli' || defined('STDIN') || headers_sent()) {
            return false;
        }

        $statusText = $customMessage === null
            ? (self::STATUS_TEXTS[$httpCode] ?? 'Unknown')
            : trim((string) preg_replace('/[\x00-\x08\x0A-\x1F\x7F]+/', ' ', $customMessage));

        // CGI environment
        if (Str::strIPos(PHP_SAPI, 'cgi') === 0) {
            header("Status: $httpCode $statusText", true);
            return true;
        }

        $serverProtocol = (
            isset($_SERVER['SERVER_PROTOCOL']) &&
            in_array($_SERVER['SERVER_PROTOCOL'], ['HTTP/1.0', 'HTTP/1.1', 'HTTP/2', 'HTTP/2.0'], true)
        ) ? $_SERVER['SERVER_PROTOCOL'] : 'HTTP/1.1';

        header("$serverProtocol $httpCode $statusText", true, $httpCode);
        return true;
    }

    /**
     * Verifies if the current request was made via XMLHttpRequest (AJAX).
     * Note: This check depends on the 'X-Requested-With: XMLHttpRequest' header,
     * which is added automatically by jQuery and native XMLHttpRequest,
     * but NOT by Axios or Fetch unless manually set.
     *
     * SECURITY: the header is set by the client and is trivially spoofable. It says how the
     * caller wants the response rendered — it is not a CSRF defence and not an authorisation check.
     *
     * @return bool True when X-Requested-With equals "xmlhttprequest", case-insensitively.
     *              False when the header is absent or not a string.
     */
    public static function isXmlHttpRequest(): bool {
        $header = $_SERVER['HTTP_X_REQUESTED_WITH'] ?? '';

        return is_string($header) && Str::strToLower(trim($header)) === 'xmlhttprequest';
    }

    /**
     * Manually forces the download of a file to the client.
     *
     * This function handles both uploaded temporary files (via $_FILES['tmp_name']) and regular files from disk.
     * It sets appropriate headers and streams the file in blocks. Optionally removes the file after download and/or exits the script.
     *
     * Thin delegation to File::downloadFile(); see it for the authoritative contract. Both failure
     * modes below are raised BEFORE any header or byte is sent.
     *
     * @param string $filePath The path to the file to be downloaded. Can be a temporary uploaded file or a full path.
     * @param string|null $downloadName The name the file should have when downloaded (including
     *                                  extension). REQUIRED despite the nullable type: null, '' or
     *                                  whitespace-only throws (it used to make the call silently do
     *                                  nothing at all).
     * @param bool $deleteAfterDownload Whether to delete the file after the download completes. Default is false.
     * @param bool $terminateAfterDownload Whether to call exit() after sending the file. Default is true.
     *
     * @return void Does not return at all when $terminateAfterDownload is true (the default).
     *
     * @throws \InvalidArgumentException If $downloadName is null, empty or whitespace-only.
     * @throws \Exception If the file does not exist, is not readable, or cannot be opened.
     */
    public static function downloadFile(
        string $filePath,
        ?string $downloadName,
        bool $deleteAfterDownload = false,
        bool $terminateAfterDownload = true
    ): void {
        File::downloadFile($filePath, $downloadName, $deleteAfterDownload, $terminateAfterDownload);
    }

    /**
     * Collects the candidate client IP addresses for the current request, MOST TRUSTWORTHY FIRST.
     *
     * Order:
     *  1. REMOTE_ADDR — the socket peer, set by the web server. The only value a client cannot
     *     forge (behind a reverse proxy it is the proxy's address).
     *  2. HTTP_X_FORWARDED_FOR, read RIGHT TO LEFT. Each proxy APPENDS the address it received the
     *     request from, so the rightmost entry was written by the nearest hop and the leftmost —
     *     the "original client" — is whatever the client itself chose to send.
     *  3. HTTP_CLIENT_IP, in header order.
     * Each value is split on ',', trimmed, validated with FILTER_VALIDATE_IP and de-duplicated
     * (first occurrence wins). An X-Forwarded-For entry may carry the port some proxies append
     * ("203.0.113.7:4711", "[2001:db8::1]:443"): the address is kept, the port dropped. Entries
     * that are not syntactically valid IP addresses are DROPPED, so the result may legitimately be
     * empty (it always is under the CLI SAPI, where none of these keys exist).
     *
     * BEHAVIOUR CHANGE (2.3): an X-Forwarded-For entry with a port used to be dropped. Behind a
     * proxy that writes ports (IIS ARR, Azure App Service), every entry after it moved one place
     * up, so the "index N" rule below picked an entry the CLIENT had written.
     *
     * BEHAVIOUR CHANGE: this used to return the client-controlled headers FIRST (Client-IP, then
     * X-Forwarded-For left to right, then REMOTE_ADDR), so the natural `$ips[0]` was attacker-chosen
     * — one forged header was enough to dodge an IP rate limit or plant a fake address in an audit
     * log. `$ips[0]` is now the socket peer.
     *
     * SECURITY: entries after the first are still only as trustworthy as the proxies in front of
     * you. Behind N trusted reverse proxies, the real client is the entry at index N; anything
     * beyond that was supplied by the client. Counting is fragile, though: a proxy that writes
     * something unreadable, or the de-duplication, still shifts the indices. For the one address
     * a rate limit or a log should use, call getClientIp() with the proxies you trust instead.
     *
     * @return array<int, string> Unique, syntactically valid IP addresses, in the order described
     *                            above. Possibly empty.
     *
     * @link https://stackoverflow.com/questions/3003145/how-to-get-the-client-ip-address-in-php
     */
    public static function getClientIpAddresses(): array {
        $ipList = [];
        // [$_SERVER key, read right-to-left]
        $sources = [
            ['REMOTE_ADDR', false],
            ['HTTP_X_FORWARDED_FOR', true],
            ['HTTP_CLIENT_IP', false],
        ];

        foreach ($sources as [$key, $rightToLeft]) {
            $raw = $_SERVER[$key] ?? null;
            if (!is_string($raw) || $raw === '') {
                continue;
            }

            $candidates = explode(',', $raw);
            if ($rightToLeft) {
                $candidates = array_reverse($candidates);
            }

            foreach ($candidates as $candidate) {
                $candidate = $rightToLeft ? self::forwardedHop($candidate) : trim($candidate);
                if ($candidate === null || filter_var($candidate, FILTER_VALIDATE_IP) === false) {
                    continue;
                }
                if (in_array($candidate, $ipList, true)) {
                    continue;
                }

                $ipList[] = $candidate;
            }
        }

        return $ipList;
    }

    /**
     * One X-Forwarded-For entry as a bare address: "203.0.113.7" and "2001:db8::1" as they are, and
     * the forms with the port some proxies append — "203.0.113.7:4711", "[2001:db8::1]:443" and
     * "[2001:db8::1]" — without it. NULL for anything else, including a port above 65535 and an
     * IPv4 address in brackets.
     */
    private static function forwardedHop(string $hop): ?string {
        $hop = trim($hop);
        if (filter_var($hop, FILTER_VALIDATE_IP) !== false) {
            return $hop;
        }

        if (preg_match('/^\[([0-9A-Fa-f:.]+)\](?::(\d{1,5}))?$/', $hop, $match) === 1) {
            $address = $match[1];
            $flag = FILTER_FLAG_IPV6;
        } elseif (preg_match('/^(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})$/', $hop, $match) === 1) {
            $address = $match[1];
            $flag = FILTER_FLAG_IPV4;
        } else {
            return null;
        }
        $port = $match[2] ?? '';
        if ($port !== '' && (int) $port > 65535) {
            return null;
        }

        return filter_var($address, FILTER_VALIDATE_IP, $flag) !== false ? $address : null;
    }

    /**
     * The ONE address of the client a rate limit or an audit log should use: REMOTE_ADDR, unless
     * the connection comes from one of $trustedProxies. Then X-Forwarded-For is read from the
     * RIGHT — each proxy APPENDS the address it received the request from —, every hop that is
     * itself a trusted proxy is skipped, and the first one left is the client. What lies to the
     * left of it was written by the client itself and is never read, whatever it holds.
     *
     * - A hop may carry the port some proxies append ("203.0.113.7:4711", "[2001:db8::1]:443"):
     *   the address is used, the port dropped. A hop that has to be read (from the right up to
     *   the client) and is not an address ("unknown", an empty entry, a hostname) makes the whole
     *   header unusable: REMOTE_ADDR is returned.
     * - When every hop is a trusted proxy, the leftmost one is the client: it was written by the
     *   first proxy, which saw the connection. So list your PROXIES, not whole networks that also
     *   hold clients: a client inside a trusted range is taken for a proxy and skipped.
     * - An IPv4 address mapped into IPv6 ("::ffff:10.0.0.1") matches IPv4 ranges (ipInRange()).
     * - Only X-Forwarded-For is read: not Client-IP, not Forwarded.
     *
     * getClientIpAddresses() lists every candidate instead and leaves the choice to the caller.
     * Reading X-Forwarded-For from the LEFT (its "original client") is the classic mistake: one
     * forged header is then enough to dodge an IP rate limit or plant an address in a log.
     *
     * @param string|array<int, string>|null $trustedProxies The proxies in front of the site: IPs
     *        and CIDR blocks, IPv4 or IPv6, as a list or as one comma-separated string (the usual
     *        TRUSTED_PROXIES setting). "*" trusts every CONNECTION, whatever REMOTE_ADDR is: only
     *        for a site that is reached EXCLUSIVELY through a proxy that writes X-Forwarded-For
     *        itself. It does not make the addresses in the header trusted: the rightmost hop that
     *        is not in one of the other entries is the client. Entries that are not an address or
     *        a block are ignored. NULL, "" or []: no proxy is trusted, and the answer is
     *        REMOTE_ADDR.
     * @return string|null The address as REMOTE_ADDR or the header spells it; NULL when
     *        REMOTE_ADDR is missing or not an IP address (the CLI SAPI, a Unix socket).
     */
    public static function getClientIp(string|array|null $trustedProxies = null): ?string {
        $remote = $_SERVER['REMOTE_ADDR'] ?? null;
        if (!is_string($remote) || filter_var(trim($remote), FILTER_VALIDATE_IP) === false) {
            return null;
        }
        $remote = trim($remote);

        // "*" trusts the CONNECTION only. Were it also to make every hop of the header a trusted
        // proxy, every hop would be skipped and the leftmost one — the client's own text — would
        // be the answer.
        $ranges = self::proxyRanges($trustedProxies);
        $trustsEveryConnection = in_array('*', $ranges, true);
        $ranges = array_values(array_diff($ranges, ['*']));
        if (!$trustsEveryConnection && !self::isTrustedProxy($remote, $ranges)) {
            return $remote;
        }

        $header = $_SERVER['HTTP_X_FORWARDED_FOR'] ?? null;
        if (!is_string($header) || trim($header) === '') {
            return $remote;
        }

        $client = $remote;
        foreach (array_reverse(explode(',', $header)) as $hop) {
            $hop = self::forwardedHop($hop);
            if ($hop === null) {
                return $remote;
            }
            $client = $hop;
            if (!self::isTrustedProxy($hop, $ranges)) {
                return $hop;
            }
        }

        return $client;
    }

    /**
     * Whether the request came from the site's own pages, as far as the browser tells. FALSE when
     * Sec-Fetch-Site is "cross-site", when Origin is "null" (a sandboxed iframe, a data: or file:
     * page, a redirect across origins — what a foreign page uses to hide where it is), or when
     * Origin names a host that is not one of $site. TRUE otherwise, including a request with
     * neither header (curl, a script, an old browser): this keeps foreign PAGES from submitting a
     * form through a visitor's browser; it does not keep scripts out. Pair it with
     * Security::verifyFormToken() and a RateLimiter.
     *
     * Hosts are compared without case and without a trailing dot; the scheme and the port of
     * Origin are not compared. An Origin that is not "scheme://host" is a foreign one.
     *
     * @param string|array<int, string> $site The site's own host or hosts ("example.com",
     *        ["example.com", "www.example.com"]), or its URL or origin, from which the host is
     *        taken ("https://example.com/", an APP_URL setting).
     * @throws \InvalidArgumentException When $site names no host: an empty setting would otherwise
     *         refuse every browser request in silence.
     */
    public static function isSameSiteRequest(string|array $site): bool {
        $hosts = [];
        foreach ((array) $site as $entry) {
            $host = is_string($entry) ? self::hostOf($entry, false) : null;
            if ($host !== null) {
                $hosts[] = $host;
            }
        }
        if ($hosts === []) {
            throw new \InvalidArgumentException('$site must name at least one host.');
        }

        $fetchSite = $_SERVER['HTTP_SEC_FETCH_SITE'] ?? null;
        if (is_string($fetchSite) && strtolower(trim($fetchSite)) === 'cross-site') {
            return false;
        }

        $origin = $_SERVER['HTTP_ORIGIN'] ?? null;
        if ($origin === null || (is_string($origin) && trim($origin) === '')) {
            return true;
        }
        if (!is_string($origin) || strtolower(trim($origin)) === 'null') {
            return false;
        }

        $originHost = self::hostOf($origin, true);

        return $originHost !== null && in_array($originHost, $hosts, true);
    }

    /**
     * The host of a URL or origin ("https://Example.com:8443" → "example.com"), or of a bare host
     * when $requireScheme is FALSE ("example.com", "example.com:8443"); NULL when there is none.
     */
    private static function hostOf(string $value, bool $requireScheme): ?string {
        $value = trim($value);
        if ($value === '') {
            return null;
        }
        if (str_contains($value, '://')) {
            $host = parse_url($value, PHP_URL_HOST);
        } elseif ($requireScheme) {
            return null;
        } else {
            $host = parse_url('http://' . $value, PHP_URL_HOST);
        }
        if (!is_string($host) || $host === '') {
            return null;
        }
        $host = rtrim(strtolower($host), '.');

        return $host !== '' ? $host : null;
    }

    /**
     * Whether $ip is $range: one address ("203.0.113.9", "2001:db8::1") or a CIDR block
     * ("10.0.0.0/8", "2001:db8::/32"). Both are compared as IPv6, with IPv4 mapped into
     * ::ffff:0:0/96, so "::ffff:10.0.0.1" is in "10.0.0.0/8" and "10.0.0.1" is in
     * "::ffff:10.0.0.0/104"; an IPv6 address is never in an IPv4 block. "::/0" holds every address.
     *
     * FALSE for anything that is not an address or a block: a hostname, a prefix longer than the
     * family allows ("10.0.0.0/33"), a prefix that is not a plain number ("/x", "/", "/+8").
     */
    public static function ipInRange(string $ip, string $range): bool {
        $ipBinary = self::ipAs16Bytes($ip);
        [$network, $prefix] = array_pad(explode('/', trim($range), 2), 2, null);
        $networkBinary = self::ipAs16Bytes((string) $network);
        if ($ipBinary === null || $networkBinary === null) {
            return false;
        }

        $isIpv4 = filter_var(trim((string) $network), FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false;
        $maxBits = $isIpv4 ? 32 : 128;
        if ($prefix === null) {
            $bits = $maxBits;
        } elseif (ctype_digit($prefix) && strlen($prefix) <= 3 && (int) $prefix <= $maxBits) {
            $bits = (int) $prefix;
        } else {
            return false;
        }
        if ($isIpv4) {
            $bits += 96;
        }

        $fullBytes = intdiv($bits, 8);
        if (substr($ipBinary, 0, $fullBytes) !== substr($networkBinary, 0, $fullBytes)) {
            return false;
        }
        $remainder = $bits % 8;
        if ($remainder === 0) {
            return true;
        }
        $mask = (0xFF << (8 - $remainder)) & 0xFF;

        return (ord($ipBinary[$fullBytes]) & $mask) === (ord($networkBinary[$fullBytes]) & $mask);
    }

    /**
     * Whether $ip is a PUBLIC address: one that may be reached on the internet, as opposed to this
     * machine, its local networks or a reserved block. It is the address test of the SSRF guard
     * (resolvePublicUrl()).
     *
     * NOT public, following the IANA IPv4 and IPv6 Special-Purpose Address Registries:
     * - IPv4: 0.0.0.0/8 (unspecified, "this network"), 10/8, 172.16/12, 192.168/16 (private),
     *   100.64/10 (carrier-grade NAT), 127/8 (loopback), 169.254/16 (link-local — where the cloud
     *   metadata service answers), 192.0.0/24 (IETF), 192.0.2/24, 198.51.100/24, 203.0.113/24
     *   (documentation), 192.88.99/24 (deprecated 6to4 relay), 198.18/15 (benchmarking), 224/4
     *   (multicast), 240/4 (reserved) and 255.255.255.255 (broadcast).
     * - IPv6: everything outside the global unicast block 2000::/3 — "::", "::1", unique-local
     *   fc00::/7 (which holds the AWS metadata address fd00:ec2::254), link-local fe80::/10,
     *   multicast ff00::/8, the deprecated IPv4-compatible ::/96 — and, inside it, 2001::/23 (IETF:
     *   Teredo, benchmarking, ORCHID), 2001:db8::/32 and 3fff::/20 (documentation).
     * - An IPv6 address that carries an IPv4 one is judged BY THAT IPv4 address: IPv4-mapped
     *   ::ffff:0:0/96, NAT64 64:ff9b::/96 and 6to4 2002::/16 ("2002:7f00:1::" is 127.0.0.1, so not
     *   public; "::ffff:8.8.8.8" is public).
     *
     * Only a plain address is read: no brackets, no zone ("fe80::1%eth0"), no port, no surrounding
     * whitespace, and only the canonical dotted-quad form of IPv4 — "127.1", "2130706433",
     * "0x7f.0.0.1" and "010.0.0.1" are not addresses here, whatever other parsers make of them.
     *
     * @param string $ip The address to judge.
     * @return bool TRUE for a public address; FALSE for a non-public one and for anything that is
     *              not an address.
     */
    public static function isPublicIp(string $ip): bool {
        if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return false;
        }
        $packed = inet_pton($ip);
        if ($packed === false) {
            return false;
        }
        if (strlen($packed) === 4) {
            return self::isPublicIpv4($packed);
        }

        $embedded = self::embeddedIpv4($packed);
        if ($embedded !== null) {
            return self::isPublicIpv4($embedded);
        }
        // Outside 2000::/3 nothing is globally routable.
        if ((ord($packed[0]) & 0xE0) !== 0x20) {
            return false;
        }
        foreach (self::NON_PUBLIC_IPV6 as $range) {
            if (self::ipInRange($ip, $range)) {
                return false;
            }
        }

        return true;
    }

    /** @param string $packed 4 bytes. */
    private static function isPublicIpv4(string $packed): bool {
        $ip = (string) inet_ntop($packed);
        foreach (self::NON_PUBLIC_IPV4 as $range) {
            if (self::ipInRange($ip, $range)) {
                return false;
            }
        }

        return true;
    }

    /**
     * The IPv4 address an IPv6 address carries, as 4 bytes: IPv4-mapped (::ffff:a.b.c.d), NAT64
     * (64:ff9b::a.b.c.d) and 6to4 (2002:aabb:ccdd::/48). NULL for any other address.
     *
     * @param string $packed 16 bytes.
     */
    private static function embeddedIpv4(string $packed): ?string {
        if (substr($packed, 0, 12) === str_repeat("\0", 10) . "\xff\xff") {
            return substr($packed, 12);
        }
        if (substr($packed, 0, 12) === "\x00\x64\xff\x9b" . str_repeat("\0", 8)) {
            return substr($packed, 12);
        }
        if (substr($packed, 0, 2) === "\x20\x02") {
            return substr($packed, 2, 4);
        }

        return null;
    }

    /**
     * The SSRF guard: vets a URL that came from outside (a webhook, an avatar or feed URL a user
     * typed) before the server requests it, and returns what is needed to request THAT address and
     * no other.
     *
     * 1. The URL must be absolute, "scheme://authority/rest", in printable ASCII — a host may be
     *    internationalized (converted to punycode with ext-intl; refused without it), but the path
     *    and query must already be percent-encoded. Whitespace, control characters and backslashes
     *    are refused anywhere: parsers disagree about them, and the guard must read the URL
     *    exactly as cURL will.
     * 2. Only https is allowed — and http too with 'allowHttp'. No userinfo ("user:pass@host",
     *    "good.example@evil.example"): it is refused, never stripped.
     * 3. The host is lowercased and loses one trailing dot ("Example.COM." → "example.com").
     *    "localhost" and "*.localhost" are refused outright (RFC 6761: they are always this
     *    machine). A host whose last label is a number ("2130706433", "0x7f.1", "127.1",
     *    "010.0.0.1") is refused unless it is a canonical dotted-quad IPv4 address: cURL and
     *    browsers read those forms as addresses (2130706433 is 127.0.0.1).
     * 4. The host is RESOLVED — A and AAAA — and EVERY address must be public (isPublicIp()) or in
     *    'allowedRanges'. The check is on the addresses, never on the host's spelling, so a name
     *    that points to 127.0.0.1 or 169.254.169.254 is refused like the address itself. A literal
     *    address in the URL ("https://203.0.113.9/", "https://[2001:db8::1]/") is checked the
     *    same way, without DNS.
     * 5. The result names the vetted addresses. Request the URL with the connection PINNED to them
     *    — 'curlResolve' is ready for CURLOPT_RESOLVE — or a second DNS answer could differ from
     *    the first (DNS rebinding: public when checked, 127.0.0.1 when connecting). Do not follow
     *    redirects: a Location header is a new URL, to be vetted again. callWebService() does all
     *    of this when given $ssrfGuard.
     *
     * The default resolver asks the DNS for the absolute name ("example.com.") with
     * dns_get_record(); it does not read the hosts file. Inject 'resolver' for tests, or to use a
     * resolver of your own.
     *
     * @param mixed $url The URL to vet, as it came in: a string, or a \Stringable (a PSR-7 URI),
     *                   read as its string. Anything else (an array from "url[]=", null from a
     *                   missing field, a number) is refused as REASON_SYNTAX, not a \TypeError, so
     *                   the one catch below covers whatever a client sends.
     * @param array $options
     *        - 'allowHttp' (bool, default FALSE): also allow http://. The request then travels in the
     *          clear; keep it off unless the target cannot speak https.
     *        - 'resolver' (callable|null): fn(string $host): array — every IP address of $host (A and
     *          AAAA), as strings; [] when it has none. $host is the ASCII, lowercased host without
     *          its trailing dot. NULL: the DNS, as above.
     *        - 'ports' (list<int>|null, default NULL): the only ports allowed, e.g. [443]; NULL
     *          allows 1-65535.
     *        - 'allowedRanges' (list<string>, default []): addresses and CIDR blocks accepted
     *          although not public, for internal services of YOUR OWN that are reached by name
     *          (["10.20.0.0/16"]). Never fill it from user input.
     * @return array{url: string, scheme: string, host: string, port: int, ips: list<string>, curlResolve: list<string>}
     *         'url': the URL to request, rebuilt from the checked parts — lowercase scheme and host,
     *         the port only when it is not the default, no fragment ("https://example.com/a?b=1").
     *         'scheme': "https" or "http". 'host': the ASCII host, without brackets for IPv6.
     *         'port': the port to connect to. 'ips': the vetted addresses, canonical, without
     *         duplicates. 'curlResolve': the CURLOPT_RESOLVE entries that pin 'host':'port' to
     *         'ips' ("example.com:443:93.184.215.14,[2606:2800:21f:cb07:6820:80da:af6b:8b2c]"); []
     *         when the host is a literal address, which involves no DNS.
     *
     * @throws UnsafeUrlException When the URL is refused; getReason() says why (one of its REASON_*
     *         constants). Expected for user input: catch it and refuse the URL.
     * @throws \InvalidArgumentException On a mistake of the caller: an unknown option, an option of
     *         the wrong type or shape, a resolver that returns something other than an array.
     */
    public static function resolvePublicUrl(mixed $url, array $options = []): array {
        $config = self::ssrfOptions($options);

        if ($url instanceof \Stringable) {
            $url = (string) $url;   // as the former string parameter took it (outside strict_types)
        }
        if (!is_string($url)) {
            throw new UnsafeUrlException('The URL must be a string; ' . get_debug_type($url) . ' given.', UnsafeUrlException::REASON_SYNTAX);
        }
        if (preg_match('#^([A-Za-z][A-Za-z0-9+.\-]*)://([^/?\#]*)(.*)$#sD', $url, $parts) !== 1) {
            throw new UnsafeUrlException('The URL must be absolute: scheme://host/path.', UnsafeUrlException::REASON_SYNTAX);
        }
        [, $scheme, $authority, $rest] = $parts;

        // The rest must be plain ASCII already; the authority may still hold an IDN host, but no
        // space, control character or backslash, which parsers read differently.
        if (preg_match('/[^\x21-\x7E]|\\\\/', $rest) === 1 || preg_match('/[\x00-\x20\x7F]|\\\\/', $authority) === 1) {
            throw new UnsafeUrlException(
                'The URL must not contain spaces, control characters, backslashes or (outside the host) non-ASCII characters; percent-encode the path and query.',
                UnsafeUrlException::REASON_SYNTAX
            );
        }

        $scheme = strtolower($scheme);
        $allowedSchemes = $config['allowHttp'] ? ['https', 'http'] : ['https'];
        if (!in_array($scheme, $allowedSchemes, true)) {
            throw new UnsafeUrlException(
                'Only ' . implode(' and ', $allowedSchemes) . ' URLs are allowed.',
                UnsafeUrlException::REASON_SCHEME
            );
        }

        if (str_contains($authority, '@')) {
            throw new UnsafeUrlException('The URL must not carry credentials (user:password@host).', UnsafeUrlException::REASON_USERINFO);
        }

        [$host, $isIpv6, $port] = self::splitAuthority($authority, $scheme === 'https' ? 443 : 80);
        if ($config['ports'] !== null && !in_array($port, $config['ports'], true)) {
            throw new UnsafeUrlException("Port {$port} is not allowed.", UnsafeUrlException::REASON_PORT);
        }

        $isLiteral = $isIpv6 || filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false;
        if ($isLiteral) {
            $found = [$host];
        } else {
            self::checkHostName($host);
            $found = $config['resolver'] !== null ? ($config['resolver'])($host) : self::resolveHostAddresses($host);
            if (!is_array($found)) {
                throw new \InvalidArgumentException(
                    'HTTP::resolvePublicUrl(): the resolver must return an array of IP addresses, got ' . get_debug_type($found) . '.'
                );
            }
        }

        $ips = [];
        foreach ($found as $address) {
            if (!is_string($address) || filter_var($address, FILTER_VALIDATE_IP) === false) {
                throw new UnsafeUrlException("The host '{$host}' did not resolve to IP addresses.", UnsafeUrlException::REASON_DNS);
            }
            $canonical = (string) inet_ntop((string) inet_pton($address));
            if (!self::isPublicIp($canonical) && !self::isTrustedProxy($canonical, $config['allowedRanges'])) {
                // The address itself stays out of the message: shown to whoever typed the URL, it
                // would map internal names to internal addresses.
                throw new UnsafeUrlException(
                    $isLiteral
                        ? 'The URL names an address that is not public.'
                        : "The host '{$host}' resolves to an address that is not public.",
                    UnsafeUrlException::REASON_ADDRESS
                );
            }
            $ips[$canonical] = true;
        }
        if ($ips === []) {
            throw new UnsafeUrlException("The host '{$host}' could not be resolved.", UnsafeUrlException::REASON_DNS);
        }
        $ips = array_keys($ips);
        // array_keys() turns a numeric-looking key into an int; no IP is one, but be explicit.
        $ips = array_map('strval', $ips);

        $fragment = strpos($rest, '#');
        if ($fragment !== false) {
            $rest = substr($rest, 0, $fragment);
        }
        if ($rest === '' || $rest[0] === '?') {
            $rest = '/' . $rest;
        }
        $defaultPort = $scheme === 'https' ? 443 : 80;
        $urlHost = $isIpv6 ? '[' . $host . ']' : $host;

        $curlResolve = [];
        if (!$isLiteral) {
            $pinned = array_map(static fn (string $ip): string => str_contains($ip, ':') ? '[' . $ip . ']' : $ip, $ips);
            $curlResolve[] = $host . ':' . $port . ':' . implode(',', $pinned);
        }

        return [
            'url'         => $scheme . '://' . $urlHost . ($port !== $defaultPort ? ':' . $port : '') . $rest,
            'scheme'      => $scheme,
            'host'        => $host,
            'port'        => $port,
            'ips'         => $ips,
            'curlResolve' => $curlResolve,
        ];
    }

    /**
     * The options of resolvePublicUrl(), validated and with their defaults.
     *
     * @return array{allowHttp: bool, resolver: callable|null, ports: list<int>|null, allowedRanges: list<string>}
     * @throws \InvalidArgumentException On an unknown option or a value of the wrong type or shape.
     */
    private static function ssrfOptions(array $options): array {
        $unknown = array_diff(array_map('strval', array_keys($options)), self::SSRF_OPTIONS);
        if ($unknown !== []) {
            throw new \InvalidArgumentException(
                'HTTP: unknown SSRF guard option(s) "' . implode('", "', $unknown) . '". Accepted: ' . implode(', ', self::SSRF_OPTIONS) . '.'
            );
        }

        $allowHttp = $options['allowHttp'] ?? false;
        if (!is_bool($allowHttp)) {
            throw new \InvalidArgumentException('HTTP: the SSRF guard option "allowHttp" must be a bool.');
        }

        $resolver = $options['resolver'] ?? null;
        if ($resolver !== null && !is_callable($resolver)) {
            throw new \InvalidArgumentException('HTTP: the SSRF guard option "resolver" must be a callable.');
        }

        $ports = $options['ports'] ?? null;
        if ($ports !== null) {
            if (!is_array($ports) || $ports === []) {
                throw new \InvalidArgumentException('HTTP: the SSRF guard option "ports" must be a non-empty list of ports, or NULL.');
            }
            foreach ($ports as $allowed) {
                if (!is_int($allowed) || $allowed < 1 || $allowed > 65535) {
                    throw new \InvalidArgumentException('HTTP: every SSRF guard "ports" entry must be an int from 1 to 65535.');
                }
            }
            $ports = array_values($ports);
        }

        $ranges = $options['allowedRanges'] ?? [];
        if (!is_array($ranges)) {
            throw new \InvalidArgumentException('HTTP: the SSRF guard option "allowedRanges" must be a list of addresses and CIDR blocks.');
        }
        foreach ($ranges as $range) {
            // A range is well-formed exactly when its own network address is inside it.
            if (!is_string($range) || !self::ipInRange(explode('/', $range, 2)[0], $range)) {
                throw new \InvalidArgumentException(
                    'HTTP: every SSRF guard "allowedRanges" entry must be an IP address or a CIDR block, got '
                    . (is_string($range) ? "'" . addcslashes($range, "\0..\37\177") . "'" : get_debug_type($range)) . '.'
                );
            }
        }

        return ['allowHttp' => $allowHttp, 'resolver' => $resolver, 'ports' => $ports, 'allowedRanges' => array_values($ranges)];
    }

    /**
     * The host and port of a URL authority that holds no userinfo.
     *
     * @return array{0: string, 1: bool, 2: int} The host (ASCII, lowercased, without a trailing dot;
     *         an IPv6 literal canonical and without brackets), whether it is an IPv6 literal, and
     *         the port.
     * @throws UnsafeUrlException On a malformed host or port.
     */
    private static function splitAuthority(string $authority, int $defaultPort): array {
        $portText = null;
        if (str_starts_with($authority, '[')) {
            if (preg_match('/^\[([0-9A-Fa-f:.]+)\](?::(.*))?$/sD', $authority, $match) !== 1
                || filter_var($match[1], FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) === false
            ) {
                throw new UnsafeUrlException('The host is not a valid IPv6 literal (zones are not accepted).', UnsafeUrlException::REASON_HOST);
            }
            $host = (string) inet_ntop((string) inet_pton($match[1]));
            $isIpv6 = true;
            $portText = $match[2] ?? null;
        } else {
            $colon = strrpos($authority, ':');
            $host = $colon === false ? $authority : substr($authority, 0, $colon);
            $portText = $colon === false ? null : substr($authority, $colon + 1);
            if (str_contains($host, ':') || str_contains($host, '[') || str_contains($host, ']')) {
                throw new UnsafeUrlException('The host is not valid (an IPv6 address must be in brackets).', UnsafeUrlException::REASON_HOST);
            }
            $isIpv6 = false;

            if (preg_match('/[^\x21-\x7E]/', $host) === 1) {
                if (!function_exists('idn_to_ascii')) {
                    throw new UnsafeUrlException('An internationalized host needs ext-intl; pass it in punycode (xn--...).', UnsafeUrlException::REASON_HOST);
                }
                $ascii = idn_to_ascii($host, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46);
                if (!is_string($ascii) || $ascii === '' || preg_match('/[^\x21-\x7E]/', $ascii) === 1) {
                    throw new UnsafeUrlException('The internationalized host is not valid.', UnsafeUrlException::REASON_HOST);
                }
                $host = $ascii;
            }

            $host = strtolower($host);
            if (str_ends_with($host, '.')) {
                $host = substr($host, 0, -1);
            }
            if ($host === '') {
                throw new UnsafeUrlException('The URL has no host.', UnsafeUrlException::REASON_HOST);
            }
        }

        if ($portText === null) {
            return [$host, $isIpv6, $defaultPort];
        }
        if ($portText === '' || strlen($portText) > 5 || !ctype_digit($portText) || (int) $portText < 1 || (int) $portText > 65535) {
            throw new UnsafeUrlException('The port must be a number from 1 to 65535.', UnsafeUrlException::REASON_PORT);
        }

        return [$host, $isIpv6, (int) $portText];
    }

    /**
     * Refuses a host NAME that must not be resolved: a numeric form some parser reads as an IPv4
     * address, a name that is not LDH, and the localhost names.
     *
     * @param string $host ASCII, lowercased, without a trailing dot, not a dotted-quad IPv4 address.
     * @throws UnsafeUrlException
     */
    private static function checkHostName(string $host): void {
        $labels = explode('.', $host);
        $last = $labels[count($labels) - 1];
        // The WHATWG "ends in a number" rule: such a host is parsed as an IPv4 address, in decimal,
        // octal or hex, whole or in parts — and no top-level domain is numeric.
        if ($last !== '' && (ctype_digit($last) || preg_match('/^0x[0-9a-f]*$/D', $last) === 1)) {
            throw new UnsafeUrlException(
                'A numeric host must be a dotted-quad IPv4 address (forms such as 2130706433 or 0x7f.1 are read as addresses).',
                UnsafeUrlException::REASON_HOST
            );
        }

        if (strlen($host) > 253) {
            throw new UnsafeUrlException('The host is longer than 253 characters.', UnsafeUrlException::REASON_HOST);
        }
        foreach ($labels as $label) {
            $length = strlen($label);
            if ($length === 0 || $length > 63 || $label[0] === '-' || $label[$length - 1] === '-'
                || strspn($label, 'abcdefghijklmnopqrstuvwxyz0123456789-_') !== $length
            ) {
                throw new UnsafeUrlException("The host '{$host}' is not a valid host name.", UnsafeUrlException::REASON_HOST);
            }
        }

        if ($host === 'localhost' || str_ends_with($host, '.localhost')) {
            throw new UnsafeUrlException('localhost names are refused.', UnsafeUrlException::REASON_HOST);
        }
    }

    /**
     * The default resolver of resolvePublicUrl(): the A and AAAA records of the absolute name.
     *
     * @return list<string>
     */
    private static function resolveHostAddresses(string $host): array {
        if (!function_exists('dns_get_record')) {
            return [];
        }

        $ips = [];
        foreach ([DNS_A => ['A', 'ip'], DNS_AAAA => ['AAAA', 'ipv6']] as $type => [$name, $field]) {
            // The final dot makes the name absolute: the resolver must not try it inside its own
            // search domains.
            $records = @dns_get_record($host . '.', $type);
            foreach (is_array($records) ? $records : [] as $record) {
                if (($record['type'] ?? null) === $name && is_string($record[$field] ?? null)) {
                    $ips[] = $record[$field];
                }
            }
        }

        return $ips;
    }

    /** An address as 16 bytes, IPv4 mapped into ::ffff:0:0/96; NULL for anything else. */
    private static function ipAs16Bytes(string $ip): ?string {
        $ip = trim($ip);
        if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return null;
        }
        $packed = inet_pton($ip);
        if ($packed === false) {
            return null;
        }

        return strlen($packed) === 4 ? str_repeat("\0", 10) . "\xff\xff" . $packed : $packed;
    }

    /**
     * The entries of a trusted-proxy setting, trimmed, empty ones dropped.
     *
     * @param string|array<int, string>|null $trustedProxies
     * @return array<int, string>
     */
    private static function proxyRanges(string|array|null $trustedProxies): array {
        if ($trustedProxies === null) {
            return [];
        }
        $entries = is_string($trustedProxies) ? explode(',', $trustedProxies) : $trustedProxies;

        $ranges = [];
        foreach ($entries as $entry) {
            if (is_string($entry) && trim($entry) !== '') {
                $ranges[] = trim($entry);
            }
        }

        return $ranges;
    }

    /** @param array<int, string> $ranges IPs and CIDR blocks; "*" is handled by the caller. */
    private static function isTrustedProxy(string $ip, array $ranges): bool {
        foreach ($ranges as $range) {
            if (self::ipInRange($ip, $range)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Returns the language tag the client most prefers, from the Accept-Language request header.
     *
     * Entries are ranked by their RFC 9110 quality value, highest first; an entry with no "q"
     * parameter defaults to q=1. Ties keep the order they appear in the header. Entries with q=0
     * ("not acceptable"), the "*" wildcard, and anything that is not a well-formed language tag
     * are discarded. A "q" that is not a plain non-negative decimal (e.g. "q=abc", "q=1e999",
     * "q=-1", "q=NAN") makes its entry unusable and it is discarded too; a q above 1 is clamped
     * to 1. (is_numeric() used to accept "1e999", which became INF and outranked every q=1 entry,
     * and "q=9" did the same.)
     *
     * SECURITY: the result comes from a CLIENT-CONTROLLED header. It is validated for SHAPE only
     * (RFC 5646 grammar: alphabetic primary subtag, then alphanumeric subtags joined by '-'), and
     * NOT against any list of real locales — a well-formed tag naming a locale that does not exist
     * still passes. Treat it as untrusted input: never interpolate it straight into a file path,
     * an SQL statement or a shell command.
     *
     * @return string The preferred language tag, lower-cased (e.g. "pt-br", "en"). Falls back to
     *                "en" when the header is absent, empty, or holds no usable tag.
     */
    public static function getBrowserLanguage(): string {
        $fallback = 'en';

        $header = $_SERVER['HTTP_ACCEPT_LANGUAGE'] ?? '';
        if (!is_string($header) || trim($header) === '') {
            return $fallback;
        }

        $ranked = [];
        foreach (explode(',', $header) as $entry) {
            $params = explode(';', $entry);
            $tag = trim((string) array_shift($params));

            if (!preg_match('/^[A-Za-z]{1,8}(?:-[A-Za-z0-9]{1,8})*$/', $tag)) {
                continue;
            }

            $quality = 1.0;
            foreach ($params as $param) {
                [$name, $value] = array_pad(explode('=', $param, 2), 2, '');
                if (Str::strToLower(trim($name)) !== 'q') {
                    continue;
                }
                $value = trim($value);
                $quality = preg_match('/^\d+(?:\.\d+)?$/', $value) === 1 ? min(1.0, (float) $value) : null;
                break;
            }

            // q=0 explicitly means "not acceptable"; null is a q we cannot read.
            if ($quality === null || $quality <= 0) {
                continue;
            }

            $ranked[] = ['tag' => Str::strToLower($tag), 'q' => $quality];
        }

        if (empty($ranked)) {
            return $fallback;
        }

        // PHP >= 8.0 sorts are stable, so equal q values keep their header order.
        usort($ranked, static fn(array $a, array $b): int => $b['q'] <=> $a['q']);

        return $ranked[0]['tag'];
    }

    /**
     * Outputs $data as JSON (or XML) and TERMINATES the script.
     *
     * This method NEVER returns to its caller: every branch ends in exit(0) — or throws, see below.
     *
     * Conversion rules, applied in order:
     *  - bool          → echoes "1" or "0", with no Content-Type, then exits.
     *  - null or ''    → exits with no output at all.
     *  - array/object  → JSON (or XML when $asXml), with the matching Content-Type. An object is
     *                    encoded the way json_encode() sees it: public properties, or whatever
     *                    jsonSerialize() returns. The XML form follows Parser::arrayToXml()'s rules.
     *  - a STRING holding a JSON object/array → as JSON it is echoed VERBATIM (re-encoding it would
     *                    turn an integer beyond PHP_INT_MAX into a float); as XML it is decoded first.
     *  - a STRING holding a JSON scalar → decoded, then echoed raw like any other scalar.
     *  - anything else (int, float, a string that is not JSON) → echoed raw, with no Content-Type.
     *
     * Invalid UTF-8 in the data is replaced with U+FFFD. It used to make json_encode() return
     * false, and the response went out as an EMPTY 200 under an application/json Content-Type.
     *
     * The Content-Type header is only sent when this script has not already set one (see
     * isHeaderPresent()) and the headers have not already gone out. Under the CLI SAPI
     * headers_list() is always empty, so it is always "sent" — where header() is itself a no-op.
     *
     * @param mixed $data The data to be output.
     * @param bool $asXml Output the data as XML instead of JSON. Only affects the array/object
     *                    branch; a scalar is echoed raw either way.
     *
     * @return void Declared for signature completeness only — this method always exits.
     *
     * @throws \JsonException When the data cannot be expressed as JSON at all (NAN/INF, a
     *                        recursive structure, nesting deeper than 512) — nothing is output.
     * @throws \InvalidArgumentException From Parser::arrayToXml() in the XML branch (e.g. a
     *                                   recursive structure) — nothing is output.
     */
    public static function resolveAndExit(mixed $data, bool $asXml = false): void {
        if (is_bool($data)) {
            echo (int) $data;
            exit(0);
        }
        if ($data === null || $data === '') {
            exit(0);
        }

        $isJsonContainer = is_string($data)
            && in_array(substr(ltrim($data), 0, 1), ['{', '['], true)
            && Validator::validateJson($data);

        if (is_array($data) || is_object($data) || $isJsonContainer) {
            // Rendered in full BEFORE any header or byte goes out, so a failure leaves the response
            // untouched for the caller's error handling.
            if (!$asXml) {
                $body = $isJsonContainer
                    ? trim($data)
                    : json_encode($data, JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR);
                self::sendContentTypeOnce('application/json; charset=utf-8');
            } else {
                if ($isJsonContainer) {
                    $data = json_decode($data, true, 512, JSON_BIGINT_AS_STRING);
                }
                $xml = null;
                Parser::arrayToXml($data, $xml);
                // asXML(), not __toString(): __toString() yields the element's TEXT content,
                // which for a container element is the empty string.
                $body = $xml->asXML();
                $xml = null;
                self::sendContentTypeOnce('application/xml; charset=utf-8');
            }

            echo $body;
            exit(0);
        }

        // Validator::validateJson() takes ?string: probing a non-string here is a TypeError.
        if (is_string($data) && Validator::validateJson($data)) {
            $data = json_decode($data, true);
        }

        echo is_bool($data) ? (int) $data : $data;
        exit(0);
    }

    /**
     * Sends a Content-Type header unless one is already set or the headers are already out.
     *
     * @param string $type The header value.
     */
    private static function sendContentTypeOnce(string $type): void {
        if (headers_sent() || self::isHeaderPresent('Content-Type') !== false) {
            return;
        }

        header('Content-Type: ' . $type);
    }
}
