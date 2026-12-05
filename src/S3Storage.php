<?php

namespace VD\PHPHelper;

use Aws\S3\S3Client;
use Aws\Exception\AwsException;

/**
 * Class S3Storage
 *
 * Utility service for integrating with Amazon S3 using the AWS SDK for PHP.
 * Implements an internal singleton of the S3Client with "no-op" behaviour.
 *
 * Features:
 * - File upload (with extension and Content‑Type validation).
 * - Download (save to disk or return in-memory content).
 * - Object listing (with optional MIME via HeadObject).
 * - Reset of the internal state (reinitialises the client).
 * - Register and query the class default bucket; you may override the bucket
 *   via method parameters.
 * - Query the class default region.
 * - Point the client at a custom S3-compatible endpoint (MinIO, Ceph, LocalStack …)
 *   via setEndpoint(), with path-style addressing handled by setUsePathStyleEndpoint().
 * - Cloudflare R2 through its S3 API host (setEndpoint(), or the SDK's own AWS_ENDPOINT_URL_S3 /
 *   AWS_ENDPOINT_URL / endpoint_url configuration; region "auto"): copy(), move() and rename()
 *   leave out the checksum algorithm that R2 does not support on CopyObject, and guard a
 *   no-overwrite copy with R2's cf-copy-destination-if-none-match header instead of the standard
 *   If-None-Match. See setCopyChecksumAlgorithm() for other services with the same limitation.
 * - Bucket creation.
 * - Presigned GET and PUT URLs (the PUT can bind its Content-Type and metadata), built locally.
 * - Multipart uploads whose parts the client uploads through presigned URLs: create, presign a
 *   part, list the parts uploaded so far, complete, abort.
 * - upload() of a local file larger than one PutObject allows (5 GiB): streamed as a multipart
 *   upload (see setMultipartThreshold()).
 * - Removal of every version of one key on a versioned bucket, confirmed by listing the key
 *   again (deleteAllVersions()).
 * - Downloads bounded by a byte limit (download()'s $maxBytes).
 * - A hardened connection: no HTTP redirect followed (setFollowRedirects()), and the connection
 *   pinned to addresses the caller vetted (setPinnedAddresses()).
 * - Time bounds on every request (setTimeouts(), opt-in), and listings that cannot loop for ever
 *   (setMaxListPages(), and a check that every page moves forward).
 * - Not supported: S3 Express One Zone directory buckets and S3 on Outposts access point aliases
 *   (names ending in "--x-s3", "--xa-s3" or "--op-s3" are refused; see validateBucketName()).
 * - Read and replace an object's user metadata.
 * - Register and query the last error message.
 *
 * Return conventions:
 * - When S3 is disabled (no‑op), write/read methods return logical success
 *   (true) or benign values (empty string / empty array), without contacting AWS.
 *   No‑op is entered ONLY by calling setNoOperation(true). It is never enabled
 *   automatically.
 * - On errors, methods return false and populate getLastError(). "Error" here covers
 *   BOTH real AWS failures AND missing configuration — they are not distinguishable
 *   from the return value alone, only from the getLastError() text.
 *
 * Configuration is mandatory, and missing configuration is NOT no‑op:
 * - Without setKey() + setSecret(), every public method returns false (or [] / null per
 *   its own signature) with a "not configured" message in getLastError(). An unconfigured
 *   deployment therefore HARD-FAILS; it does not degrade gracefully. Call
 *   setNoOperation(true) if graceful degradation is what you want.
 * - A bucket is required per OPERATION, not per client: each method resolves the explicit
 *   $bucket you pass, falling back to the default registered with setBucket(). Registering
 *   a default is therefore optional as long as every call names its own bucket. A call that
 *   resolves to no bucket at all fails locally with "missing AWS_S3_BUCKET" and never
 *   reaches AWS.
 * - Buckets are NEVER created implicitly: upload() and copy() write to the bucket you name
 *   and fail (NoSuchBucket) if it does not exist. Call createBucket() explicitly. (They used
 *   to call createBucket() first, which cost a HeadBucket round-trip per call, made every
 *   upload need s3:ListBucket — a least-privilege PutObject-only key could not upload at
 *   all — and turned a typo'd bucket name into a new bucket holding your data.)
 *
 * Object keys are used VERBATIM, byte for byte, by every method: no leading '/' is stripped,
 * no '//' collapsed, no '\' converted and no '..' resolved — S3 treats all of them as
 * ordinary key characters, so "/a.pdf", "a.pdf" and "a//b/../c.pdf" are distinct objects.
 * (copy() used to strip a leading '/' from the source key only, so copying "/a.pdf" read the
 * DIFFERENT object "a.pdf" — and move() then deleted "/a.pdf".) A key never becomes a local
 * path: download()'s SAVE mode writes only to the path the caller spells out.
 *
 * Objects are written with NO ACL unless $options['ACL'] asks for one, i.e. they are private
 * (S3's default object ACL, and the only option once a bucket has ACLs disabled). Sending
 * 'ACL' => 'private' explicitly, as upload()/copy() used to, is redundant at best and, on a
 * bucket with Object Ownership = BucketOwnerEnforced (the default for new buckets since
 * April 2023), can be refused outright with AccessControlListNotSupported.
 */
class S3Storage
{
    /**
     * Characters allowed inside a single endpoint host label (see validateEndpointHost()).
     *
     * Underscore is included deliberately: it is not legal DNS, but a Docker-hosted MinIO
     * ("http://minio_1:9000") is the main reason setEndpoint() exists, and rejecting it would
     * break the option's primary use case to enforce a rule nothing here depends on.
     */
    private const HOST_LABEL_CHARS = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_';

    /**
     * $options keys upload() owns — each is derived from an upload() argument and validated.
     *
     * - Bucket:      resolved and validated by requireBucket().
     * - Key:         checked for the mandatory extension by hasExtension().
     * - SourceFile:  checked by is_file()/is_readable(), and ContentType is detected FROM it.
     * - Body:        unusable, not merely redundant — the SDK's sourceFile middleware
     *                overwrites Body with SourceFile, which upload() always sends, so a
     *                caller's Body is silently discarded.
     * - IfNoneMatch: derived from $overwrite.
     *
     * @var string[]
     */
    private const UPLOAD_RESERVED_OPTIONS = ['Bucket', 'Key', 'SourceFile', 'Body', 'IfNoneMatch'];

    /**
     * $options keys copy() owns — each is derived from a copy() argument and validated.
     *
     * - Bucket/Key:        the validated destination.
     * - CopySource:        built from the requireBucket()-validated $fromBucket and $fromKey.
     * - MetadataDirective: derived from $preserveMetadata.
     * - IfNoneMatch:       derived from $overwrite.
     *
     * @var string[]
     */
    private const COPY_RESERVED_OPTIONS = ['Bucket', 'Key', 'CopySource', 'MetadataDirective', 'IfNoneMatch'];

    /** $options keys presignedGetUrl() owns. @var string[] */
    private const PRESIGN_GET_RESERVED_OPTIONS = ['Bucket', 'Key'];

    /**
     * $options keys presignedPutRequest() owns: ContentType and Metadata are its own validated
     * arguments, and Body/SourceFile make no sense in a URL someone else uploads through.
     *
     * @var string[]
     */
    private const PRESIGN_PUT_RESERVED_OPTIONS = ['Bucket', 'Key', 'ContentType', 'Metadata', 'Body', 'SourceFile'];

    /** $options keys createMultipartUpload() owns. @var string[] */
    private const MULTIPART_CREATE_RESERVED_OPTIONS = ['Bucket', 'Key'];

    /**
     * $options keys setMetadata() owns: the copy-to-self is built from its own arguments, and
     * Metadata is the validated $metadata.
     *
     * @var string[]
     */
    private const SET_METADATA_RESERVED_OPTIONS = ['Bucket', 'Key', 'CopySource', 'MetadataDirective', 'Metadata'];

    /** The longest a SigV4 presigned URL may live: 7 days (S3 and R2 alike). */
    private const PRESIGN_MAX_SECONDS = 604800;

    /** S3's highest part number, and the most parts one multipart upload may have. */
    private const MAX_PART_NUMBER = 10000;

    /** The largest object one PutObject may store (5 GiB): upload()'s default multipart threshold. */
    private const PUT_OBJECT_MAX_BYTES = 5368709120;

    /** S3's smallest part (5 MiB, the last part excepted): the lowest setMultipartThreshold() accepts. */
    private const MULTIPART_MIN_PART_BYTES = 5242880;

    /**
     * Part size of upload()'s multipart uploads: 8 MiB, the AWS CLI's. The SDK raises it to
     * ceil(size / 10000) for a file that would otherwise need more than 10,000 parts. Every part
     * but the last has this same size, which Cloudflare R2 requires.
     */
    private const MULTIPART_PART_BYTES = 8388608;

    /**
     * Default of setMaxListPages(): the most pages one listing call follows (100,000 pages of up
     * to 1000 keys: 100 million keys).
     */
    private const DEFAULT_MAX_LIST_PAGES = 100000;

    /**
     * MaxKeys of deleteAllVersions()'s ListObjectVersions requests: S3's default and largest page,
     * sent explicitly, so a page holding more entries than this is a server that did not honour it.
     */
    private const VERSION_LIST_MAX_KEYS = 1000;

    /**
     * The listings deleteAllVersions() makes after its deletion pass, each from the start of the key,
     * to confirm that nothing of it is left; past the last one it returns false.
     */
    private const VERSION_DELETE_CONFIRMATIONS = 3;

    /** The most bytes of a service's text getLastError() keeps, before escaping (see oneLine()). */
    private const SERVICE_TEXT_MAX_BYTES = 512;

    /**
     * Bucket-name suffixes the SDK's endpoint rules send somewhere other than the bucket of the
     * configured endpoint, refused by validateBucketName() (see there), with what they name.
     *
     * @var array<string, string>
     */
    private const UNSUPPORTED_BUCKET_SUFFIXES = [
        '--x-s3'  => 'an S3 Express One Zone directory bucket; directory buckets are not supported',
        '--xa-s3' => 'an access point of an S3 Express One Zone directory bucket; directory buckets are not supported',
        '--op-s3' => 'an S3 on Outposts access point alias, which the SDK sends to an Outposts host of its own; Outposts are not supported',
    ];

    /** S3's limit on user metadata: the bytes of every key and value together. */
    private const USER_METADATA_MAX_BYTES = 2048;

    /**
     * System headers setMetadata() carries over from the object's HeadObject, because
     * MetadataDirective=REPLACE replaces them too: without them a copy-to-self would come out as
     * binary/octet-stream with no Cache-Control or Content-Disposition.
     *
     * @var string[]
     */
    private const PRESERVED_SYSTEM_HEADERS = [
        'ContentType', 'CacheControl', 'ContentDisposition', 'ContentEncoding', 'ContentLanguage', 'WebsiteRedirectLocation',
    ];

    /** The setCopyChecksumAlgorithm() value that selects the automatic default. */
    private const COPY_CHECKSUM_AUTO = 'auto';

    /**
     * The values S3 defines for CopyObject's ChecksumAlgorithm (x-amz-checksum-algorithm): the
     * ChecksumAlgorithm enum of the installed SDK's S3 API model (aws-sdk-php 3.388), which is
     * also the list in AWS's CopyObject reference. The SDK does not enforce that enum itself, so
     * anything outside it would go on the wire exactly as given.
     *
     * @var string[]
     */
    private const COPY_CHECKSUM_ALGORITHMS = [
        'CRC32', 'CRC32C', 'SHA1', 'SHA256', 'CRC64NVME', 'SHA512', 'MD5', 'XXHASH64', 'XXHASH3', 'XXHASH128',
    ];

    /**
     * Cloudflare R2's header for a CopyObject that must not replace an existing destination
     * (https://developers.cloudflare.com/r2/api/s3/extensions/, in beta). copy() sends it with
     * the value '*' in place of the standard If-None-Match on an R2 S3 API endpoint.
     */
    private const R2_COPY_DESTINATION_IF_NONE_MATCH = 'cf-copy-destination-if-none-match';

    /** Name of the per-command middleware that adds R2_COPY_DESTINATION_IF_NONE_MATCH. */
    private const R2_COPY_DESTINATION_MIDDLEWARE = 'vdphphelper.r2_copy_destination_if_none_match';

    /** Name of the per-command middleware of a download() bounded by $maxBytes (see getObjectLimited()). */
    private const DOWNLOAD_LIMIT_MIDDLEWARE = 'vdphphelper.download_limit';

    /**
     * Host suffix of Cloudflare R2's S3 API: <account>.r2.cloudflarestorage.com, and the
     * jurisdiction hosts such as <account>.eu.r2.cloudflarestorage.com.
     */
    private const R2_S3_API_HOST_SUFFIX = '.r2.cloudflarestorage.com';

    /**
     * Singleton instance of the S3 client.
     *
     * Initialised on demand in getClient(). Null when the service is
     * disabled or has not yet been initialised.
     *
     * @var S3Client|null
     */
    private static ?S3Client $client = null;

    /**
     * Default S3 bucket name used by the service.
     *
     * - Can be dynamically overridden in method calls that accept
     *   $bucket as a parameter.
     * - Must follow S3 naming rules:
     *   - only lowercase letters, numbers, '.' and '-'
     *   - between 3 and 63 characters
     *   - must not be in IP format (e.g. 192.168.0.1)
     *
     * @var string|null
     */
    private static ?string $bucket = null;

    /**
     * Default S3 region used by the service.
     *
     * - Can be manually overridden at runtime through setRegion().
     * - Must be compatible with AWS supported regions
     *   (e.g. us-east-1, sa-east-1, eu-west-1).
     * - If null, the class may use a fallback region when creating the client.
     *
     * @var string|null
     */
    private static ?string $region = null;

    /**
     * Custom S3-compatible endpoint the client should address.
     *
     * - Null (the default) means "use the AWS endpoint the SDK derives from the region".
     * - When set, it is an absolute http(s) URL with a host, validated by setEndpoint().
     *
     * @var string|null
     */
    private static ?string $endpoint = null;

    /**
     * Explicit path-style addressing override, or null for the automatic default.
     *
     * Tri-state on purpose (see setUsePathStyleEndpoint()):
     * - null  -> automatic: path-style ON when a custom endpoint is set, OFF otherwise.
     * - true  -> force path-style (https://host/bucket/key).
     * - false -> force virtual-host style (https://bucket.host/key).
     *
     * @var bool|null
     */
    private static ?bool $usePathStyleEndpoint = null;

    /**
     * Checksum algorithm copy() asks CopyObject for, as given to setCopyChecksumAlgorithm().
     *
     * - 'auto' (the default) -> resolved per call from the sending client's endpoint.
     * - One of COPY_CHECKSUM_ALGORITHMS, upper-case ('SHA256', 'CRC32' …) -> sent on every copy.
     * - null -> none is sent.
     *
     * @var string|null
     */
    private static ?string $copyChecksumAlgorithm = self::COPY_CHECKSUM_AUTO;

    /**
     * Whether the SDK client follows HTTP redirects (see setFollowRedirects()). True is the SDK's
     * own default (Guzzle follows up to 5 redirects).
     *
     * @var bool
     */
    private static bool $followRedirects = true;

    /**
     * The CURLOPT_RESOLVE entries the connection is pinned to (see setPinnedAddresses()), or null
     * when the connection is not pinned.
     *
     * @var list<string>|null
     */
    private static ?array $pinnedAddresses = null;

    /**
     * Size above which upload() switches to a multipart upload (see setMultipartThreshold()), or
     * null for the default, PUT_OBJECT_MAX_BYTES.
     *
     * @var int|null
     */
    private static ?int $multipartThreshold = null;

    /**
     * The time bounds of every request (see setTimeouts()): seconds to connect, seconds for the
     * whole request, and the lowest transfer rate accepted (['bytes' => int, 'seconds' => int]);
     * null for none.
     */
    private static ?int $connectTimeout = null;

    /** @see $connectTimeout */
    private static ?int $totalTimeout = null;

    /** @var array{bytes: int, seconds: int}|null @see $connectTimeout */
    private static ?array $lowSpeed = null;

    /**
     * The most pages one listing call follows (see setMaxListPages()), or null for
     * DEFAULT_MAX_LIST_PAGES.
     *
     * @var int|null
     */
    private static ?int $maxListPages = null;

    /**
     * AWS access key used to authenticate requests to S3.
     *
     * - Can be manually defined through setKey().
     * - This value is sensitive and should never be exposed in logs or responses.
     *
     * @var string|null
     */
    private static ?string $key = null;

    /**
     * AWS secret key used together with the access key to authenticate requests.
     *
     * - Can be manually defined through setSecret().
     * - This value is highly sensitive and should never be exposed in logs or responses.
     *
     * @var string|null
     */
    private static ?string $secret = null;

    /**
     * Flag that forces the service to operate in "no-op" mode.
     *
     * When enabled, the class should avoid performing real operations against S3
     * and instead return safe logical responses according to each method contract.
     *
     * @var bool
     */
    private static bool $noOperation = false;

    /**
     * Last error message recorded by the service.
     *
     * Populated when a failure occurs in AWS operations (upload, download,
     * listing, client initialisation) and cleared on each getClient().
     *
     * @var string|null
     */
    private static ?string $lastError = null;

    /**
     * Debug flag in case future tests are needed.
     *
     * - Should not be enabled in production, as it may expose
     *   sensitive information.
     *
     * @var bool
     */
    private static bool $debug = false;

    /**
     * Private constructor to prevent direct instantiation.
     */
    private function __construct()
    {
        // prevent instantiation
    }

    /**
     * Resets the internal state of the S3 service.
     *
     * Effects:
     * - Sets the S3 client to null, forcing a new initialisation
     *   on the next call to getClient().
     * - Clears class variables.
     *
     * @return void
     */
    public static function reset(): void
    {
        self::$client = null;
        self::$bucket = null;
        self::$region = null;
        self::$endpoint = null;
        self::$usePathStyleEndpoint = null;
        self::$copyChecksumAlgorithm = self::COPY_CHECKSUM_AUTO;
        self::$followRedirects = true;
        self::$pinnedAddresses = null;
        self::$multipartThreshold = null;
        self::$connectTimeout = null;
        self::$totalTimeout = null;
        self::$lowSpeed = null;
        self::$maxListPages = null;
        self::$key = null;
        self::$secret = null;
        self::$noOperation = false;
        self::$lastError = null;
        self::$debug = false;
    }

    /**
     * Defines a custom S3-compatible endpoint (MinIO, Ceph, LocalStack, a private gateway …).
     *
     * - Pass null or an empty string to clear it and go back to the AWS endpoint the SDK
     *   derives from getRegion().
     * - The value must be an absolute http(s) URL including a host, with no query string or
     *   fragment. This is validated here BECAUSE THE SDK DOES NOT: handing the AWS SDK a
     *   malformed endpoint such as "not a url" is accepted silently (it becomes the relative
     *   "not%20a%20url"), producing a client that signs requests for a nonsense host instead
     *   of failing. A rejected value leaves the previous endpoint untouched.
     * - The HOST SHAPE is validated too, and for the same reason: parse_url() is not a
     *   validator. It parses "http://minio internal:9000" and "http://h\r\nX-Injected: 1"
     *   without complaint, and the RAW string — control characters and all — is what gets
     *   stored and baked into the client. Rejecting that here turns a config error the caller
     *   can still fix into a failure at the setter, instead of an unexplained failure on
     *   every later call. Accepted: a DNS hostname, an IPv4 address, or a bracketed IPv6
     *   literal ("http://[::1]:9000"). Underscores are allowed in a label — they are not
     *   legal DNS, but "http://minio_1:9000" is exactly what a Docker-hosted MinIO answers
     *   to, which is this option's main use case. Non-ASCII is rejected: the SDK does not
     *   punycode an IDN host, so pass it already encoded ("xn--mnchen-3ya.de").
     * - Userinfo ("https://user:pass@host") is rejected, and the rejection does not echo the
     *   value: S3 never authenticates that way, and the endpoint is quoted in error messages
     *   that end up in logs.
     * - A trailing slash is stripped for stable comparison; the path, if any, is preserved
     *   (some gateways expose S3 under a prefix).
     * - The scheme is stored lower-case ("HTTPS://host" becomes "https://host"): the SDK refuses
     *   an upper-case scheme as "not a valid URI" on every call. The host is kept as given; its
     *   case does not matter to DNS.
     * - Discards any cached S3 client, so the new endpoint takes effect on the next
     *   operation. The endpoint is baked into the client at construction; without this
     *   invalidation, a switch would keep addressing the PREVIOUS host — including sending
     *   this deployment's credentials there.
     * - Pairs with setUsePathStyleEndpoint(): by default, setting an endpoint switches the
     *   client to path-style addressing, which MinIO and most S3-compatible servers require.
     * - A Cloudflare R2 S3 API host (<account>.r2.cloudflarestorage.com, or a jurisdiction
     *   host such as <account>.eu.r2.cloudflarestorage.com) also makes copy() leave out its
     *   checksum algorithm, which R2 does not support on CopyObject (see
     *   setCopyChecksumAlgorithm()), and guard a no-overwrite copy with R2's
     *   cf-copy-destination-if-none-match header (see copy()).
     *
     * SECURITY: an "http://" endpoint transmits the request — including the Authorization
     * signature — in the clear. That is accepted here on purpose, because a local MinIO on
     * "http://127.0.0.1:9000" is the ordinary development case, but it is NOT safe across an
     * untrusted network: use https for any endpoint you do not control end to end.
     *
     * @param string|null $endpoint Absolute http(s) endpoint URL, or null/'' to use AWS.
     *
     * @return bool True if defined (or cleared) successfully; false on an invalid value
     *              (use getLastError() for details).
     */
    public static function setEndpoint(?string $endpoint): bool
    {
        $endpoint = trim($endpoint ?? '');
        if ($endpoint === '') {
            self::$endpoint = null;
            self::$client = null;
            return true;
        }

        $parts = parse_url($endpoint);

        // First, and without echoing the value: userinfo is the one part of an endpoint that
        // can hold a secret, and every other rejection message quotes the endpoint. S3
        // authenticates with the SigV4 key pair, so "user:pass@" is never meaningful here.
        if (is_array($parts) && (isset($parts['user']) || isset($parts['pass']))) {
            self::$lastError = "[AWS S3] setEndpoint(): The endpoint must not carry credentials (user:password@host); set them with setKey()/setSecret().";
            return false;
        }

        // Every message below quotes the value escaped: a raw CRLF would be a log injection in
        // whatever writes getLastError() out.
        $shown = addcslashes($endpoint, "\0..\37\177");

        if ($parts === false || empty($parts['host']) || !in_array(strtolower($parts['scheme'] ?? ''), ['http', 'https'], true)) {
            self::$lastError = "[AWS S3] setEndpoint(): The endpoint '{$shown}' must be an absolute http(s) URL including a host (e.g. https://minio.example.com:9000).";
            return false;
        }

        if (!empty($parts['query']) || !empty($parts['fragment'])) {
            self::$lastError = "[AWS S3] setEndpoint(): The endpoint '{$shown}' must not carry a query string or fragment.";
            return false;
        }

        // Spaces, control characters and DEL anywhere in the RAW value — which is what gets
        // stored, not parse_url()'s cleaned-up view of it. Deliberately checked AFTER the
        // scheme/host and query/fragment rules, so a plain "not a url" still reports the
        // specific complaint it always has rather than this generic one.
        if (preg_match('/[\x00-\x20\x7F]/', $endpoint) === 1) {
            self::$lastError = "[AWS S3] setEndpoint(): The endpoint '{$shown}' must not contain spaces or control characters.";
            return false;
        }

        $hostError = self::validateEndpointHost($parts['host']);
        if ($hostError !== null) {
            self::$lastError = "[AWS S3] setEndpoint(): {$hostError}";
            return false;
        }

        // The scheme was only lower-cased to CHECK it above; the SDK refuses "HTTPS://…" as "not
        // a valid URI" on every call, so store it lower-case. parse_url() took it from the
        // start of the trimmed value, so it is exactly the first strlen($parts['scheme']) bytes.
        $endpoint = strtolower($parts['scheme']) . substr($endpoint, strlen($parts['scheme']));

        self::$endpoint = rtrim($endpoint, '/');
        self::$client = null;
        return true;
    }

    /**
     * Applies the host-shape rules described in setEndpoint() to a parse_url() host.
     *
     * Accepts a DNS hostname, an IPv4 address, or a bracketed IPv6 literal. Implemented with
     * explode()/strspn() rather than one hostname regex ON PURPOSE, and the reason is not
     * style:
     * - The obvious pattern for this shape is /^([\w-]+\.)*[\w-]+$/ — nested quantifiers over
     *   overlapping classes, which backtracks catastrophically on a long non-matching host and
     *   would trade a config bug for a PCRE denial of service.
     * - '$' additionally matches BEFORE a trailing newline, so that same regex would accept
     *   "minio.internal\n" — reintroducing exactly the control-character hole this method
     *   exists to close.
     * strspn() scans linearly, has no anchors and no backtracking, so neither trap applies.
     *
     * @param string $host Host component as returned by parse_url() (never '').
     *
     * @return string|null Null when the host is usable; the error detail otherwise.
     */
    private static function validateEndpointHost(string $host): ?string
    {
        // IPv6 literal: parse_url() keeps the brackets ("http://[::1]:9000" -> "[::1]").
        if ($host[0] === '[') {
            $inner = substr($host, -1) === ']' ? substr($host, 1, -1) : '';
            if ($inner === '' || filter_var($inner, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) === false) {
                return "The endpoint host '{$host}' is not a valid IPv6 literal (expected e.g. http://[::1]:9000).";
            }

            return null;
        }

        if (strlen($host) > 253) {
            return "The endpoint host '{$host}' exceeds the 253-character DNS limit.";
        }

        // A single trailing dot is the legal FQDN root ("minio.internal.").
        $probe = substr($host, -1) === '.' ? substr($host, 0, -1) : $host;
        if ($probe === '') {
            return "The endpoint host '{$host}' is not a valid hostname or IP address.";
        }

        foreach (explode('.', $probe) as $label) {
            if (
                $label === ''
                || strlen($label) > 63
                || $label[0] === '-'
                || $label[strlen($label) - 1] === '-'
                || strspn($label, self::HOST_LABEL_CHARS) !== strlen($label)
            ) {
                return "The endpoint host '{$host}' is not a valid hostname or IP address.";
            }
        }

        return null;
    }

    /**
     * Returns the custom endpoint currently configured.
     *
     * @return string|null The endpoint, or null when the SDK's region-derived AWS endpoint is used.
     */
    public static function getEndpoint(): ?string
    {
        return self::$endpoint;
    }

    /**
     * Forces path-style addressing on or off, or restores the automatic default.
     *
     * This is a SEPARATE toggle rather than something implied by setEndpoint(), because the
     * two properties are genuinely independent and neither implication holds universally:
     * MinIO/Ceph/LocalStack need path-style, but other S3-compatible providers (DigitalOcean
     * Spaces, Wasabi) serve virtual-host style from a custom endpoint and break under
     * path-style. Implying it from the endpoint alone would leave those unusable with no way
     * out. The tri-state keeps the convenient default AND the escape hatch:
     * - null (default): path-style ON when a custom endpoint is set, OFF for real AWS — the
     *   right answer for the common MinIO case with no extra call, and the right answer for
     *   AWS, which has deprecated path-style for newer buckets.
     * - true/false: explicit, wins over the automatic rule in both directions.
     *
     * Discards any cached S3 client: addressing style is baked in at construction.
     *
     * @param bool|null $usePathStyleEndpoint True/false to force; null to restore the automatic default.
     *
     * @return void
     */
    public static function setUsePathStyleEndpoint(?bool $usePathStyleEndpoint): void
    {
        self::$usePathStyleEndpoint = $usePathStyleEndpoint;
        self::$client = null;
    }

    /**
     * Returns the RESOLVED addressing style that the next client will be built with.
     *
     * Resolves the tri-state described in setUsePathStyleEndpoint(): the explicit override
     * when one was set, otherwise "true when a custom endpoint is configured". It reports the
     * effective boolean, not whether an override is in place.
     *
     * @return bool True if the client uses path-style addressing; false for virtual-host style.
     */
    public static function getUsePathStyleEndpoint(): bool
    {
        return self::$usePathStyleEndpoint ?? (self::$endpoint !== null);
    }

    /**
     * Turns HTTP redirects on or off for every request the S3 client sends.
     *
     * - true (the default, and the state after reset()): the AWS SDK's own behaviour, which is
     *   Guzzle's: up to 5 redirects followed, to http and https.
     * - false: no redirect is followed, and an answer in the 3xx range (304 Not Modified aside)
     *   is an ERROR: the method returns false and getLastError() names the status and the
     *   Location. Without that, the SDK would read an unfollowed redirect as an empty success —
     *   an upload() answered with a 307 would report the object stored. Use it for an endpoint
     *   you vetted: a Location header is a new URL, to be vetted again (see
     *   HTTP::resolvePublicUrl()), never followed blindly. S3 itself does not redirect a
     *   correctly addressed request (a wrong region is answered with 301 PermanentRedirect, an
     *   error either way).
     *
     * setPinnedAddresses() turns redirects off by itself, whatever this says. Discards any cached
     * S3 client: the HTTP handler is baked in at construction.
     *
     * @param bool $follow False to never follow a redirect; true for the SDK's default.
     *
     * @return void
     */
    public static function setFollowRedirects(bool $follow): void
    {
        self::$followRedirects = $follow;
        self::$client = null;
    }

    /**
     * Whether the S3 client follows HTTP redirects: false after setFollowRedirects(false), and
     * while setPinnedAddresses() pins the connection.
     *
     * @return bool True when redirects are followed (the SDK's default); false otherwise.
     */
    public static function getFollowRedirects(): bool
    {
        return self::$followRedirects && self::$pinnedAddresses === null;
    }

    /**
     * Pins the connection to addresses the caller already vetted: every request goes to one of
     * them, and DNS is never asked for the host again (no DNS rebinding between the check and the
     * connection). The entries are CURLOPT_RESOLVE entries, exactly what HTTP::resolvePublicUrl()
     * returns in 'curlResolve':
     *
     *     $target = HTTP::resolvePublicUrl($endpoint, ['ports' => [443]]);   // throws UnsafeUrlException
     *     S3Storage::setEndpoint($target['url']);
     *     S3Storage::setPinnedAddresses($target['curlResolve']);
     *
     * Each entry is "host:port:address[,address…]": a host name (as setEndpoint() accepts one, not
     * an IP address), a port from 1 to 65535 and one or more IPv4 addresses or bracketed IPv6
     * addresses ("s3.example.com:443:203.0.113.9,[2001:db8::9]"). The host is stored lowercase.
     * Anything else is refused — curl's "+host" and "-host" forms, "*" as host, a host:port given
     * twice — and so is a non-array value. A refused call returns false and keeps the previous pins.
     *
     * While pinned, for every request:
     * - its host:port must be one of the pinned entries, or the request is REFUSED before any
     *   connection (false, with getLastError() naming the host:port). The one host that needs no
     *   entry is the setEndpoint() host:port when it is a literal IP address ("http://10.0.0.5:9000"):
     *   no DNS is involved (resolvePublicUrl() returns no entry for one). Any OTHER literal
     *   address is refused like an unpinned name. Mind the addressing style: virtual-host style
     *   sends to "<bucket>.<host>", which needs its own entry; path-style (the default with
     *   setEndpoint()) sends to the endpoint's host.
     * - the connection is made by cURL with CURLOPT_RESOLVE, and only by cURL: Guzzle's PHP-stream
     *   handler (which it picks for streamed responses, and when ext-curl is missing) cannot pin
     *   and is never used. Without ext-curl, every method returns false. download()'s
     *   "DOWNLOAD_STREAM" mode therefore receives the whole object before relaying it (into
     *   php://temp, which spills to disk; bound it with $maxBytes).
     * - what a request carries in its own '@http' options (an $options['@http'] of upload(),
     *   copy() …) cannot loosen this: its 'curl' options are DISCARDED (only the pinned
     *   CURLOPT_RESOLVE and setTimeouts()' low-speed limit are set), and so are a 'handler', which
     *   would replace the whole cURL stack, and a 'verify' (TLS verification stays on); the
     *   timeouts of setTimeouts() win over its own.
     * - no proxy is used, not even one named by the environment (http_proxy, https_proxy …): a
     *   proxy would resolve the host itself.
     * - no redirect is followed and a 3xx answer is an error, as with setFollowRedirects(false).
     * TLS verification stays as the SDK sets it (on): the certificate is checked against the HOST
     * NAME, so a pinned https connection still proves it reached that host. S3 Express One Zone,
     * whose session credentials the SDK would fetch through a client of its own, is off (see
     * validateBucketName()).
     *
     * Pass null to unpin (the state after reset()). An EMPTY array is not "unpinned": it pins no
     * name, so only a literal-address endpoint is reached — which is what resolvePublicUrl()'s []
     * for a literal-address URL means. Discards any cached S3 client.
     *
     * @param array|null $resolve CURLOPT_RESOLVE entries (list of strings), or null to unpin.
     *
     * @return bool True when set (or cleared); false on an invalid entry (getLastError()).
     */
    public static function setPinnedAddresses(?array $resolve): bool
    {
        if ($resolve === null) {
            self::$pinnedAddresses = null;
            self::$client = null;
            return true;
        }

        $entries = [];
        $hostPorts = [];
        foreach ($resolve as $index => $entry) {
            $at = 'Entry ' . var_export($index, true);
            if (!is_string($entry)) {
                self::$lastError = "[AWS S3] setPinnedAddresses(): {$at} must be a string 'host:port:address[,address…]', got " . get_debug_type($entry) . '. Nothing was changed.';
                return false;
            }

            $error = null;
            $parsed = self::parsePinnedAddress($entry, $error);
            if ($parsed === null) {
                $shown = addcslashes($entry, "\0..\37\177");
                self::$lastError = "[AWS S3] setPinnedAddresses(): {$at} ('{$shown}') is not a CURLOPT_RESOLVE entry 'host:port:address[,address…]' (IPv6 addresses in brackets), as HTTP::resolvePublicUrl() returns in 'curlResolve': {$error} Nothing was changed.";
                return false;
            }

            [$hostPort, $normalised] = $parsed;
            if (isset($hostPorts[$hostPort])) {
                self::$lastError = "[AWS S3] setPinnedAddresses(): {$at} pins '{$hostPort}' a second time; give every address of a host:port in ONE entry. Nothing was changed.";
                return false;
            }
            $hostPorts[$hostPort] = true;
            $entries[] = $normalised;
        }

        self::$pinnedAddresses = $entries;
        self::$client = null;
        return true;
    }

    /**
     * The CURLOPT_RESOLVE entries the connection is pinned to (hosts lowercase).
     *
     * @return list<string>|null The entries ([] pins nothing: only literal-address hosts are
     *                           reached); null when the connection is not pinned.
     */
    public static function getPinnedAddresses(): ?array
    {
        return self::$pinnedAddresses;
    }

    /**
     * Parses one setPinnedAddresses() entry.
     *
     * @param string      $entry The entry, "host:port:address[,address…]".
     * @param string|null $error Set to what is wrong when the entry is refused.
     *
     * @return array{0: string, 1: string}|null ["host:port", the entry with its host lowercased];
     *                                          null when refused.
     */
    private static function parsePinnedAddress(string $entry, ?string &$error): ?array
    {
        // First: validateEndpointHost()'s message quotes the host as is, and getLastError() is
        // written to logs (setEndpoint() runs the same check before it, for the same reason).
        if (preg_match('/[\x00-\x20\x7F]/', $entry) === 1) {
            $error = 'it contains spaces or control characters.';
            return null;
        }
        if (preg_match('/^([^:\[\]]+):([0-9]{1,5}):([^:].*)$/sD', $entry, $m) !== 1) {
            $error = 'it does not have the shape host:port:addresses.';
            return null;
        }
        [, $host, $port, $addresses] = $m;

        $hostError = self::validateEndpointHost($host);
        if ($hostError !== null) {
            $error = $hostError;
            return null;
        }
        if (filter_var($host, FILTER_VALIDATE_IP) !== false) {
            $error = 'the host is an IP address, which involves no DNS and needs no pin.';
            return null;
        }

        if ($port[0] === '0' || (int) $port > 65535) {
            $error = 'the port must be from 1 to 65535, without leading zeros.';
            return null;
        }

        foreach (explode(',', $addresses) as $address) {
            $valid = strlen($address) > 2 && $address[0] === '[' && $address[strlen($address) - 1] === ']'
                ? filter_var(substr($address, 1, -1), FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false
                : filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false;
            if (!$valid) {
                $error = 'every address must be an IPv4 address or a bracketed IPv6 address ([2001:db8::1]).';
                return null;
            }
        }

        $host = strtolower($host);

        return [$host . ':' . $port, $host . ':' . $port . ':' . $addresses];
    }

    /**
     * The HTTP handler the S3 client is built with when the connection is hardened (see
     * setFollowRedirects() and setPinnedAddresses()), or null to keep the SDK's default.
     *
     * Every request goes through it, whatever its per-command '@http' options say:
     * - 'allow_redirects' is forced to false, and a 3xx response other than 304 is turned into a
     *   rejection (the SDK would otherwise read it as an empty, successful Result);
     * - the setTimeouts() bounds are forced over the request's own;
     * - when pinned: a request whose host:port is not pinned is rejected before connecting — a
     *   literal address only passes when it is the setEndpoint() host:port; then
     *   pinnedRequestOptions() leaves only what pins the request (its 'curl' options replaced,
     *   its 'handler' and 'verify' dropped, no proxy); and the transport is cURL only (the
     *   multi handler, with the single-request handler for synchronous calls): no PHP-stream
     *   handler, which would resolve the host through DNS.
     *
     * A rejection is the array the SDK expects from an HTTP handler, with no response, so the SDK
     * raises an AwsException that the calling method reports in getLastError().
     *
     * @return callable|null The handler, or null when neither redirects are off nor the connection pinned.
     */
    private static function connectionHandler(): ?callable
    {
        $pins = self::$pinnedAddresses;
        if ($pins === null && self::$followRedirects) {
            return null;
        }

        $timeouts = self::timeoutOptions();
        $lowSpeedCurl = $timeouts['curl'] ?? [];
        unset($timeouts['curl']);

        // The setEndpoint() host:port when it is a literal address: the one host a pinned
        // connection reaches without an entry. Canonical form, so "[::1]" and "[0:0::1]" agree.
        $endpointLiteral = null;
        if (self::$endpoint !== null) {
            $parts = parse_url(self::$endpoint);
            $endpointHost = trim(strtolower((string) ($parts['host'] ?? '')), '[]');
            if (filter_var($endpointHost, FILTER_VALIDATE_IP) !== false) {
                $endpointPort = $parts['port'] ?? (strtolower((string) ($parts['scheme'] ?? '')) === 'https' ? 443 : 80);
                $endpointLiteral = inet_ntop((string) inet_pton($endpointHost)) . ':' . $endpointPort;
            }
        }

        if ($pins === null) {
            $inner = \Aws\default_http_handler();
        } else {
            $guzzle = new \GuzzleHttp\Client([
                'handler' => \GuzzleHttp\HandlerStack::create(\GuzzleHttp\Handler\Proxy::wrapSync(
                    new \GuzzleHttp\Handler\CurlMultiHandler(),
                    new \GuzzleHttp\Handler\CurlHandler()
                )),
            ]);
            // The Guzzle 7 handler; older SDKs have only the GuzzleV6 one (deprecated in newer ones).
            $inner = class_exists(\Aws\Handler\Guzzle\GuzzleHandler::class)
                ? new \Aws\Handler\Guzzle\GuzzleHandler($guzzle)
                : new \Aws\Handler\GuzzleV6\GuzzleHandler($guzzle);
        }

        $pinned = [];
        foreach ($pins ?? [] as $entry) {
            [$host, $port] = explode(':', $entry, 3);
            $pinned[$host . ':' . $port] = true;
        }

        $reject = static fn (string $message): \GuzzleHttp\Promise\PromiseInterface => \GuzzleHttp\Promise\Create::rejectionFor([
            'exception'        => new \RuntimeException($message),
            'connection_error' => false,
            'response'         => null,
        ]);

        return static function (\Psr\Http\Message\RequestInterface $request, array $options = []) use ($inner, $pins, $pinned, $endpointLiteral, $timeouts, $lowSpeedCurl, $reject): \GuzzleHttp\Promise\PromiseInterface {
            $options['allow_redirects'] = false;
            $options = $timeouts + $options;

            if ($pins !== null) {
                $uri = $request->getUri();
                $host = strtolower($uri->getHost());
                $port = $uri->getPort() ?? (strtolower($uri->getScheme()) === 'https' ? 443 : 80);
                $bare = trim($host, '[]');
                $allowed = filter_var($bare, FILTER_VALIDATE_IP) !== false
                    ? $endpointLiteral !== null && inet_ntop((string) inet_pton($bare)) . ':' . $port === $endpointLiteral
                    : isset($pinned[$host . ':' . $port]);
                if (!$allowed) {
                    $shown = addcslashes($host, "\0..\37\177");
                    return $reject("Refused: the connection is pinned (setPinnedAddresses()) and '{$shown}:{$port}' has no pinned address; nothing was sent.");
                }

                $options = self::pinnedRequestOptions($options, $pins, $lowSpeedCurl);
            } elseif ($lowSpeedCurl !== []) {
                $options['curl'] = $lowSpeedCurl + ($options['curl'] ?? []);
            }

            return $inner($request, $options)->then(
                static function (\Psr\Http\Message\ResponseInterface $response) use ($reject) {
                    $status = $response->getStatusCode();
                    if ($status < 300 || $status >= 400 || $status === 304) {
                        return $response;
                    }

                    $location = addcslashes(substr($response->getHeaderLine('Location'), 0, 512), "\0..\37\177");
                    return $reject("The endpoint answered HTTP {$status}" . ($location !== '' ? " with a redirect to '{$location}'" : '') . ', which is not followed (setFollowRedirects(false) or setPinnedAddresses()).');
                }
            );
        };
    }

    /**
     * The Guzzle options of one request on a pinned connection: only what pins it, whatever the
     * request carried in its own '@http' options.
     *
     * - 'curl' is REPLACED by the pinned CURLOPT_RESOLVE entries plus the setTimeouts() low-speed
     *   limit: no CURLOPT_CONNECT_TO, CURLOPT_RESOLVE or other option of the request survives.
     * - 'handler' is dropped: Guzzle would send through it instead of the cURL-only stack.
     * - 'verify' is dropped, so the client's default applies (TLS peer and host verification on):
     *   a request cannot turn it off.
     * - 'proxy' is '' (no proxy, not even the environment's).
     *
     * @param array      $options      The request's options (its '@http', defaults merged).
     * @param list<string> $pins       The pinned CURLOPT_RESOLVE entries.
     * @param array      $lowSpeedCurl The low-speed cURL options of setTimeouts() ([] for none).
     *
     * @return array The options to send with.
     */
    private static function pinnedRequestOptions(array $options, array $pins, array $lowSpeedCurl): array
    {
        $options['curl'] = [CURLOPT_RESOLVE => $pins] + $lowSpeedCurl;
        unset($options['handler'], $options['verify']);
        $options['proxy'] = '';

        return $options;
    }

    /**
     * Sets the size above which upload() sends a local file as a multipart upload instead of one
     * PutObject.
     *
     * - null (the default, and the state after reset()): 5 GiB (5,368,709,120 bytes), the largest
     *   object one PutObject may store — every file PutObject can take is sent as before, and only
     *   a larger one, which PutObject refuses, goes multipart.
     * - From 5,242,880 (5 MiB, S3's smallest part) to 5,368,709,120: a file of MORE than this many
     *   bytes goes multipart. A lower threshold sends large files in 8 MiB parts that are retried
     *   one by one, at the price of more requests and a composite checksum (see upload()).
     *
     * Not baked into the client, so the cached client is kept.
     *
     * @param int|null $bytes The threshold in bytes, or null for the default.
     *
     * @return bool True when set; false outside the range above (getLastError() set, the previous
     *              threshold kept).
     */
    public static function setMultipartThreshold(?int $bytes): bool
    {
        if ($bytes !== null && ($bytes < self::MULTIPART_MIN_PART_BYTES || $bytes > self::PUT_OBJECT_MAX_BYTES)) {
            self::$lastError = "[AWS S3] setMultipartThreshold(): The threshold must be from " . self::MULTIPART_MIN_PART_BYTES . " (5 MiB) to " . self::PUT_OBJECT_MAX_BYTES . " (5 GiB, the PutObject limit) bytes, or null for the default; got {$bytes}.";
            return false;
        }

        self::$multipartThreshold = $bytes;
        return true;
    }

    /**
     * The size above which upload() sends a local file as a multipart upload.
     *
     * @return int Bytes: a file larger than this goes multipart (default 5,368,709,120).
     */
    public static function getMultipartThreshold(): int
    {
        return self::$multipartThreshold ?? self::PUT_OBJECT_MAX_BYTES;
    }

    /**
     * Bounds the time of every HTTP request the S3 client sends, so an endpoint that stalls (or
     * drips one byte at a time) cannot hold the process. By default there is none: Guzzle gives
     * cURL its own 300-second connect timeout and no total one. Each bound is opt-in; null
     * leaves it unset (the state after reset()):
     *
     * - $connectSeconds (1 to 300): the longest wait for the connection (TCP and TLS).
     * - $totalSeconds (1 to 86400): the longest a whole request may take, body included. It is
     *   PER REQUEST: each part of a multipart upload is a request of its own, and so is each page
     *   of a listing. Size it for the largest object you transfer: a total bound that a large
     *   download cannot meet makes it fail every time.
     * - $lowSpeed (['bytes' => int >= 1, 'seconds' => 1 to 3600]): the request is aborted when
     *   it moves fewer than 'bytes' bytes per second, on average, for 'seconds' seconds — the
     *   bound for large transfers, which a total timeout cannot give without cutting them short.
     *   cURL's CURLOPT_LOW_SPEED_LIMIT / CURLOPT_LOW_SPEED_TIME, so it needs ext-curl (refused
     *   without it).
     *
     * They are set on every request, through the client's default options and, when the
     * connection is pinned or redirects are off, forced over a request's own. The SDK RETRIES a
     * request that timed out (3 attempts in its default mode), so the worst case is about three
     * times the bound plus the back-off between attempts.
     *
     * With any bound set, download()'s "DOWNLOAD_STREAM" mode goes through cURL like every other
     * request, so the bounds cover all of it — and so the object is received whole (into
     * php://temp, which spills to disk) before it is relayed, as on a pinned connection. Guzzle's
     * PHP-stream handler, which streams, can only bound each read: a server dripping its headers
     * byte by byte would hold it however low the bounds. WITHOUT ext-curl every request goes
     * through that handler, and that limit stays: the total and low-speed bounds then only limit
     * each read (no read waits longer than the smaller of the two), and the DOWNLOAD_STREAM relay
     * stops once the total time is over or the rate falls below the low-speed bound.
     *
     * Discards any cached S3 client: the options are baked in at construction.
     *
     * @param int|null   $connectSeconds Connect timeout, or null for none.
     * @param int|null   $totalSeconds   Total time of one request, or null for none.
     * @param array|null $lowSpeed       ['bytes' => int, 'seconds' => int], or null for none.
     *
     * @return bool True when set; false on a value out of range or a malformed $lowSpeed
     *              (getLastError() set, the previous bounds kept).
     */
    public static function setTimeouts(?int $connectSeconds, ?int $totalSeconds, ?array $lowSpeed = null): bool
    {
        if ($connectSeconds !== null && ($connectSeconds < 1 || $connectSeconds > 300)) {
            self::$lastError = "[AWS S3] setTimeouts(): The connect timeout must be from 1 to 300 seconds, or null for none; got {$connectSeconds}.";
            return false;
        }
        if ($totalSeconds !== null && ($totalSeconds < 1 || $totalSeconds > 86400)) {
            self::$lastError = "[AWS S3] setTimeouts(): The total timeout must be from 1 to 86400 seconds, or null for none; got {$totalSeconds}.";
            return false;
        }
        if ($lowSpeed !== null) {
            $keys = array_keys($lowSpeed);
            sort($keys);
            if ($keys !== ['bytes', 'seconds'] || !is_int($lowSpeed['bytes']) || !is_int($lowSpeed['seconds'])
                || $lowSpeed['bytes'] < 1 || $lowSpeed['seconds'] < 1 || $lowSpeed['seconds'] > 3600
            ) {
                self::$lastError = "[AWS S3] setTimeouts(): The low-speed bound must be ['bytes' => int of 1 or more, 'seconds' => int from 1 to 3600], or null for none.";
                return false;
            }
            if (!extension_loaded('curl')) {
                self::$lastError = '[AWS S3] setTimeouts(): The low-speed bound is a cURL option and needs ext-curl.';
                return false;
            }
            $lowSpeed = ['bytes' => $lowSpeed['bytes'], 'seconds' => $lowSpeed['seconds']];
        }

        self::$connectTimeout = $connectSeconds;
        self::$totalTimeout = $totalSeconds;
        self::$lowSpeed = $lowSpeed;
        self::$client = null;
        return true;
    }

    /**
     * The bounds set with setTimeouts().
     *
     * @return array{connect: ?int, total: ?int, lowSpeed: ?array{bytes: int, seconds: int}}
     */
    public static function getTimeouts(): array
    {
        return ['connect' => self::$connectTimeout, 'total' => self::$totalTimeout, 'lowSpeed' => self::$lowSpeed];
    }

    /**
     * The setTimeouts() bounds as Guzzle request options: 'connect_timeout', 'timeout',
     * 'read_timeout' (the PHP-stream handler's bound on one read: the smaller of the total and the
     * low-speed time) and 'curl' (the low-speed limit). [] when none is set.
     */
    private static function timeoutOptions(): array
    {
        $options = [];
        if (self::$connectTimeout !== null) {
            $options['connect_timeout'] = self::$connectTimeout;
        }
        if (self::$totalTimeout !== null) {
            $options['timeout'] = self::$totalTimeout;
        }

        $read = self::$totalTimeout;
        if (self::$lowSpeed !== null) {
            $options['curl'] = [
                CURLOPT_LOW_SPEED_LIMIT => self::$lowSpeed['bytes'],
                CURLOPT_LOW_SPEED_TIME  => self::$lowSpeed['seconds'],
            ];
            $read = $read === null ? self::$lowSpeed['seconds'] : min($read, self::$lowSpeed['seconds']);
        }
        if ($read !== null) {
            $options['read_timeout'] = $read;
        }

        return $options;
    }

    /**
     * Caps the pages one listing call follows: list(), delete($recursive = true) and each listing
     * of deleteAllVersions(). A service that keeps answering "truncated" with a new marker would
     * otherwise keep the loop going for ever. Past the cap the call stops and returns false, with
     * getLastError() saying so — never a partial result presented as complete. (delete() and
     * deleteAllVersions() have deleted what they listed by then; call them again to go on.)
     *
     * Independently of the cap, every listing fails closed as soon as it stops moving forward: a
     * continuation marker it already followed, or keys that do not ascend (S3 lists in ascending
     * UTF-8 binary order). listUploadedParts() needs no cap: its markers must ascend and S3 has
     * at most 10,000 parts.
     *
     * @param int|null $pages 1 or more; null for the default, 100,000 pages (100 million keys at
     *                        S3's 1000 per page).
     *
     * @return bool True when set; false below 1 (getLastError() set, the previous cap kept).
     */
    public static function setMaxListPages(?int $pages): bool
    {
        if ($pages !== null && $pages < 1) {
            self::$lastError = "[AWS S3] setMaxListPages(): The page cap must be 1 or more, or null for the default (" . self::DEFAULT_MAX_LIST_PAGES . "); got {$pages}.";
            return false;
        }

        self::$maxListPages = $pages;
        return true;
    }

    /**
     * The most pages one listing call follows (see setMaxListPages()).
     *
     * @return int Pages (default 100,000).
     */
    public static function getMaxListPages(): int
    {
        return self::$maxListPages ?? self::DEFAULT_MAX_LIST_PAGES;
    }

    /**
     * Decides whether a listing loop may ask for its next page, given the page it just received
     * (see setMaxListPages()).
     *
     * @param string               $method  Calling method, for the message.
     * @param string               $what    What is listed, for the message ("prefix 'x' in bucket 'y'").
     * @param int                  $pages   Pages received so far, this one included.
     * @param string               $marker  The marker the next page would be asked with.
     * @param array<string, true>  $markers The markers already followed; $marker is added.
     *
     * @return string|null Null to go on; the getLastError() text when the loop must stop.
     */
    private static function listingCannotContinue(string $method, string $what, int $pages, string $marker, array &$markers): ?string
    {
        if (isset($markers[$marker])) {
            return "[AWS S3] {$method}(): The listing of {$what} came back to a marker it had already followed; refusing to loop.";
        }
        if ($pages >= self::getMaxListPages()) {
            return "[AWS S3] {$method}(): The listing of {$what} is still truncated after {$pages} pages, the cap of setMaxListPages(); stopped.";
        }
        $markers[$marker] = true;

        return null;
    }

    /**
     * Whether the keys of one ListObjectsV2 page are all strings under $prefix, each after the one
     * before it ($lastKey: the last key of the earlier pages, updated here). S3 lists keys in
     * ascending UTF-8 binary order, so a page that breaks it is a listing going in circles — or
     * one that would make delete() remove keys outside the prefix it was given.
     *
     * @param iterable    $objects The page's Contents.
     * @param string      $prefix  The listed prefix.
     * @param string|null $lastKey The last key seen so far; null before the first.
     */
    private static function listedKeysMoveForward(iterable $objects, string $prefix, ?string &$lastKey): bool
    {
        foreach ($objects as $object) {
            $key = $object['Key'] ?? null;
            if (!is_string($key) || !str_starts_with($key, $prefix) || ($lastKey !== null && strcmp($key, $lastKey) <= 0)) {
                return false;
            }
            $lastKey = $key;
        }

        return true;
    }

    /**
     * Chooses the checksum algorithm copy() asks CopyObject to compute for the new object (the
     * x-amz-checksum-algorithm header), and so the one move() and rename() use.
     *
     * - 'auto' (case-insensitive; the default, and the state after reset()): 'SHA256', as copy()
     *   has always sent, EXCEPT on a Cloudflare R2 S3 API endpoint, where none is sent: R2's S3
     *   API compatibility list marks x-amz-checksum-algorithm as not implemented on CopyObject.
     *   AWS and every other endpoint keep the SHA-256 checksum. getCopyChecksumAlgorithm() states
     *   exactly which endpoints count as R2.
     * - null: send none, on any endpoint. Use it for another S3-compatible service with the same
     *   limitation, or for R2 reached under a host name the automatic rule does not recognise (a
     *   proxy in front of it). The copy then gets whatever checksum the service gives it by
     *   default, so find()'s 'check_sum' (the object's SHA-256) may be null for it.
     * - One of the algorithms S3 defines for CopyObject's ChecksumAlgorithm: CRC32, CRC32C, SHA1,
     *   SHA256, CRC64NVME, SHA512, MD5, XXHASH64, XXHASH3 or XXHASH128 (any case, surrounding
     *   whitespace ignored; stored and sent upper-case). It is sent on every copy, R2 included.
     *   Whether a given service supports it is up to the service: one it refuses makes copy()
     *   return false.
     *
     * Any other value is refused: '', 'none' (use null), 'SHA-256', a name S3 does not define.
     *
     * Only the default: a copy() or move() call whose $options carry 'ChecksumAlgorithm' sends
     * that value instead, from the same list (null there sends none for that call; see copy()).
     * setMetadata() never sends one. The algorithm is not baked into the client, so the cached
     * client is kept.
     *
     * @param string|null $algorithm 'auto', one of the algorithms above, or null for none.
     *
     * @return bool True when set; false for any other value ('' included), with getLastError()
     *              set and the previous setting kept.
     */
    public static function setCopyChecksumAlgorithm(?string $algorithm): bool
    {
        if ($algorithm === null) {
            self::$copyChecksumAlgorithm = null;
            return true;
        }

        if (strcasecmp(trim($algorithm), self::COPY_CHECKSUM_AUTO) === 0) {
            self::$copyChecksumAlgorithm = self::COPY_CHECKSUM_AUTO;
            return true;
        }

        $normalised = self::normaliseCopyChecksumAlgorithm($algorithm);
        if ($normalised === null) {
            $shown = addcslashes(trim($algorithm), "\0..\37\177");
            self::$lastError = "[AWS S3] setCopyChecksumAlgorithm(): The checksum algorithm '{$shown}' must be 'auto', null (send none) or one of " . implode(', ', self::COPY_CHECKSUM_ALGORITHMS) . ' (any case).';
            return false;
        }

        self::$copyChecksumAlgorithm = $normalised;
        return true;
    }

    /**
     * Returns the RESOLVED checksum algorithm copy() sends under the current configuration.
     *
     * An explicit setCopyChecksumAlgorithm() value (an algorithm, or null) is returned as set.
     * 'auto' resolves to null when the endpoint of the S3 client that sends copy()'s request is
     * Cloudflare R2's S3 API, and to 'SHA256' otherwise. That endpoint is:
     * - the setEndpoint() value, when one is set (the SDK uses it as given);
     * - otherwise the endpoint the AWS SDK configures by itself, with its own precedence, from
     *   AWS_ENDPOINT_URL_S3, AWS_ENDPOINT_URL, or endpoint_url in the shared AWS config file (in
     *   the profile, or in its "services" section under s3), unless
     *   AWS_IGNORE_CONFIGURED_ENDPOINT_URLS or ignore_configured_endpoint_urls turns that off;
     * - otherwise AWS's region-derived endpoint, which is never R2.
     *
     * The endpoint counts as R2's S3 API when its host ends in ".r2.cloudflarestorage.com" (any
     * case, one trailing FQDN dot allowed): the account host <account>.r2.cloudflarestorage.com
     * and the jurisdiction hosts such as <account>.eu.r2.cloudflarestorage.com. Not detected: an
     * R2 bucket's custom domain or r2.dev URL (neither serves the S3 API), a proxy in front of R2
     * (use setCopyChecksumAlgorithm(null) there), and look-alikes such as
     * "acct.r2.cloudflarestorage.com.example.com".
     *
     * The endpoint is read from the cached client when one exists, i.e. from the client copy()
     * sends with: an environment variable changed after that client was built only counts once
     * the client is rebuilt (setEndpoint(), setRegion(), setKey(), reset() …). With no client yet,
     * the SDK is asked through a client configured like getClient()'s but without credentials,
     * which is not cached and sends nothing.
     *
     * A per-call $options['ChecksumAlgorithm'] is not reflected here.
     *
     * @return string|null The upper-case algorithm name, or null when copy() sends none.
     */
    public static function getCopyChecksumAlgorithm(): ?string
    {
        return self::resolveCopyChecksumAlgorithm(null);
    }

    /**
     * getCopyChecksumAlgorithm() for the request $client sends (null: the client copy() would use).
     *
     * @return string|null The upper-case algorithm name, or null when none is sent.
     */
    private static function resolveCopyChecksumAlgorithm(?S3Client $client): ?string
    {
        if (self::$copyChecksumAlgorithm !== self::COPY_CHECKSUM_AUTO) {
            return self::$copyChecksumAlgorithm;
        }

        return self::isR2Endpoint($client) ? null : 'SHA256';
    }

    /**
     * Matches a checksum algorithm against COPY_CHECKSUM_ALGORITHMS, ignoring case and
     * surrounding whitespace.
     *
     * @param mixed $algorithm The value to match (anything but a string never matches).
     *
     * @return string|null The upper-case algorithm name; null when $algorithm names none of them.
     */
    private static function normaliseCopyChecksumAlgorithm(mixed $algorithm): ?string
    {
        if (!is_string($algorithm)) {
            return null;
        }

        $upper = strtoupper(trim($algorithm));

        return in_array($upper, self::COPY_CHECKSUM_ALGORITHMS, true) ? $upper : null;
    }

    /**
     * Whether the endpoint of the S3 client that sends the request is Cloudflare R2's S3 API,
     * under the host rule described in getCopyChecksumAlgorithm().
     *
     * The endpoint comes from the client, not from setEndpoint() alone, so one the SDK picked up
     * by itself (AWS_ENDPOINT_URL_S3, AWS_ENDPOINT_URL, endpoint_url) counts too:
     * - $client's endpoint (copy() passes the client it is about to send with);
     * - without $client, the cached client's; with none cached, the setEndpoint() value, which
     *   getClient() hands the SDK as is;
     * - with neither, the endpoint of a client configured like getClient()'s but without
     *   credentials (not cached, sends nothing). If that client cannot be built, the answer is
     *   false: getClient() fails the same way, so copy() sends nothing at all.
     *
     * @param S3Client|null $client The client that sends the request; null for the one copy() would use.
     *
     * @return bool True for an R2 S3 API host; false for AWS and any other host.
     */
    private static function isR2Endpoint(?S3Client $client): bool
    {
        $client ??= self::$client;
        if ($client !== null) {
            $endpoint = (string) $client->getEndpoint();
        } elseif (self::$endpoint !== null) {
            $endpoint = self::$endpoint;
        } else {
            try {
                $endpoint = (string) (new S3Client(self::clientConfig() + ['credentials' => false]))->getEndpoint();
            } catch (\Throwable) {
                return false;
            }
        }

        $host = strtolower((string) parse_url($endpoint, PHP_URL_HOST));
        if (str_ends_with($host, '.')) {
            $host = substr($host, 0, -1);
        }

        return str_ends_with($host, self::R2_S3_API_HOST_SUFFIX);
    }

    /**
     * Defines the default AWS region to be used by the service.
     *
     * - Overrides the current region stored in the class.
     * - Does not perform validation by itself.
     * - Recommended to pass a valid AWS region string
     *   (e.g. us-east-1, sa-east-1, eu-west-1).
     * - Discards any cached S3 client, so the new region takes effect on the next
     *   operation. The region is baked into the client's endpoint at construction, so
     *   without this the client would keep addressing the previous region while
     *   createBucket() read the new one for LocationConstraint — a guaranteed mismatch.
     *
     * @param string $region AWS region to be used by the service.
     *
     * @return void
     */
    public static function setRegion(string $region): void
    {
        self::$region = $region;
        self::$client = null;
    }

    /**
     * Returns the default configured region.
     *
     * - If none has been defined, returns "us-east-1" as a fallback.
     *
     * @return string Current configured region or "us-east-1" by default.
     */
    public static function getRegion(): string
    {
        return self::$region ?? 'us-east-1';
    }

    /**
     * Returns the currently configured default bucket for the service.
     * - When upload/download/list methods explicitly pass $bucket, that value
     *   takes precedence over the default bucket.
     *
     * @return string|null Bucket name or null if not defined.
     */
    public static function getBucket(): ?string
    {
        return self::$bucket;
    }

    /**
     * Defines the AWS access key to be used by the service.
     *
     * - Overrides the current access key stored in the class.
     * - Useful when credentials need to be injected dynamically at runtime.
     * - Discards any cached S3 client, so the new key takes effect on the next operation.
     *   Credentials are baked into the client at construction; without this invalidation a
     *   key rotation or a tenant switch would silently keep signing requests with the
     *   PREVIOUS credentials for the life of the process.
     * - Pair with setSecret(): a key without its matching secret will fail to authenticate.
     * - This value is sensitive and should be handled carefully.
     *
     * @param string $key AWS access key.
     *
     * @return void
     */
    public static function setKey(string $key): void
    {
        self::$key = $key;
        self::$client = null;
    }
    
    /**
     * Returns the AWS access key currently configured in the class.
     *
     * - Intended for internal use only.
     * - Returns the value previously defined through setKey(), or NULL when no key
     *   has been configured (the initial state, and the state after reset()).
     * - This value is sensitive and should not be exposed outside secure internal flows.
     *
     * The return type is nullable on purpose: the backing property is ?string, and the
     * only consumer (getClient()) tests it with empty(). Declaring `: string` here made
     * every unconfigured call raise a TypeError instead of reaching that guard.
     *
     * @return string|null Currently configured AWS access key, or null if not configured.
     */
    private static function getKey(): ?string
    {
        return self::$key;
    }

    /**
     * Defines the AWS secret key to be used by the service.
     *
     * - Overrides the current secret key stored in the class.
     * - Useful when credentials need to be injected dynamically at runtime.
     * - Discards any cached S3 client, so the new secret takes effect on the next
     *   operation. See setKey() for why this invalidation is required.
     * - This value is highly sensitive and should be handled carefully.
     *
     * @param string $secret AWS secret key.
     *
     * @return void
     */
    public static function setSecret(string $secret): void
    {
        self::$secret = $secret;
        self::$client = null;
    }

    /**
     * Returns the AWS secret key currently configured in the class.
     *
     * - Intended for internal use only.
     * - Returns the value previously defined through setSecret(), or NULL when no secret
     *   has been configured (the initial state, and the state after reset()).
     * - This value is highly sensitive and should never be exposed outside secure internal flows.
     *
     * The return type is nullable on purpose: see the note on getKey().
     *
     * @return string|null Currently configured AWS secret key, or null if not configured.
     */
    private static function getSecret(): ?string
    {
        return self::$secret;
    }

    /**
     * Enables or disables the forced "no operation" mode.
     *
     * When enabled, the class should skip real S3 requests and behave as if
     * the external storage integration were disabled.
     *
     * @param bool $noOperation True to enable no-op mode; false to disable it.
     *
     * @return void
     */
    public static function setNoOperation(bool $noOperation): void
    {
        self::$noOperation = $noOperation;
    }

    /**
     * Indicates the "no operation" mode (S3 disabled).
     *
     * @return bool
     */
    private static function isNoOperation(): bool
    {
        return self::$noOperation;
    }

    /**
     * Defines the default bucket to be used by the service.
     *
     * Validation rules applied:
     * - Must not be empty.
     * - Automatically converted to lowercase (strtolower).
     * - Length must be between 3 and 63 characters.
     * - Only lowercase letters, numbers, dot (.) and hyphen (-).
     * - Must begin and end with a letter or number, and must not contain "..".
     * - Must not be in IPv4 format (e.g. 192.168.0.1).
     * - Must not end in "--x-s3" or "--xa-s3" (S3 Express One Zone directory buckets and their
     *   access points) or "--op-s3" (S3 on Outposts access point aliases): not supported, the SDK
     *   would leave the configured endpoint for them (see validateBucketName()). Every method
     *   holds a per-call $bucket to the same rules.
     *
     * @param string|null $bucket Bucket name to be configured as default.
     *
     * @return bool True if defined successfully; false on invalid value (use getLastError() for details).
     */
    public static function setBucket(?string $bucket): bool
    {
        $bucket = self::normaliseBucketName($bucket);

        $error = self::validateBucketName($bucket);
        if ($error !== null) {
            self::$lastError = "[AWS S3] setBucket(): {$error}";
            return false;
        }

        self::$bucket = $bucket;
        return true;
    }

    /**
     * Normalises a bucket name to the only form S3 accepts: trimmed and lowercase.
     *
     * @param string|null $bucket Raw bucket name.
     *
     * @return string Normalised name ('' when nothing usable was given).
     */
    private static function normaliseBucketName(?string $bucket): string
    {
        return strtolower(trim($bucket ?? ''));
    }

    /**
     * Applies the S3 bucket naming rules to an ALREADY normalised name.
     *
     * Shared by setBucket() and by the per-call bucket guard (see requireBucket()), so a
     * bucket passed straight to a method is held to exactly the same rules as a registered
     * default instead of going unchecked to AWS.
     *
     * @param string $bucket Normalised bucket name.
     *
     * @return string|null Null when the name is valid; the error detail otherwise.
     */
    private static function validateBucketName(string $bucket): ?string
    {
        if ($bucket === '') {
            return "The bucket name '{$bucket}' cannot be empty.";
        }

        // Escaped for the message: a rejected name may hold a CR/LF, and getLastError() is
        // written to logs.
        $shown = addcslashes($bucket, "\0..\37\177");

        $len = strlen($bucket);
        if ($len < 3 || $len > 63) {
            return "The bucket name '{$shown}' must be between 3 and 63 characters.";
        }

        // Only a–z, 0–9, dot and hyphen
        if (strspn($bucket, 'abcdefghijklmnopqrstuvwxyz0123456789.-') !== $len) {
            return "The bucket name '{$shown}' may contain only lowercase letters, numbers, dot (.) and hyphen (-).";
        }

        // Both rules are S3's own; a name breaking them used to pass here and fail at AWS.
        if (!ctype_alnum($bucket[0]) || !ctype_alnum($bucket[$len - 1])) {
            return "The bucket name '{$shown}' must begin and end with a letter or number.";
        }

        if (str_contains($bucket, '..')) {
            return "The bucket name '{$shown}' must not contain two adjacent periods.";
        }

        // Must not be an IPv4 address (e.g. 192.168.0.1)
        if (preg_match('/^\d{1,3}(\.\d{1,3}){3}$/', $bucket)) {
            return "The bucket name '{$bucket}' must not be in the format of an IP address.";
        }

        // S3 Express One Zone (directory buckets and their access points): the SDK switches the
        // request to S3 Express signing for these names, whose session credentials it fetches
        // through a client of its own — with no endpoint, pin or timeout of this class, the
        // host's own AWS credentials, the environment's proxies and redirects followed;
        // clientConfig() turns that session auth off as well. S3 on Outposts access point aliases:
        // the endpoint rules send them to "<bucket>.ec2.<endpoint host>", not to the endpoint.
        foreach (self::UNSUPPORTED_BUCKET_SUFFIXES as $suffix => $names) {
            if (str_ends_with($bucket, $suffix)) {
                return "The bucket name '{$shown}' ends in '{$suffix}', which names {$names}.";
            }
        }

        return null;
    }

    /**
     * Resolves and validates the bucket for a SINGLE operation.
     *
     * Resolution order: the explicit $bucket passed to the method, falling back to the
     * default registered with setBucket(). This is where the per-call override the class
     * advertises actually takes effect — the client itself needs no bucket, so requiring a
     * registered default before one could be built (the previous behaviour) contradicted the
     * override for no benefit.
     *
     * The resolved name goes through the same rules as setBucket(). That closes a real hole:
     * a per-call bucket used to be interpolated straight into copy()'s CopySource
     * ("{$fromBucket}/{$fromKey}"), so a name containing '/' could silently redirect the copy
     * source to a different bucket and key prefix. Names are now rejected locally instead.
     *
     * @param string $method Calling method name, for the getLastError() prefix convention.
     * @param string $bucket Explicit bucket for this call ('' to use the default).
     *
     * @return string|false The resolved, validated bucket name; false when unusable
     *                      (getLastError() is populated and the caller must not reach AWS).
     */
    private static function requireBucket(string $method, string $bucket = ''): string|false
    {
        $resolved = self::normaliseBucketName($bucket);
        if ($resolved === '') {
            $resolved = self::normaliseBucketName(self::getBucket());
        }

        if ($resolved === '') {
            self::$lastError = "[AWS S3] {$method}(): S3 not configured: missing AWS_S3_BUCKET. Pass \$bucket to {$method}() or register a default with setBucket().";
            return false;
        }

        $error = self::validateBucketName($resolved);
        if ($error !== null) {
            self::$lastError = "[AWS S3] {$method}(): {$error}";
            return false;
        }

        return $resolved;
    }

    /**
     * Rejects $options keys that the calling method derives from its own arguments.
     *
     * $options carries EXTRA S3 parameters (ACL, StorageClass, Metadata, Tagging …). It is
     * merged OVER the method's own arguments, so any key the method already owns silently
     * wins over the validated value. That was not hypothetical:
     * - $options['Bucket'] overrode the name requireBucket() had just validated, so the guard
     *   checked one bucket while the request went to another — including names like
     *   'ATTACKER-BUCKET' that validateBucketName() rejects outright.
     * - $options['CopySource'] re-opened the exact cross-bucket redirect requireBucket() was
     *   written to close, pointing a copy at an arbitrary bucket and key.
     * - $options['IfNoneMatch'] contradicted $overwrite, making upload() answer true with
     *   "already exists and overwrite is disabled" to a caller that asked to overwrite.
     *
     * Rejecting, rather than "validate the merged result", is the deliberate choice: for
     * CopySource, SourceFile and Key there is no equivalent validation to re-run, and the
     * method's error messages would still name the argument instead of the value actually
     * used. A colliding call is a caller bug and fails here — locally, before any AWS request.
     *
     * Matching is case-insensitive: S3 parameter names are unique PascalCase, so a lowercase
     * 'bucket' is never some other legitimate parameter — it is the same mistake, silently
     * dropped by the SDK rather than applied. Non-string keys are ignored: array_merge()
     * appends those instead of overriding anything.
     *
     * @param string   $method   Calling method name, for the getLastError() prefix convention.
     * @param array    $options  Caller-supplied options.
     * @param string[] $reserved Parameter names the method owns.
     *
     * @return bool True when $options is clean; false on a collision (getLastError() populated).
     */
    private static function requireNoReservedOptions(string $method, array $options, array $reserved): bool
    {
        foreach (array_keys($options) as $name) {
            if (!is_string($name)) {
                continue;
            }

            foreach ($reserved as $owned) {
                if (strcasecmp($name, $owned) === 0) {
                    self::$lastError = "[AWS S3] {$method}(): \$options may not contain '{$owned}': {$method}() derives it from its own arguments and validates it, so an \$options value would silently override a checked one. Use the {$method}() parameter instead.";
                    return false;
                }
            }
        }

        return true;
    }

    /**
     * Enables or disables debug mode for testing purposes.
     *
     * - Should not be enabled in production, as it may expose sensitive information.
     *
     * @param bool $debug Boolean value to enable/disable debug.
     *
     * @return void
     */
    public static function setDebug(bool $debug): void
    {
        self::$debug = $debug;
    }

    /**
     * Returns the current state of debug mode.
     *
     * @return bool True if debug is enabled; false otherwise.
     */
    public static function getDebug(): bool
    {
        return self::$debug;
    }

    /**
     * Obtains (or initialises) the S3 client.
     *
     * Behaviour:
     * - Clears lastError on each attempt to obtain the client.
     * - In no‑op mode (setNoOperation(true)), returns null WITHOUT reading credentials and
     *   without setting lastError. No‑op never depends on credential state; every caller
     *   checks isNoOperation() before using the returned client.
     * - If one already exists, returns the cached singleton instance.
     * - If the key/secret are missing, sets lastError and returns null. It does NOT enable
     *   no‑op mode: missing configuration makes callers return false, not logical success.
     *   No‑op is entered ONLY through setNoOperation(true).
     * - A bucket is NOT required here: the client is not bound to one. Each method resolves
     *   and validates its own bucket through requireBucket(), which is what makes the
     *   documented per-call $bucket override real.
     * - Addresses the endpoint from setEndpoint() when one is set (otherwise the one the SDK
     *   configures by itself — AWS_ENDPOINT_URL_S3, AWS_ENDPOINT_URL, endpoint_url — or AWS's
     *   region-derived endpoint), with the addressing style resolved by getUsePathStyleEndpoint().
     * - Sends through connectionHandler() when redirects are off or the connection is pinned
     *   (setFollowRedirects(), setPinnedAddresses()); pinned without ext-curl, it fails.
     * - On initialisation error, sets lastError and returns null.
     *
     * @return S3Client|null S3 client, or null in no‑op mode / when unconfigured / on error.
     */
    private static function getClient(): ?S3Client
    {
        // reset last error on each attempt to obtain the client
        self::$lastError = null;

        // No‑op short-circuits before any credential access, so the documented no‑op
        // contract holds for an unconfigured deployment and a successful no‑op call
        // leaves getLastError() null.
        if (self::isNoOperation()) {
            return null;
        }

        if (self::$client !== null) {
            return self::$client;
        }

        $key = self::getKey();
        $secret = self::getSecret();
        if (empty($key) || empty($secret)) {
            // S3 disabled/not configured
            self::$lastError = '[AWS S3] getClient(): S3 not configured: missing AWS_S3_KEY/AWS_S3_SECRET.';
            return null;
        }

        // Fail closed: without cURL there is no CURLOPT_RESOLVE, and the connection would resolve
        // the host through DNS after all.
        if (self::$pinnedAddresses !== null && !extension_loaded('curl')) {
            self::$lastError = '[AWS S3] getClient(): The connection is pinned (setPinnedAddresses()), which needs ext-curl: without it the host would be resolved through DNS. Nothing was sent.';
            return null;
        }

        try {
            $config = self::clientConfig();
            $config['credentials'] = [
                'key'    => $key,
                'secret' => $secret,
            ];
            $handler = self::connectionHandler();
            if ($handler !== null) {
                $config['http_handler'] = $handler;
            }

            self::$client = new S3Client($config);
        } catch (\Throwable $e) {
            self::$lastError = '[AWS S3] getClient(): Failed to initialise S3Client: ' . $e->getMessage();
            return null;
        }

        return self::$client;
    }

    /**
     * The S3Client configuration getClient() builds the client with, credentials and the
     * connectionHandler() aside.
     *
     * Also used by isR2Endpoint() to learn, without credentials, which endpoint such a client
     * would get from the SDK.
     *
     * S3 Express session authentication is always off: for a directory-bucket name the SDK would
     * otherwise fetch session credentials through a client of its own (S3ExpressIdentityProvider)
     * — built with no endpoint, no pin and no timeout, signing with the host's own AWS credentials
     * (instance metadata included), through the environment's proxies and following redirects —
     * even while presigning. validateBucketName() refuses those names as well.
     *
     * @return array The SDK configuration: version, region, the resolved addressing style, S3
     *               Express session auth off, the setTimeouts() bounds as default request options
     *               ('http') when any is set and, when one is set, the setEndpoint() value.
     */
    private static function clientConfig(): array
    {
        $config = [
            'version' => 'latest',
            'region'  => self::getRegion(),
            // Always explicit: the SDK's own default is virtual-host style, and stating
            // the resolved value keeps the built client's addressing inspectable.
            'use_path_style_endpoint' => self::getUsePathStyleEndpoint(),
            'disable_express_session_auth' => true,
        ];

        $endpoint = self::getEndpoint();
        if ($endpoint !== null) {
            $config['endpoint'] = $endpoint;
        }

        $timeouts = self::timeoutOptions();
        if ($timeouts !== []) {
            $config['http'] = $timeouts;
        }

        return $config;
    }

    /**
     * Extracts the filename from a key (after the last "/").
     *
     * @param string $key Full object key in S3.
     *
     * @return string The filename (basename).
     */
    private static function extractName(string $key): string
    {
        // Not basename(): it also splits on '\' on Windows only (so a key's 'name' depended on the
        // host OS — "a\b.pdf" is ONE S3 name) and is locale-sensitive with multibyte names.
        $key = rtrim($key, '/');
        $slash = strrpos($key, '/');

        return $slash === false ? $key : substr($key, $slash + 1);
    }

    /**
     * Checks whether the key has an extension (e.g. ".pdf", ".jpg").
     *
     * @param string $key Object key.
     *
     * @return bool True if it has an extension; false otherwise.
     */
    private static function hasExtension(string $key): bool
    {
        return pathinfo($key, PATHINFO_EXTENSION) !== '';
    }

    /**
     * Checks whether a download() "SAVE:" destination carries the same extension as the key.
     *
     * The comparison is case-insensitive: an S3 key and a local path routinely disagree on
     * extension casing ("a/REPORT.PDF" vs "/tmp/report.pdf"), and rejecting that pairing
     * serves no purpose. Two extensionless paths compare equal ('' === ''), so the caller
     * must reject an extensionless destination separately if the key has an extension.
     *
     * @param string $key    Object key in S3.
     * @param string $saveAs Local destination path.
     *
     * @return bool True when both extensions match ignoring case; false otherwise.
     */
    private static function saveAsExtensionMatchesKey(string $key, string $saveAs): bool
    {
        return strtolower(pathinfo($key, PATHINFO_EXTENSION))
            === strtolower(pathinfo($saveAs, PATHINFO_EXTENSION));
    }

    /**
     * Detects the MIME type of a local file.
     *
     * Attempts to use mime_content_type() and, as a fallback, \finfo(FILEINFO_MIME_TYPE).
     *
     * @param string $filePath Local file path.
     *
     * @return string|null Detected MIME or null if it cannot be inferred.
     */
    private static function detectMimeFromPath(string $filePath): ?string
    {
        if (function_exists('mime_content_type')) {
            $m = @mime_content_type($filePath);
            if ($m) {
                return $m;
            }
        }

        if (class_exists(\finfo::class)) {
            $f = new \finfo(FILEINFO_MIME_TYPE);
            $m = @$f->file($filePath);
            if ($m) {
                return $m;
            }
        }

        return null;
    }

    /**
     * Obtains the object metadata via HeadObject.
     *
     * Note: Each call incurs an additional request to AWS.
     *
     * @param string $key    Object key.
     * @param string $bucket Bucket name (optional; uses the class default bucket if empty).
     *
     * @throws AwsException|\Throwable
     *
     * @return array Metadata returned by AWS or empty array in no‑op mode.
     */
    private static function getHead(string $key, string $bucket = ''): array
    {
        $client = self::getClient();
        if (self::isNoOperation()) {
            return [];
        } elseif ($client === null) {
            throw new \Exception('Unable to obtain client to perform connection!');
        }

        $bucket = self::requireBucket('getHead', $bucket);
        if ($bucket === false) {
            throw new \Exception('Unable to resolve a bucket to perform connection!');
        }

        $h = $client->headObject([
            'Bucket'      => $bucket,
            'Key'         => $key,
            'ChecksumMode' => 'ENABLED',
        ]);
        $h['ChecksumSHA256'] = $h['ChecksumSHA256'] ?? null;
        $h['ContentType']    = $h['ContentType']    ?? null;

        return $h->toArray();
    }

    /**
     * Creates a bucket if it does not exist.
     *
     * Behaviour:
     * - If S3 is in no‑op mode (setNoOperation(true)), returns true without contacting AWS.
     *   Note "no‑op" means exactly that flag — an unconfigured deployment is NOT no‑op and
     *   returns false here (see the class-level Return conventions).
     * - If the bucket already exists, returns true.
     * - If it is created successfully, returns true.
     * - On a failure (AWS/IO, or missing key/secret, or no bucket resolvable from $bucket
     *   and the default), returns false and populates getLastError().
     *
     * Notes:
     * - The bucket name must be globally unique across AWS.
     * - Follows S3 naming rules (lowercase, 3–63 characters, etc.).
     *
     * @param string $bucket Bucket name (optional; uses the class default bucket if empty).
     *
     * @return bool True on success or no‑op; false on error.
     */
    public static function createBucket(string $bucket = ''): bool
    {
        $client = self::getClient();
        if (self::isNoOperation()) {
            return true;
        } elseif ($client === null) {
            return false;
        }

        $bucket = self::requireBucket('createBucket', $bucket);
        if ($bucket === false) {
            return false;
        }

        try {
            // Check if bucket already exists
            $client->headBucket(['Bucket' => $bucket]);
            return true;
        } catch (AwsException $e) {
            if ($e->getStatusCode() !== 404) {
                self::$lastError = "[AWS S3] createBucket(): Error checking bucket '{$bucket}': " . self::awsErrorMessage($e);
                return false;
            }
        }

        // If we reach here, bucket does not exist -> create
        try {
            $args = ['Bucket' => $bucket];

            // us-east-1 does not accept LocationConstraint, other regions require it
            if (self::getRegion() !== 'us-east-1') {
                $args['CreateBucketConfiguration'] = [
                    'LocationConstraint' => self::getRegion(),
                ];
            }

            $client->createBucket($args);
            $client->waitUntil('BucketExists', ['Bucket' => $bucket]);

            return true;
        } catch (AwsException $e) {
            // Created by a concurrent caller between our HeadBucket and CreateBucket: the bucket
            // this method promises exists, and it is ours.
            if ($e->getAwsErrorCode() === 'BucketAlreadyOwnedByYou') {
                return true;
            }
            self::$lastError = "[AWS S3] createBucket(): Error creating bucket '{$bucket}': " . self::awsErrorMessage($e);
            return false;
        } catch (\Throwable $e) {
            self::$lastError = "[AWS S3] createBucket(): Unexpected error creating bucket '{$bucket}': " . $e->getMessage();
            return false;
        }
    }

    /**
     * Uploads a local file to S3.
     *
     * Rules and validations:
     * - The key must end with an extension (e.g. ".pdf", ".png"). If not, the upload is rejected.
     * - The file provided in $filePath must exist on the server; otherwise,
     *   the method returns false and populates getLastError() with an appropriate message.
     * - The Content‑Type is detected from the local file (fallback to "application/octet-stream").
     *   Pass $options['ContentType'] to state it yourself; that override is honoured.
     * - $options may NOT carry a parameter upload() owns — Bucket, Key, SourceFile, Body or
     *   IfNoneMatch. Such a call is REJECTED (returns false, nothing is uploaded, no AWS
     *   request is made). $options is merged over upload()'s own arguments, so these used to
     *   win silently: an $options['Bucket'] sent the object to a bucket requireBucket() never
     *   validated. See requireNoReservedOptions().
     * - The bucket must already exist (see the class doc: nothing is created implicitly).
     * - No ACL is sent unless $options['ACL'] sets one; the object is private by default.
     * - A file of up to getMultipartThreshold() bytes (default 5 GiB, the PutObject limit) is sent
     *   as ONE PutObject request, streamed from disk (not loaded into memory), with a SHA-256
     *   checksum of the whole file (ChecksumAlgorithm SHA256 + ChecksumSHA256) that S3 verifies.
     * - A LARGER file is streamed as a MULTIPART upload (the SDK's MultipartUploader): 8 MiB
     *   parts (more when 10,000 parts would not hold the file), read from disk part by part, 5 at
     *   a time. What holds for it, and how it differs:
     *   - Same $options: they become the CreateMultipartUpload parameters (ContentType,
     *     Metadata, ACL, StorageClass, Tagging, ServerSideEncryption/SSEKMSKeyId/BucketKeyEnabled
     *     …), and the SDK repeats on each part and on the completion the ones S3 needs there
     *     (SSECustomer* for SSE-C, RequestPayer, ExpectedBucketOwner).
     *   - Checksum: ChecksumAlgorithm (default SHA256, as above) is set on the upload, every part
     *     carries the checksum of its own bytes, which S3 verifies, and the completion lists them.
     *     The stored checksum is then COMPOSITE — the checksum of the part checksums, shown with a
     *     "-<parts>" suffix (find()'s 'check_sum') — not the SHA-256 of the file. A checksum VALUE
     *     of the whole file in $options (ChecksumSHA256, ChecksumCRC32 … or ContentMD5) cannot be
     *     sent this way: such a call is REJECTED (false, nothing uploaded). ChecksumType is passed
     *     through (FULL_OBJECT with a CRC algorithm is S3's whole-object checksum for multipart).
     *   - $overwrite = false: the completion carries If-None-Match: * (S3 supports it on
     *     CompleteMultipartUpload); if the key exists, S3 refuses with 412 and this returns TRUE
     *     like a single PutObject. Unlike PutObject, the parts are uploaded BEFORE that refusal.
     *     A service that ignores the header on CompleteMultipartUpload would overwrite: verify it
     *     once against a throwaway bucket of an S3-compatible service.
     *   - On any failure (a part, the completion, a refused overwrite) the upload is ABORTED, so
     *     its parts are not left stored and billed; getLastError() says whether that worked.
     *   - The file must not change while it is uploaded.
     * - The key is used verbatim (see the class doc).
     *
     * Behaviour of the $overwrite parameter:
     * - If true (default), the object will be overwritten if it already exists in the bucket.
     * - If false, the method sends the condition `IfNoneMatch = '*'` (on the completion, for a
     *   multipart upload); if the object already exists, the upload is aborted and returns true
     *   (getLastError() will indicate that the object already exists).
     *
     * Return conventions:
     * - S3 disabled (no‑op): returns true (without sending anything).
     * - Real success: returns the URL of the object (string), or true if the SDK does not return one. It is
     *   built by the SDK — from the request it sent (PutObject's ObjectURL), or from the endpoint, bucket and
     *   key (S3Client::getObjectUrl(), for a multipart upload) — never text the server answered.
     * - Real failure (AWS/IO or local validation): returns false and populates getLastError().
     *
     * @param string $key       Object key in S3 (must have an extension).
     * @param string $filePath  Local file path to send (must exist).
     * @param bool   $overwrite If true, overwrites the existing object; if false, does not allow overwriting.
     * @param array  $options   ADDITIONAL putObject options (ACL, StorageClass, Metadata, Tagging,
     *                          ContentType, ChecksumAlgorithm …). Must not contain Bucket, Key,
     *                          SourceFile, Body or IfNoneMatch (case-insensitive) — see above.
     * @param string $bucket    Destination bucket name (optional; uses the class default bucket if empty).
     *
     * @return string|bool string(ObjectURL) on success; true on no‑op or success without ObjectURL; false on error.
     */
    public static function upload(
        string $key,
        string $filePath,
        bool $overwrite = true,
        array $options = [],
        string $bucket = ''
    ): string|bool {
        $client = self::getClient();
        if (self::isNoOperation()) {
            return true;
        } elseif ($client === null) {
            return false;
        }

        $bucket = self::requireBucket('upload', $bucket);
        if ($bucket === false) {
            return false;
        }

        // Before any AWS request, so a colliding call costs nothing and changes nothing.
        if (!self::requireNoReservedOptions('upload', $options, self::UPLOAD_RESERVED_OPTIONS)) {
            return false;
        }

        // validate and/or ensure extension
        if (!self::hasExtension($key)) {
            self::$lastError = "[AWS S3] upload(): The key '{$key}' in bucket '{$bucket}' must end with an extension.";
            return false;
        }

        // validate local file
        if (!is_file($filePath) || !is_readable($filePath)) {
            self::$lastError = "[AWS S3] upload(): Local file '{$filePath}' does not exist or is unreadable.";
            return false;
        }

        $contentType = self::detectMimeFromPath($filePath) ?? 'application/octet-stream';

        $size = @filesize($filePath);
        if ($size !== false && $size > self::getMultipartThreshold()) {
            return self::uploadMultipart($client, $bucket, $key, $filePath, $overwrite, $options, $contentType);
        }

        try {
            $args = array_merge([
                'Bucket'           => $bucket,
                'Key'              => $key,
                'SourceFile'       => $filePath,
                'ChecksumAlgorithm' => 'SHA256',
                'ContentType'      => $contentType,
            ], $options);
            if (
                $args['ChecksumAlgorithm'] === 'SHA256' &&
                empty($args['ChecksumSHA256'])
            ) {
                $hash = hash_file('sha256', $filePath, true);
                if ($hash === false) {
                    throw new \RuntimeException("could not read '{$filePath}' to checksum it");
                }
                $args['ChecksumSHA256'] = base64_encode($hash);
            }
            if (!$overwrite) {
                $args['IfNoneMatch'] = '*';
            }

            $result = $client->putObject($args);
            return $result['ObjectURL'] ?? true;
        } catch (AwsException $e) {
            if ($e->getStatusCode() === 412) {
                self::$lastError = "[AWS S3] upload(): Upload error: The object '{$key}' in bucket '{$bucket}' already exists and overwrite is disabled.";
                return true;
            }
            self::$lastError = "[AWS S3] upload(): Error uploading '{$key}' to bucket '{$bucket}': " . self::awsErrorMessage($e);
            return false;
        } catch (\Throwable $e) {
            self::$lastError = "[AWS S3] upload(): Unexpected error uploading '{$key}' to bucket '{$bucket}': " . $e->getMessage();
            return false;
        }
    }

    /**
     * upload() of a file above getMultipartThreshold(): the SDK's MultipartUploader, aborted on
     * failure. The rules are in upload()'s docblock.
     *
     * @param S3Client $client      Ready client.
     * @param string   $bucket      Validated bucket.
     * @param string   $key         Object key (extension checked).
     * @param string   $filePath    Readable local file.
     * @param bool     $overwrite   False: If-None-Match: * on the completion.
     * @param array    $options     upload()'s $options (reserved keys already refused).
     * @param string   $contentType Detected Content-Type ($options['ContentType'] wins).
     *
     * @return string|bool The object URL (S3Client::getObjectUrl(), never the server's Location); true when the object
     *                     exists and $overwrite is false; false on error (lastError set).
     */
    private static function uploadMultipart(
        S3Client $client,
        string $bucket,
        string $key,
        string $filePath,
        bool $overwrite,
        array $options,
        string $contentType
    ): string|bool {
        // A checksum VALUE of the whole file would be sent with every part (and the completion),
        // where S3 reads it as the checksum of that part: refused before anything is sent.
        foreach (array_keys($options) as $name) {
            if (is_string($name) && (
                strcasecmp($name, 'ContentMD5') === 0
                || (stripos($name, 'Checksum') === 0 && strcasecmp($name, 'ChecksumAlgorithm') !== 0 && strcasecmp($name, 'ChecksumType') !== 0)
            )) {
                self::$lastError = "[AWS S3] upload(): \$options['{$name}'] is a checksum of the whole file, which a multipart upload cannot carry (S3 verifies a checksum per part; see upload()). '{$filePath}' is larger than the multipart threshold of " . self::getMultipartThreshold() . " bytes. Nothing was uploaded.";
                return false;
            }
        }

        $uploader = null;
        try {
            $uploader = new \Aws\S3\MultipartUploader($client, $filePath, [
                'bucket'          => $bucket,
                'key'             => $key,
                'part_size'       => self::MULTIPART_PART_BYTES,
                'params'          => array_merge(['ChecksumAlgorithm' => 'SHA256', 'ContentType' => $contentType], $options),
                'before_complete' => static function (\Aws\CommandInterface $command) use ($overwrite): void {
                    if (!$overwrite) {
                        $command['IfNoneMatch'] = '*';
                    }
                },
            ]);
            $uploader->upload();

            // Built by the SDK from the endpoint, bucket and key, as the single PutObject's
            // ObjectURL is — never the completion's <Location>, which is the server's own text.
            return $client->getObjectUrl($bucket, $key);
        } catch (\Throwable $e) {
            $aws = $e instanceof AwsException ? $e : ($e->getPrevious() instanceof AwsException ? $e->getPrevious() : null);
            $uploadId = $uploader?->getState()->getId()['UploadId'] ?? null;
            $cleanup = is_string($uploadId) && $uploadId !== ''
                ? self::abortAfterFailure($client, $bucket, $key, $uploadId)
                : '';

            if (!$overwrite && $aws !== null && $aws->getStatusCode() === 412 && $aws->getCommand()->getName() === 'CompleteMultipartUpload') {
                self::$lastError = "[AWS S3] upload(): Upload error: The object '{$key}' in bucket '{$bucket}' already exists and overwrite is disabled." . $cleanup;
                return true;
            }

            $detail = $aws !== null ? self::awsErrorMessage($aws) : self::oneLine($e->getMessage());
            self::$lastError = "[AWS S3] upload(): Error uploading '{$key}' to bucket '{$bucket}' (multipart upload): {$detail}" . $cleanup;
            return false;
        }
    }

    /**
     * Aborts a multipart upload that failed, so its parts are not left stored.
     *
     * @return string The sentence to append to getLastError(): whether the parts were removed.
     */
    private static function abortAfterFailure(S3Client $client, string $bucket, string $key, string $uploadId): string
    {
        try {
            $client->abortMultipartUpload(['Bucket' => $bucket, 'Key' => $key, 'UploadId' => $uploadId]);
        } catch (AwsException $e) {
            if ($e->getStatusCode() !== 404 && $e->getAwsErrorCode() !== 'NoSuchUpload') {
                return " The incomplete upload '{$uploadId}' could NOT be aborted (" . self::awsErrorMessage($e) . '); remove it with abortMultipartUpload() or a lifecycle rule.';
            }
        } catch (\Throwable $e) {
            return " The incomplete upload '{$uploadId}' could NOT be aborted (" . self::oneLine($e->getMessage()) . '); remove it with abortMultipartUpload() or a lifecycle rule.';
        }

        return ' The incomplete upload was aborted; no part of it is left stored.';
    }

    /**
     * Copies an object within S3 (same bucket or between buckets).
     *
     * Behaviour:
     * - If $overwrite = false and the destination already exists, aborts and returns false.
     *   The request carries a condition on the destination for that:
     *   - AWS and any endpoint other than R2: the standard If-None-Match: *.
     *   - A Cloudflare R2 S3 API endpoint (the rule in getCopyChecksumAlgorithm()): R2's own
     *     cf-copy-destination-if-none-match: * INSTEAD, because R2's S3 API compatibility list
     *     does not list If-None-Match for CopyObject.
     *   The service answers 412 when the destination exists: copy() returns false and
     *   getLastError() says it "already exists and overwrite is disabled". Any other refusal,
     *   including a 409 ConditionalRequestConflict from a concurrent write, also returns false,
     *   with the service's message. With $overwrite = true neither header is sent.
     *   On R2, keep in mind:
     *   - cf-copy-destination-if-none-match is a Cloudflare extension, in beta
     *     (https://developers.cloudflare.com/r2/api/s3/extensions/).
     *   - Cloudflare says it is NOT atomic with the source conditions (x-amz-copy-source-if-…):
     *     the source is selected and the destination condition checked at different moments.
     *   - If R2 ignored it, a no-overwrite copy would replace the destination, and move() would
     *     then delete the source. Verify it once against a throwaway R2 bucket: (1) put
     *     "dst.txt" with the body "old" and "src.txt" with "new"; (2) copy('src.txt', 'dst.txt')
     *     with $overwrite = false must return false and leave "dst.txt" reading "old";
     *     (3) copy('src.txt', 'dst.txt', true) must succeed.
     * - Preserves metadata by default (MetadataDirective = COPY). If $preserveMetadata = false,
     *   uses REPLACE and you may pass new metadata via $options['Metadata'].
     * - In no‑op, returns true.
     * - $options may NOT carry a parameter copy() owns — Bucket, Key, CopySource,
     *   MetadataDirective or IfNoneMatch. Such a call is REJECTED (returns false, nothing is
     *   copied, no AWS request is made). $options is merged over copy()'s own arguments, so
     *   these used to win silently, and $options['CopySource'] in particular re-opened the very
     *   cross-bucket redirect requireBucket() exists to close. See requireNoReservedOptions().
     * - The destination bucket must already exist (nothing is created implicitly), and no ACL
     *   is sent unless $options['ACL'] sets one — see the class doc.
     * - Both keys are used verbatim. The source key used to lose a leading '/' in CopySource
     *   (while its HeadObject used it intact), so "/a.pdf" was copied from "a.pdf".
     * - One CopyObject request: S3 refuses a source larger than 5 GiB this way (InvalidRequest),
     *   and this method returns false for it.
     * - Asks for the checksum algorithm getCopyChecksumAlgorithm() resolves: 'SHA256' by default,
     *   NONE on a Cloudflare R2 S3 API endpoint (R2 does not support x-amz-checksum-algorithm on
     *   CopyObject). setCopyChecksumAlgorithm() changes the default; $options['ChecksumAlgorithm']
     *   overrides it for one call: null sends none, and otherwise it must be one of the
     *   algorithms setCopyChecksumAlgorithm() accepts (any case, sent upper-case; 'auto' is not
     *   one). Any other value, '' included, is REJECTED: false, nothing copied, no AWS request.
     *
     * @param string $fromKey          Source key (exact).
     * @param string $toKey            Destination key (exact).
     * @param bool   $overwrite        If false, does not overwrite the destination if it exists.
     * @param bool   $preserveMetadata If false, REPLACE metadata (you may use $options['Metadata']).
     * @param array  $options          ADDITIONAL copyObject options (ACL, StorageClass, Metadata,
     *                                 Tagging, ContentType, ChecksumAlgorithm …). Must not contain
     *                                 Bucket, Key, CopySource, MetadataDirective or IfNoneMatch
     *                                 (case-insensitive) — see above. ChecksumAlgorithm (null for
     *                                 none, else an algorithm S3 defines) replaces
     *                                 getCopyChecksumAlgorithm() for this call.
     * @param string $fromBucket       Source bucket (optional; uses the default bucket if empty).
     * @param string $toBucket         Destination bucket (optional; uses the default bucket if empty).
     *
     * @return bool True on success/no‑op; false on error, on a rejected $options value, and when
     *              $overwrite is false and the destination exists (use getLastError()).
     */
    public static function copy(
        string $fromKey,
        string $toKey,
        bool $overwrite = false,
        bool $preserveMetadata = true,
        array $options = [],
        string $fromBucket = '',
        string $toBucket = ''
    ): bool {
        $client = self::getClient();
        if (self::isNoOperation()) {
            return true;
        } elseif ($client === null) {
            return false;
        }

        $fromBucket = self::requireBucket('copy', $fromBucket);
        if ($fromBucket === false) {
            return false;
        }

        $toBucket = self::requireBucket('copy', $toBucket);
        if ($toBucket === false) {
            return false;
        }

        // Before any AWS request, so a colliding call costs nothing and changes nothing.
        if (!self::requireNoReservedOptions('copy', $options, self::COPY_RESERVED_OPTIONS)) {
            return false;
        }

        // Decided from the client about to send, so an R2 endpoint the SDK configured by itself
        // (AWS_ENDPOINT_URL_S3 …) counts as much as one from setEndpoint().
        $onR2 = self::isR2Endpoint($client);

        // 'SHA256' unless the endpoint is R2 or setCopyChecksumAlgorithm() said otherwise.
        // $options['ChecksumAlgorithm'] replaces it for this call: null means none (the key is
        // left out rather than relying on the SDK skipping a null header), anything else must be
        // an algorithm S3 defines. Checked here, before any request: the SDK checks nothing, and
        // would send '' as an empty header and 'crc32' lower-case.
        $checksumAlgorithm = self::resolveCopyChecksumAlgorithm($client);
        if (array_key_exists('ChecksumAlgorithm', $options)) {
            $given = $options['ChecksumAlgorithm'];
            $checksumAlgorithm = $given === null ? null : self::normaliseCopyChecksumAlgorithm($given);
            if ($given !== null && $checksumAlgorithm === null) {
                $shown = is_string($given) ? "'" . addcslashes($given, "\0..\37\177") . "'" : get_debug_type($given);
                self::$lastError = "[AWS S3] copy(): \$options['ChecksumAlgorithm'] (given: {$shown}) must be null (send none for this call) or one of " . implode(', ', self::COPY_CHECKSUM_ALGORITHMS) . " (any case); leave it out to use getCopyChecksumAlgorithm(). Nothing was copied.";
                return false;
            }
            unset($options['ChecksumAlgorithm']);
        }

        try {
            $head = self::getHead($fromKey, $fromBucket);

            // The source key goes in whole, leading '/' included: CopySource is "bucket/key" and
            // S3 splits it at the FIRST slash, so "bucket//a.pdf" names the key "/a.pdf". (A
            // ChecksumSHA256 copied from the HEAD used to be added here too; CopyObject has no
            // such parameter, so the SDK silently dropped it and it verified nothing.)
            $args = [
                'Bucket'           => $toBucket,
                'Key'              => $toKey,
                'CopySource'       => $fromBucket . '/' . str_replace('%2F', '/', rawurlencode($fromKey)),
                'MetadataDirective' => $preserveMetadata ? 'COPY' : 'REPLACE',
            ];
            if ($checksumAlgorithm !== null) {
                $args['ChecksumAlgorithm'] = $checksumAlgorithm;
            }
            $args = array_merge($args, $options);
            if (!empty($head['ContentType']) && empty($args['ContentType'])) {
                $args['ContentType'] = $head['ContentType'];
            }

            // The no-overwrite condition on the destination: the standard If-None-Match, or on R2
            // its own cf-copy-destination-if-none-match INSTEAD (see the docblock). The SDK drops
            // a parameter its model does not define, so R2's header is added to the request by a
            // middleware on THIS command's handler list: getCommand() gives every command its own
            // copy of the client's list, so it reaches no other command and no later call.
            if (!$overwrite && !$onR2) {
                $args['IfNoneMatch'] = '*';
            }
            $command = $client->getCommand('CopyObject', $args);
            if (!$overwrite && $onR2) {
                $command->getHandlerList()->appendBuild(
                    \Aws\Middleware::mapRequest(
                        static fn (\Psr\Http\Message\RequestInterface $request): \Psr\Http\Message\RequestInterface
                            => $request->withHeader(self::R2_COPY_DESTINATION_IF_NONE_MATCH, '*')
                    ),
                    self::R2_COPY_DESTINATION_MIDDLEWARE
                );
            }

            $client->execute($command);
            return true;
        } catch (AwsException $e) {
            if ($e->getStatusCode() === 412) {
                // The destination condition (If-None-Match, or cf-copy-destination-if-none-match
                // on R2) made the service refuse: the destination exists and $overwrite is false.
                // NOTHING was copied, so this must report failure — move()/rename() call copy() and
                // delete the source only when it returns true. Returning true here destroyed the
                // source object on every blocked overwrite.
                self::$lastError = "[AWS S3] copy(): Error copying: The object '{$toKey}' in bucket '{$toBucket}' already exists and overwrite is disabled.";
                return false;
            }
            self::$lastError = "[AWS S3] copy(): Error copying '{$fromKey}' from bucket '{$fromBucket}' to '{$toKey}' in bucket '{$toBucket}': " . self::awsErrorMessage($e);
            return false;
        } catch (\Throwable $e) {
            self::$lastError = "[AWS S3] copy(): Unexpected error copying '{$fromKey}' from bucket '{$fromBucket}' to '{$toKey}' in bucket '{$toBucket}': " . $e->getMessage();
            return false;
        }
    }

    /**
     * Deletes object(s) from a bucket in S3.
     *
     * Behaviour:
     * - If $recursive = false (default):
     *   - Removes only the exact object identified by $key.
     *   - $key MUST end with a file extension, or the call is REJECTED (returns false,
     *     nothing is deleted). This mirrors upload(), which refuses to write a key without
     *     an extension, so every object this library creates satisfies it. The guard exists
     *     to stop a folder prefix being handed to a single-object delete.
     *   - Deleting a key that does not exist returns true: S3's DeleteObject is idempotent,
     *     so true means "the object is not there", NOT "an object was removed".
     * - If $recursive = true:
     *   - Treats $key as a PREFIX (e.g. "folders/reports/") and deletes every object whose
     *     key starts with it. The extension rule does not apply.
     *   - The prefix is matched literally, with no folder-boundary logic: the prefix
     *     "uploads/report" also deletes "uploads/report-2024-draft.pdf". Always end a
     *     prefix with "/" unless you mean that. Do NOT reach for $recursive = true just to
     *     delete one extensionless key — you may take its siblings with it.
     *   - Works page by page: each listed page (at most 1000 keys) is removed with one
     *     DeleteObjects request, so memory stays flat however many objects match. The whole
     *     listing used to be collected first and sent as ONE DeleteObjects request, which S3
     *     refuses above 1000 keys (MalformedXML) — any prefix holding more than 1000 objects
     *     could never be deleted.
     *   - A per-key failure inside DeleteObjects (e.g. AccessDenied on some keys) arrives in an
     *     HTTP 200 response. Those are now counted: the remaining pages are still processed,
     *     then the call returns false and getLastError() gives the number of keys left behind
     *     and the first failure. It used to return true with those objects still in place.
     *   - Not atomic: on false, some objects may already be gone.
     *   - Stops with false on a listing that does not move forward — a key outside the prefix or
     *     not after the previous one (checked before that page is deleted), a continuation token
     *     already followed — and after getMaxListPages() pages (see setMaxListPages()).
     *
     * Rules:
     * - In no‑op mode, returns true without calling S3.
     * - On success, returns true.
     * - On error, returns false and populates getLastError().
     *
     * move() and rename() delete the SOURCE with $recursive = false, so they check the
     * source key's extension BEFORE copying anything.
     *
     * @param string $key       Exact object key (must have an extension) when $recursive is
     *                          false; a folder prefix when $recursive is true.
     * @param bool   $recursive If true, deletes all objects beginning with $key.
     * @param string $bucket    Bucket name (optional; uses the class default bucket if empty).
     *
     * @return bool True on success or no‑op; false on error or on a rejected key.
     */
    public static function delete(string $key, bool $recursive = false, string $bucket = ''): bool
    {
        $client = self::getClient();
        if (self::isNoOperation()) {
            return true;
        } elseif ($client === null) {
            return false;
        }

        $bucket = self::requireBucket('delete', $bucket);
        if ($bucket === false) {
            return false;
        }

        // '' only: an empty PREFIX would match the whole bucket. empty() also refused "0".
        if ($key === '') {
            self::$lastError = "[AWS S3] delete(): Error deleting object(s): The key in bucket '{$bucket}' cannot be empty!";
            return false;
        }

        // validate and/or ensure extension
        if (!$recursive && !self::hasExtension($key)) {
            self::$lastError = "[AWS S3] delete(): Recursive mode disabled; the key '{$key}' in bucket '{$bucket}' must end with an extension.";
            return false;
        }

        try {
            if ($recursive) {
                $deleted = 0;
                $failed = 0;
                $firstFailure = null;
                $continuation = null;
                $pages = 0;
                $markers = [];
                $lastKey = null;

                do {
                    $listArgs = ['Bucket' => $bucket, 'Prefix' => $key];
                    if ($continuation !== null) {
                        $listArgs['ContinuationToken'] = $continuation;
                    }
                    $page = $client->listObjectsV2($listArgs);
                    $pages++;

                    // Before deleting anything of the page: only keys under the prefix, moving forward.
                    if (!self::listedKeysMoveForward($page['Contents'] ?? [], $key, $lastKey)) {
                        self::$lastError = "[AWS S3] delete(): The listing of prefix '{$key}' in bucket '{$bucket}' returned a key outside the prefix or not after the previous one (S3 lists in ascending order); stopped after deleting {$deleted} object(s).";
                        return false;
                    }

                    $keys = [];
                    foreach ($page['Contents'] ?? [] as $object) {
                        $keys[] = ['Key' => $object['Key']];
                    }

                    // S3 pages hold at most 1000 keys, which is also DeleteObjects' limit; the
                    // chunking covers S3-compatible servers that return larger pages.
                    foreach (array_chunk($keys, 1000) as $batch) {
                        // Quiet: the response lists only the keys that FAILED.
                        $result = $client->deleteObjects([
                            'Bucket' => $bucket,
                            'Delete' => ['Objects' => $batch, 'Quiet' => true],
                        ]);

                        $errors = $result['Errors'] ?? [];
                        $failed += count($errors);
                        $deleted += count($batch) - count($errors);
                        if ($firstFailure === null && $errors !== []) {
                            $firstFailure = $errors[0];
                        }
                    }

                    $continuation = null;
                    if (!empty($page['IsTruncated'])) {
                        $continuation = $page['NextContinuationToken'] ?? null;
                        if (empty($continuation)) {
                            self::$lastError = "[AWS S3] delete(): Listing of prefix '{$key}' in bucket '{$bucket}' is truncated but carries no continuation token; stopped after deleting {$deleted} object(s).";
                            return false;
                        }
                        $stop = self::listingCannotContinue('delete', "prefix '{$key}' in bucket '{$bucket}'", $pages, (string) $continuation, $markers);
                        if ($stop !== null) {
                            self::$lastError = "{$stop} {$deleted} object(s) were deleted.";
                            return false;
                        }
                    }
                } while ($continuation !== null);

                if ($failed > 0) {
                    // The failure fields are the service's text: escaped, getLastError() goes to logs.
                    self::$lastError = sprintf(
                        "[AWS S3] delete(): %d object(s) under prefix '%s' in bucket '%s' could NOT be deleted (%d were); first failure: '%s' — %s: %s",
                        $failed,
                        $key,
                        $bucket,
                        $deleted,
                        addcslashes((string) ($firstFailure['Key'] ?? '?'), "\0..\37\177"),
                        addcslashes((string) ($firstFailure['Code'] ?? '?'), "\0..\37\177"),
                        addcslashes((string) ($firstFailure['Message'] ?? ''), "\0..\37\177")
                    );
                    return false;
                }
            } else {
                // delete only a single exact object
                $client->deleteObject([
                    'Bucket' => $bucket,
                    'Key'    => $key,
                ]);
            }

            return true;
        } catch (AwsException $e) {
            self::$lastError = "[AWS S3] delete(): Error deleting object(s) '{$key}' from bucket '{$bucket}': " . self::awsErrorMessage($e);
            return false;
        } catch (\Throwable $e) {
            self::$lastError = "[AWS S3] delete(): Unexpected error deleting object(s) '{$key}' from bucket '{$bucket}': " . $e->getMessage();
            return false;
        }
    }

    /**
     * Deletes EVERY version of one object on a versioned bucket: the current version, every
     * noncurrent version and every delete marker of $key, permanently. (delete() only adds a
     * delete marker there, and the data stays stored and billed.)
     *
     * - EXACT key match: ListObjectVersions can only filter by prefix, so every entry listed is
     *   compared with $key byte for byte, and only equal keys are deleted. "a.pdf" never touches
     *   "a.pdf.bak" or "a.pdf/x". No extension is required (unlike delete()), and the key is used
     *   verbatim. An entry outside the prefix or without a Key, or a truncated page whose
     *   NextKeyMarker is outside it, is a server that did not apply Prefix: false, as that listing
     *   cannot show every version of $key (its versions of $key are still deleted first).
     * - The listing (MaxKeys 1000) is followed page by page while it is still on $key: S3 lists
     *   keys in ascending order and $key comes before every longer key that starts with it, so a
     *   page whose NextKeyMarker is another key under the prefix means none of $key's versions are
     *   left to list. Each page's versions are removed with DeleteObjects (VersionId per entry, at
     *   most 1000 per request). A version marker already followed, and more than getMaxListPages()
     *   pages in one listing (see setMaxListPages()), stop it with false. A listing stopped early
     *   also reports the versions S3 had refused to delete so far.
     * - Confirmed before true: after a listing that deleted anything, the key is listed again from
     *   the start, and whatever that listing still shows is deleted and listed again, up to 3
     *   confirmation listings. Only a listing that finds no version or delete marker of $key
     *   returns true; one still finding some after the third confirmation returns false
     *   (getLastError() says how many; call it again to go on).
     * - A page with more entries than the 1000 asked is never read as the last one, whatever its
     *   IsTruncated says: its versions are deleted (1000 per request) and the next listing decides.
     *   Adobe S3Mock 5.2.3 answers MaxKeys + 1 versions (delete markers besides) and
     *   IsTruncated=false while more remain, so there each listing removes one such page: with 3
     *   confirmations, one call reaches true for up to 3 × 1,001 versions (plus the delete markers
     *   on those pages); above that it returns false, and a further call continues. A listing with
     *   a page that long never confirms, even with nothing of $key on it.
     * - An entry of $key listed without a VersionId cannot be deleted by version: false.
     * - Versions that S3 refuses to delete (Object Lock retention or legal hold, MFA delete,
     *   AccessDenied) are counted: the rest of that listing is still deleted, then the call
     *   returns false (with no confirmation listing) and getLastError() gives the number left and
     *   the first refusal. Not atomic.
     * - On an unversioned bucket the object is listed with VersionId "null" and deleted the same
     *   way. A key with no version at all returns true after one listing (nothing to delete). A
     *   version written after the last listing survives it.
     * - Needs s3:ListBucketVersions and s3:DeleteObjectVersion. A service that does not implement
     *   ListObjectVersions (Cloudflare R2, which has no versioning) makes this return false: use
     *   delete() there.
     *
     * @param string $key    Exact object key; must not be ''.
     * @param string $bucket Bucket name (optional; uses the class default bucket if empty).
     *
     * @return bool True when a listing of $key found no version left (or in no‑op); false on error
     *              or when that cannot be confirmed (getLastError()).
     */
    public static function deleteAllVersions(string $key, string $bucket = ''): bool
    {
        $client = self::getClient();
        if (self::isNoOperation()) {
            return true;
        } elseif ($client === null) {
            return false;
        }

        $bucket = self::requireBucket('deleteAllVersions', $bucket);
        if ($bucket === false || !self::requireObjectKey('deleteAllVersions', $key, $bucket)) {
            return false;
        }

        try {
            $deleted = 0;
            $failed = 0;
            $firstFailure = null;

            // Listing 0 is the deletion pass; listings 1 to VERSION_DELETE_CONFIRMATIONS confirm it.
            for ($listing = 0; ; $listing++) {
                $found = 0;       // entries of $key this listing returned (each one sent for deletion)
                $longestPage = 0; // the most entries, of any key, on one page of this listing
                $versionMarker = null;
                $pages = 0;
                $markers = [];

                do {
                    $args = ['Bucket' => $bucket, 'Prefix' => $key, 'MaxKeys' => self::VERSION_LIST_MAX_KEYS];
                    if ($versionMarker !== null) {
                        $args['KeyMarker'] = $key;
                        $args['VersionIdMarker'] = $versionMarker;
                    }
                    $page = $client->listObjectVersions($args);
                    $pages++;

                    $entries = 0;
                    $withoutVersionId = false;
                    $outsidePrefix = false;
                    $outsideKey = null;
                    $batch = [];
                    foreach (['Versions', 'DeleteMarkers'] as $list) {
                        foreach ($page[$list] ?? [] as $entry) {
                            $entries++;
                            $entryKey = $entry['Key'] ?? null;
                            // A server that ignores Prefix, or leaves out <Key>: what it lists says
                            // nothing about $key, and skipping it as "another key" would confirm.
                            if (!is_string($entryKey) || !str_starts_with($entryKey, $key)) {
                                if (!$outsidePrefix) {
                                    $outsidePrefix = true;
                                    $outsideKey = is_string($entryKey) ? $entryKey : null;
                                }
                                continue;
                            }
                            if ($entryKey !== $key) {
                                continue; // "a.pdf.bak", "a.pdf/x": under the prefix, never deleted
                            }
                            $versionId = $entry['VersionId'] ?? null;
                            if (is_string($versionId) && $versionId !== '') {
                                $batch[] = ['Key' => $key, 'VersionId' => $versionId];
                            } else {
                                $withoutVersionId = true;
                            }
                        }
                    }
                    $longestPage = max($longestPage, $entries);
                    $found += count($batch);

                    foreach (array_chunk($batch, 1000) as $chunk) {
                        // Quiet: the response lists only the versions that FAILED.
                        $result = $client->deleteObjects([
                            'Bucket' => $bucket,
                            'Delete' => ['Objects' => $chunk, 'Quiet' => true],
                        ]);

                        $errors = $result['Errors'] ?? [];
                        $failed += count($errors);
                        $deleted += count($chunk) - count($errors);
                        if ($firstFailure === null && $errors !== []) {
                            $firstFailure = $errors[0];
                        }
                    }

                    // Each early stop below also reports the refusals already counted.
                    if ($outsidePrefix) {
                        $shown = $outsideKey !== null ? "'" . self::oneLine($outsideKey) . "'" : 'no Key';
                        self::$lastError = "[AWS S3] deleteAllVersions(): The version listing of '{$key}' in bucket '{$bucket}' returned an entry outside the key's prefix ({$shown}), so it cannot show every version of it; stopped after deleting {$deleted} version(s)" . self::refusedVersions($failed, $firstFailure) . '.';
                        return false;
                    }

                    // Skipping it would let a listing that still shows $key confirm that nothing is left.
                    if ($withoutVersionId) {
                        self::$lastError = "[AWS S3] deleteAllVersions(): The version listing of '{$key}' in bucket '{$bucket}' returned an entry of it without a VersionId, which cannot be deleted by version; stopped after deleting {$deleted} version(s)" . self::refusedVersions($failed, $firstFailure) . '.';
                        return false;
                    }

                    $previous = $versionMarker;
                    $versionMarker = null;
                    if (!empty($page['IsTruncated'])) {
                        $nextKey = $page['NextKeyMarker'] ?? null;
                        $nextVersion = $page['NextVersionIdMarker'] ?? null;
                        if (!is_string($nextKey) || $nextKey === '') {
                            self::$lastError = "[AWS S3] deleteAllVersions(): The version listing of '{$key}' in bucket '{$bucket}' is truncated but carries no NextKeyMarker; stopped after deleting {$deleted} version(s)" . self::refusedVersions($failed, $firstFailure) . '.';
                            return false;
                        }
                        // A listing under the prefix continues under it; a marker past it would end the
                        // listing on a page that proves nothing about $key.
                        if (!str_starts_with($nextKey, $key)) {
                            self::$lastError = "[AWS S3] deleteAllVersions(): The version listing of '{$key}' in bucket '{$bucket}' is truncated with a NextKeyMarker outside the key's prefix ('" . self::oneLine($nextKey) . "'); stopped after deleting {$deleted} version(s)" . self::refusedVersions($failed, $firstFailure) . '.';
                            return false;
                        }
                        if ($nextKey === $key) {
                            // More of $key's versions may follow. A marker that does not move would loop.
                            if (!is_string($nextVersion) || $nextVersion === '' || $nextVersion === $previous) {
                                self::$lastError = "[AWS S3] deleteAllVersions(): The version listing of '{$key}' in bucket '{$bucket}' is truncated but cannot be continued; stopped after deleting {$deleted} version(s)" . self::refusedVersions($failed, $firstFailure) . '.';
                                return false;
                            }
                            $stop = self::listingCannotContinue('deleteAllVersions', "the versions of '{$key}' in bucket '{$bucket}'", $pages, $nextVersion, $markers);
                            if ($stop !== null) {
                                self::$lastError = "{$stop} {$deleted} version(s) were deleted" . self::refusedVersions($failed, $firstFailure) . '.';
                                return false;
                            }
                            $versionMarker = $nextVersion;
                        }
                    }
                } while ($versionMarker !== null);

                if ($failed > 0) {
                    // The failure fields are the service's text: one escaped, capped line (oneLine()),
                    // getLastError() goes to logs.
                    self::$lastError = sprintf(
                        "[AWS S3] deleteAllVersions(): %d version(s) of '%s' in bucket '%s' could NOT be deleted (%d were); first failure: version '%s' — %s: %s",
                        $failed,
                        $key,
                        $bucket,
                        $deleted,
                        self::oneLine((string) ($firstFailure['VersionId'] ?? '?')),
                        self::oneLine((string) ($firstFailure['Code'] ?? '?')),
                        self::oneLine((string) ($firstFailure['Message'] ?? ''))
                    );
                    return false;
                }

                // Done only when a whole listing showed nothing of $key, on pages no longer than asked:
                // a longer page proves the server ignored MaxKeys, so its IsTruncated=false proves nothing.
                if ($found === 0 && $longestPage <= self::VERSION_LIST_MAX_KEYS) {
                    return true;
                }

                if ($listing === self::VERSION_DELETE_CONFIRMATIONS) {
                    self::$lastError = $found > 0
                        ? "[AWS S3] deleteAllVersions(): Versions of '{$key}' in bucket '{$bucket}' were still listed after " . self::VERSION_DELETE_CONFIRMATIONS . " confirmation listings ({$found} in the last one, deleted again but not confirmed gone); stopped after deleting {$deleted} version(s). Call it again to go on."
                        : "[AWS S3] deleteAllVersions(): The version listing of '{$key}' in bucket '{$bucket}' returned a page of {$longestPage} entries, more than the " . self::VERSION_LIST_MAX_KEYS . " asked (MaxKeys), so it cannot confirm that no version is left; stopped after deleting {$deleted} version(s).";
                    return false;
                }
            }
        } catch (AwsException $e) {
            self::$lastError = "[AWS S3] deleteAllVersions(): Error deleting the versions of '{$key}' from bucket '{$bucket}': " . self::awsErrorMessage($e);
            return false;
        } catch (\Throwable $e) {
            self::$lastError = "[AWS S3] deleteAllVersions(): Unexpected error deleting the versions of '{$key}' from bucket '{$bucket}': " . $e->getMessage();
            return false;
        }
    }

    /**
     * Moves an object within S3.
     *
     * Implements copy() + delete() of the source object. The source is deleted only after
     * the copy reports success; if the delete then fails, the destination is rolled back and
     * false is returned (getLastError() says whether that rollback succeeded).
     *
     * Checked BEFORE anything is copied, returning false with nothing changed:
     * - $fromKey MUST end with a file extension, because the source is removed with
     *   delete($recursive = false), which requires one. This used to be discovered only AFTER
     *   the copy, costing a copy plus a rollback.
     * - Source and destination must not be the SAME object (same resolved bucket, same key).
     *   Moving an object onto itself with $preserveMetadata = false is a legal self-copy for
     *   S3 — after which the "source" delete removed the only copy there was.
     *
     * With $overwrite = false, an existing destination makes copy() return false, so the
     * source is NOT deleted and nothing is lost. That rests on the destination condition copy()
     * sends: the standard If-None-Match: * on AWS and any endpoint other than R2, and on a
     * Cloudflare R2 S3 API endpoint R2's own cf-copy-destination-if-none-match: * instead (R2
     * answers 412, mapped like S3's). On R2 that header is a Cloudflare extension in beta, and
     * Cloudflare says it is not atomic with the source conditions; if R2 ignored it, this
     * method would overwrite the destination and then delete the source. Verify it once against
     * a throwaway R2 bucket with the procedure in copy()'s docblock.
     *
     * $options is forwarded to copy() untouched, so copy()'s reserved-key rule applies here
     * too: Bucket, Key, CopySource, MetadataDirective and IfNoneMatch are rejected. The
     * rejection happens inside copy(), i.e. before anything is copied or deleted, and
     * getLastError() names copy(). copy()'s checksum rule applies as well: 'SHA256' by default,
     * none on a Cloudflare R2 S3 API endpoint (see setCopyChecksumAlgorithm()), and an
     * $options['ChecksumAlgorithm'] that is neither null nor an algorithm S3 defines is rejected
     * the same way, before any request.
     *
     * @param string $fromKey          Source key (exact; must have an extension).
     * @param string $toKey            Destination key (exact).
     * @param bool   $overwrite        If false, does not overwrite the destination.
     * @param bool   $preserveMetadata If false, REPLACE metadata (you may use $options['Metadata']).
     * @param array  $options          ADDITIONAL copyObject options; see copy() for the reserved keys.
     * @param string $fromBucket       Source bucket (optional; uses the default bucket if empty).
     * @param string $toBucket         Destination bucket (optional; uses the default bucket if empty).
     *
     * @return bool True on success/no‑op; false on error (use getLastError()).
     */
    public static function move(
        string $fromKey,
        string $toKey,
        bool $overwrite = false,
        bool $preserveMetadata = true,
        array $options = [],
        string $fromBucket = '',
        string $toBucket   = ''
    ): bool {
        if (!self::isNoOperation()) {
            if (!self::hasExtension($fromKey)) {
                self::$lastError = "[AWS S3] move(): The source key '{$fromKey}' must end with an extension: it is removed with delete(), which requires one. Nothing was copied.";
                return false;
            }

            // Only when both resolve: an unresolvable bucket is reported by copy() as usual.
            $resolvedFrom = self::requireBucket('move', $fromBucket);
            $resolvedTo = self::requireBucket('move', $toBucket);
            if ($resolvedFrom !== false && $resolvedFrom === $resolvedTo && $fromKey === $toKey) {
                self::$lastError = "[AWS S3] move(): The source and destination are the same object ('{$fromKey}' in bucket '{$resolvedFrom}'); moving it would delete it. Nothing was changed.";
                return false;
            }
        }

        // copy first
        if (!self::copy($fromKey, $toKey, $overwrite, $preserveMetadata, $options, $fromBucket, $toBucket)) {
            return false;
        }

        // delete source only after successful copy
        if (!self::delete($fromKey, false, $fromBucket)) {
            $err = (string) self::getLastError();

            // attempt to rollback the destination
            $rolledBack = self::delete($toKey, false, $toBucket);
            self::$lastError = $err . ($rolledBack
                ? ' The copy at the destination was rolled back.'
                : " The copy at the destination could NOT be rolled back and still exists: '{$toKey}'.");

            return false;
        }

        return true;
    }

    /**
     * Renames an object within the SAME bucket.
     *
     * Shortcut to move() keeping source and destination in the same bucket. Metadata is
     * always preserved; pass through move() directly if you need REPLACE.
     *
     * Preconditions inherited from move()/delete(): $fromKey MUST end with a file extension.
     * The copy asks for the checksum algorithm getCopyChecksumAlgorithm() resolves (none on a
     * Cloudflare R2 S3 API endpoint), and with $overwrite = false guards the destination as
     * copy() does (If-None-Match, or cf-copy-destination-if-none-match on R2; see move()).
     *
     * @param string $fromKey   Current key (must have an extension).
     * @param string $toKey     New key.
     * @param bool   $overwrite If false, does not overwrite the destination.
     * @param string $bucket    Bucket (optional; uses the default bucket if empty).
     *
     * @return bool True on success/no‑op; false on error.
     */
    public static function rename(
        string $fromKey,
        string $toKey,
        bool $overwrite = false,
        string $bucket = ''
    ): bool {
        return self::move($fromKey, $toKey, $overwrite, true, [], $bucket, $bucket);
    }

    /**
     * Downloads an object from S3.
     *
     * Operation modes:
     * - If $mode begins with "TEXT": returns the file contents as a string (the whole object
     *   in memory).
     * - If $mode begins with "STREAM": returns the body as a Psr\Http\Message\StreamInterface
     *   (an object, NOT a PHP stream resource). The SDK has already downloaded the whole object
     *   into php://temp, which spills to disk past 2 MiB, so memory stays bounded.
     * - If $mode begins with "DOWNLOAD_TEXT": sends HTTP headers and echoes the contents (forcing a browser download as text).
     * - If $mode begins with "DOWNLOAD_STREAM:[MiB]": sends HTTP headers and relays the object
     *   from S3 to the client as it arrives, in chunks of the given MiB — an integer from 1 to
     *   64, default 8 when omitted; "DOWNLOAD_STREAM:16" and "DOWNLOAD_STREAM:[16]" both work.
     *   Anything else ("0", "-5", "1.5", "99999") is rejected: a
     *   huge chunk makes fread() allocate the whole chunk up front and exhaust memory, and the
     *   old parser read "1.5" as 15 and "0" as the default. On a pinned connection, and with any
     *   setTimeouts() bound, the object is received whole before it is relayed (see there).
     * - If $mode begins with "SAVE:/path/to/file": saves the requested file locally. The
     *   destination extension is REQUIRED to match the key's (see Notes). The path may be
     *   wrapped in square brackets — "SAVE:[/path/to/file]" — and MUST be when it contains
     *   a colon: the path is taken as everything after the FIRST colon, so an unwrapped
     *   Windows path ("SAVE:C:\dir\f.txt") is truncated to "C". Use "SAVE:[C:\dir\f.txt]".
     *   The object is written to a sibling temporary file and RENAMED over the destination
     *   only once the download succeeded, so a failure leaves an existing file untouched and
     *   leaves no partial file behind. (The SDK was handed the destination itself, and the HTTP
     *   layer writes whatever body comes back into it — a failed download replaced the
     *   caller's existing file with a truncated one or with S3's XML error document.) The
     *   destination's directory must exist and be writable.
     *
     * The DOWNLOAD_* modes send "Content-Disposition: attachment" with the key's last path
     * segment as the file name, sanitised for the header (quotes, backslashes and control
     * characters cannot break out of the quoted value; non-ASCII names travel in filename*),
     * plus "X-Content-Type-Options: nosniff" so a stored Content-Type is not second-guessed.
     *
     * No‑op behaviour:
     * - When S3 is disabled, returns true (if saving to file or sending to output) or an empty string (if returning in memory).
     *
     * Notes:
     * - "SAVE:" REQUIRES the destination path's extension to match the key's extension.
     *   This is enforced, not advisory: on a mismatch nothing is downloaded, the method
     *   returns false and getLastError() explains. The comparison is case-insensitive, so
     *   key "a/REPORT.PDF" may be saved to "/tmp/report.pdf", but an extensionless
     *   destination (e.g. the path returned by tempnam()) is REJECTED — give the temp file
     *   the key's extension, or use "TEXT"/"STREAM" and write the bytes yourself.
     * - Any unrecognised $mode returns false without contacting S3.
     *
     * $maxBytes BOUNDS THE DOWNLOAD, so an endpoint that answers with more than you expect
     * (hostile, or simply the wrong object) cannot fill the disk or the memory. NULL (the default)
     * keeps the unbounded behaviour described above. With a limit, an object larger than
     * $maxBytes bytes is refused — false, and getLastError() says it is over the limit:
     * - BEFORE its body is read when the response declares a larger Content-Length;
     * - WHILE it is read otherwise (no Content-Length, or a body that grows when decoded): the
     *   transfer stops at the first byte past the limit — what the HTTP layer writes goes through a
     *   sink that refuses it, so at most $maxBytes bytes of the body are ever written (to
     *   php://temp, or to SAVE's temporary file).
     * Nothing over the limit is returned or kept: SAVE leaves the destination untouched and no
     * temporary file. "DOWNLOAD_STREAM" sends its headers and relays chunks as they arrive, so an
     * object without a declared size is stopped mid-relay: the client has received the bytes up
     * to the limit (a truncated download) and the method returns false. 0 accepts only an empty
     * object. A negative limit is rejected before any request.
     *
     * @param string   $key      Object key in S3.
     * @param string   $mode     Defines the download mode (see above). One of "TEXT", "STREAM",
     *                           "DOWNLOAD_TEXT", "DOWNLOAD_STREAM[:MiB]", "SAVE:/path/to/file".
     *                           Case-insensitive for the mode name itself; the SAVE path is not.
     * @param string   $bucket   Bucket name (optional; uses the class default bucket if empty).
     * @param int|null $maxBytes The largest object accepted, in bytes; null for no limit.
     *
     * @return mixed File content as string (TEXT), a StreamInterface (STREAM), true when saved
     *               or sent (SAVE / DOWNLOAD_*), false on error (an object over $maxBytes included).
     */
    public static function download(string $key, string $mode = 'TEXT', string $bucket = '', ?int $maxBytes = null): mixed
    {
        $client = self::getClient();

        $realMode = explode(':', strtoupper(trim($mode ?? '')), 2)[0];
        switch ($realMode) {
            case 'TEXT':
            case 'STREAM':
            case 'DOWNLOAD_TEXT':
            case 'DOWNLOAD_STREAM':
            case 'SAVE':
                break;
            default:
                self::$lastError = "[AWS S3] download(): Mode '{$realMode}' is not permitted.";
                return false;
        }

        $saveAs = null;
        $mbStream = null;
        if ($realMode === 'SAVE') {
            $saveAs = explode(':', trim($mode ?? ''), 2)[1] ?? '';
            if (strlen($saveAs) >= 2 && $saveAs[0] === '[' && $saveAs[strlen($saveAs) - 1] === ']') {
                $saveAs = substr($saveAs, 1, -1);
            }

            if (empty($saveAs)) {
                self::$lastError = "[AWS S3] download(): The SaveAs path '{$saveAs}' was not specified in mode 'SAVE:/path/to/file.xyz'.";
                return false;
            }
        } elseif ($realMode === 'DOWNLOAD_STREAM') {
            $mbArg = trim(explode(':', trim($mode), 2)[1] ?? '');
            // "DOWNLOAD_STREAM:[16]": the brackets of the documented notation are accepted
            // literally, as SAVE's are (the old parser took them too).
            if (strlen($mbArg) >= 2 && $mbArg[0] === '[' && $mbArg[strlen($mbArg) - 1] === ']') {
                $mbArg = trim(substr($mbArg, 1, -1));
            }
            $mbStream = $mbArg === '' ? 8 : (ctype_digit($mbArg) && strlen($mbArg) <= 2 ? (int) $mbArg : 0);

            if ($mbStream < 1 || $mbStream > 64) {
                self::$lastError = "[AWS S3] download(): The chunk size in MiB was specified incorrectly in mode 'DOWNLOAD_STREAM:[MiB]': expected an integer from 1 to 64, got '" . addcslashes($mbArg, "\0..\37\177") . "'.";
                return false;
            }
        }

        if ($maxBytes !== null && $maxBytes < 0) {
            self::$lastError = "[AWS S3] download(): The byte limit must be 0 or more (null for none), got {$maxBytes}.";
            return false;
        }

        if (self::isNoOperation()) {
            // no‑op: simulate success on file/output operations; empty string when returning in memory
            return ($realMode === 'SAVE' || $realMode === 'DOWNLOAD_TEXT' || $realMode === 'DOWNLOAD_STREAM') ? true : '';
        } elseif ($client === null) {
            return false;
        }

        $bucket = self::requireBucket('download', $bucket);
        if ($bucket === false) {
            return false;
        }

        // If saving to a file, validate the extension (only when $saveAs is not null)
        if ($saveAs !== null) {
            if (!self::saveAsExtensionMatchesKey($key, $saveAs)) {
                self::$lastError = "[AWS S3] download(): The SaveAs '{$saveAs}' and the key '{$key}' in bucket '{$bucket}' must end with the same extension.";
                return false;
            }
        }

        $sink = null;
        try {
            $args = [
                'Bucket' => $bucket,
                'Key'    => $key,
            ];

            // Save to disk mode
            if ($realMode === 'SAVE') {
                return self::saveObjectAs($client, $args, $saveAs, $maxBytes);
            }

            // Relay as it arrives instead of buffering the whole object first — unless a time bound
            // is set: Guzzle streams through its PHP-stream handler, which bounds each read but not
            // the response as a whole (a server that drips its headers holds it for ever), so with
            // a bound the request goes through cURL, which bounds all of it, and the object is
            // received before it is relayed.
            $timeBound = self::$connectTimeout !== null || self::$totalTimeout !== null || self::$lowSpeed !== null;
            if ($realMode === 'DOWNLOAD_STREAM' && !($timeBound && extension_loaded('curl'))) {
                $args['@http'] = ['stream' => true];
            }

            // Retrieve object in memory. With a limit, into php://temp (as the HTTP layer would use)
            // behind the byte limit; a streamed response never writes into it, and the relay
            // below counts instead.
            $requestStarted = microtime(true);
            if ($maxBytes !== null) {
                $sink = self::downloadSink(\GuzzleHttp\Psr7\Utils::tryFopen('php://temp', 'w+'), $maxBytes);
                $res = self::getObjectLimited($client, $args, $sink);
            } else {
                $res = $client->getObject($args);
            }

            $body = null;
            if ($realMode === 'TEXT' || $realMode === 'DOWNLOAD_TEXT') {
                $body = (string)$res['Body'];
            } else {
                $body = $res['Body'];
            }

            // Over the limit although the request succeeded: Guzzle's PHP-stream handler stops
            // QUIETLY when the sink refuses a write (it returns what it has), and a custom handler
            // may not write into the sink at all.
            if ($sink !== null) {
                $size = is_string($body) ? strlen($body) : ($body instanceof \Psr\Http\Message\StreamInterface ? (int) $body->getSize() : 0);
                if ($sink->exceeded || $size > $maxBytes) {
                    if ($body instanceof \Psr\Http\Message\StreamInterface) {
                        $body->close();
                    }
                    self::$lastError = self::overLimitMessage($key, $bucket, $maxBytes, $sink->declared);
                    return false;
                }
            }

            // Send as attachment directly (headers + echo)
            if ($realMode === 'DOWNLOAD_TEXT' || $realMode === 'DOWNLOAD_STREAM') {
                // Avoid sending if headers have already been emitted
                if (!headers_sent()) {
                    $filename = self::extractName($key);
                    $contentType   = $res['ContentType'] ?? 'application/octet-stream';
                    $contentLength = isset($res['ContentLength']) ? (string)$res['ContentLength'] : null;
                    if ($contentLength === null && $realMode === 'DOWNLOAD_TEXT') {
                        $contentLength = (string)strlen($body);
                    }

                    header('Content-Type: ' . $contentType);
                    if ($contentLength !== null) {
                        header('Content-Length: ' . $contentLength);
                    }
                    header('Content-Disposition: ' . self::attachmentDisposition($filename));
                    header('X-Content-Type-Options: nosniff');
                    header('Cache-Control: private, no-store, no-cache, must-revalidate, max-age=0');
                    header('Pragma: no-cache');
                }

                if ($realMode === 'DOWNLOAD_TEXT') {
                    echo $body;
                } else {
                    // Clear existing buffers to avoid contaminating the payload
                    while (ob_get_level() > 0) {
                        @ob_end_flush();
                    }
                    flush();

                    // Stream in blocks; with a limit, the chunk that would cross it is not sent.
                    // The body arrives while this loop reads it, so the setTimeouts() bounds are
                    // enforced here too (a read itself waits at most 'read_timeout').
                    $chunkSize = $mbStream * 1024 * 1024;
                    $sent = 0;
                    $windowStarted = microtime(true);
                    $windowBytes = 0;
                    while (!$body->eof()) {
                        $chunk = $body->read($chunkSize);
                        $stopped = null;
                        $now = microtime(true);
                        if ($maxBytes !== null && strlen($chunk) > $maxBytes - $sent) {
                            $stopped = "is larger than the limit of {$maxBytes} bytes";
                        } elseif (self::$totalTimeout !== null && $now - $requestStarted > self::$totalTimeout) {
                            $stopped = 'took longer than the total timeout of ' . self::$totalTimeout . ' s (setTimeouts())';
                        } else {
                            $windowBytes += strlen($chunk);
                            $window = $now - $windowStarted;
                            if (self::$lowSpeed !== null && $window >= self::$lowSpeed['seconds']) {
                                if ($windowBytes < self::$lowSpeed['bytes'] * $window) {
                                    $stopped = 'arrived slower than ' . self::$lowSpeed['bytes'] . ' bytes/s for ' . self::$lowSpeed['seconds'] . ' s (setTimeouts())';
                                }
                                $windowStarted = $now;
                                $windowBytes = 0;
                            }
                        }
                        if ($stopped !== null) {
                            $body->close();
                            self::$lastError = "[AWS S3] download(): The object '{$key}' in bucket '{$bucket}' {$stopped}; the relay stopped after {$sent} bytes, so the client received a truncated download.";
                            return false;
                        }
                        $sent += strlen($chunk);
                        echo $chunk;
                        flush();
                    }
                }

                return true;
            }

            // Return content in memory
            return $body;
        } catch (AwsException $e) {
            self::$lastError = $sink !== null && $sink->exceeded
                ? self::overLimitMessage($key, $bucket, $maxBytes, $sink->declared)
                : "[AWS S3] download(): Error downloading '{$key}' from bucket '{$bucket}': " . self::awsErrorMessage($e);
            return false;
        } catch (\Throwable $e) {
            self::$lastError = $sink !== null && $sink->exceeded
                ? self::overLimitMessage($key, $bucket, $maxBytes, $sink->declared)
                : "[AWS S3] download(): Unexpected error downloading '{$key}' from bucket '{$bucket}': " . $e->getMessage();
            return false;
        }
    }

    /**
     * The sink of a download() bounded by $maxBytes: a stream over $resource that accepts writes
     * until the next one would cross $maxBytes, then refuses it (returns 0) and every write after
     * it. cURL aborts the transfer when its write callback takes fewer bytes than it was given;
     * Guzzle's PHP-stream handler just stops copying — so 'exceeded' must be checked after a call
     * that succeeded, too.
     *
     * Public state: 'exceeded' (bool) — something was refused; 'declared' (?string) — the
     * Content-Length refused before the body; 'maxBytes' (int). restart() empties it for another
     * attempt of the same request.
     *
     * @param resource $resource A 'w+' stream the accepted bytes go to (php://temp, a file).
     * @param int      $maxBytes The limit (0 or more).
     *
     * @return \Psr\Http\Message\StreamInterface The sink.
     */
    private static function downloadSink($resource, int $maxBytes): \Psr\Http\Message\StreamInterface
    {
        return new class ($resource, $maxBytes) implements \Psr\Http\Message\StreamInterface {
            use \GuzzleHttp\Psr7\StreamDecoratorTrait;

            /** @var \Psr\Http\Message\StreamInterface */
            private $stream;

            /** @var resource */
            private $resource;

            private int $written = 0;

            public bool $exceeded = false;

            public ?string $declared = null;

            /** @param resource $resource */
            public function __construct($resource, public readonly int $maxBytes)
            {
                $this->resource = $resource;
                $this->stream = \GuzzleHttp\Psr7\Utils::streamFor($resource);
            }

            /** Forgets an earlier attempt: no byte written, nothing refused. */
            public function restart(): void
            {
                if (is_resource($this->resource)) {
                    ftruncate($this->resource, 0);
                    rewind($this->resource);
                }
                $this->written = 0;
                $this->exceeded = false;
                $this->declared = null;
            }

            public function write($string): int
            {
                $length = strlen($string);
                if ($this->exceeded || $length > $this->maxBytes - $this->written) {
                    $this->exceeded = true;
                    return 0;
                }
                $this->written += $length;

                return $this->stream->write($string);
            }
        };
    }

    /**
     * GetObject bounded by the downloadSink() $sink (download()'s $maxBytes).
     *
     * - '@http' 'sink' is $sink, so the HTTP layer writes the body (and an error body) through it.
     * - '@http' 'on_headers' refuses a 2xx response that DECLARES a Content-Length over the limit,
     *   before its body is read: the exception aborts the transfer, with cURL and with the
     *   PHP-stream handler.
     * - A middleware at the ATTEMPT step — inside the SDK's retry middleware, so it runs once per
     *   attempt — restarts the sink before each attempt (a retry would otherwise write after the
     *   bytes of a failed one), and turns a transfer aborted by the limit into an S3Exception with
     *   no cause. S3Client retries any request that failed in the HTTP layer as a network error;
     *   this one would be refused again on every attempt.
     *
     * @param S3Client                           $client Ready client.
     * @param array                              $args   GetObject arguments (Bucket, Key, '@http' …).
     * @param \Psr\Http\Message\StreamInterface $sink   From downloadSink().
     *
     * @return \Aws\ResultInterface The GetObject result; check $sink->exceeded as well.
     *
     * @throws AwsException|\Throwable Whatever the request throws.
     */
    private static function getObjectLimited(S3Client $client, array $args, \Psr\Http\Message\StreamInterface $sink): \Aws\ResultInterface
    {
        $args['@http']['sink'] = $sink;
        $args['@http']['on_headers'] = static function (\Psr\Http\Message\ResponseInterface $response) use ($sink): void {
            $status = $response->getStatusCode();
            $declared = $response->getHeaderLine('Content-Length');
            if ($status < 200 || $status >= 300 || $declared === '' || !ctype_digit($declared)) {
                return;
            }
            $digits = ltrim($declared, '0');
            if (strlen($digits) > 18 || (int) $digits > $sink->maxBytes) {
                $sink->declared = $declared;
                $sink->exceeded = true;
                throw new \RuntimeException("The response declares {$declared} bytes, over the limit of {$sink->maxBytes}.");
            }
        };

        $command = $client->getCommand('GetObject', $args);
        $command->getHandlerList()->appendAttempt(
            static fn (callable $handler): callable => static function (\Aws\CommandInterface $command, ?\Psr\Http\Message\RequestInterface $request = null) use ($handler, $sink) {
                $sink->restart();

                return $handler($command, $request)->then(
                    null,
                    static function ($reason) use ($sink, $command) {
                        if ($sink->exceeded) {
                            $reason = new \Aws\S3\Exception\S3Exception('The download was stopped at its byte limit of ' . $sink->maxBytes . '.', $command);
                        }

                        return \GuzzleHttp\Promise\Create::rejectionFor($reason);
                    }
                );
            },
            self::DOWNLOAD_LIMIT_MIDDLEWARE
        );

        return $client->execute($command);
    }

    /** The getLastError() text of a download refused by its byte limit. */
    private static function overLimitMessage(string $key, string $bucket, int $maxBytes, ?string $declared): string
    {
        return $declared !== null
            ? "[AWS S3] download(): The object '{$key}' in bucket '{$bucket}' is {$declared} bytes, over the limit of {$maxBytes}; it was not downloaded."
            : "[AWS S3] download(): The object '{$key}' in bucket '{$bucket}' is larger than the limit of {$maxBytes} bytes; the download was stopped and nothing of it was kept.";
    }

    /**
     * Builds a Content-Disposition value that no object key can break out of.
     *
     * The key's last segment used to be interpolated raw into filename="…": a '"' in a key
     * (legal in S3) closed the quoted string and let the rest of the key add parameters, and a
     * non-ASCII name arrived mangled. The quoted filename is now an ASCII-only fallback with
     * every '"', '\', control and non-ASCII byte replaced by '_', and the exact name travels
     * percent-encoded in filename* (RFC 6266 / RFC 5987), which every current browser prefers.
     *
     * @param string $name File name (may be empty, may hold any bytes).
     *
     * @return string The header value, without the "Content-Disposition: " prefix.
     */
    private static function attachmentDisposition(string $name): string
    {
        if ($name === '') {
            $name = 'download';
        }

        $fallback = preg_replace('/[^\x20-\x7E]|["\\\\]/', '_', $name) ?? 'download';

        return 'attachment; filename="' . $fallback . '"; filename*=UTF-8\'\'' . rawurlencode($name);
    }

    /**
     * download()'s SAVE mode: fetches into a sibling temporary file, then renames it over $saveAs.
     *
     * With $maxBytes, the temporary file is opened first and written only through the
     * downloadSink(): an object over the limit leaves no file behind and $saveAs untouched.
     *
     * @param S3Client $client   Ready client.
     * @param array    $args     GetObject arguments (Bucket, Key).
     * @param string   $saveAs   Final destination, already validated by download().
     * @param int|null $maxBytes download()'s byte limit; null for none.
     *
     * @return bool True once $saveAs holds the complete object; false otherwise (lastError set).
     *              On false, $saveAs is exactly as it was before the call.
     *
     * @throws AwsException|\Throwable Anything getObject() throws, after the temporary file is removed.
     */
    private static function saveObjectAs(S3Client $client, array $args, string $saveAs, ?int $maxBytes = null): bool
    {
        // Same directory, so the final rename() stays on one filesystem and is atomic.
        $partial = $saveAs . '.' . bin2hex(random_bytes(6)) . '.part';
        $sink = null;
        if ($maxBytes === null) {
            $args['SaveAs'] = $partial;
        }

        try {
            if ($maxBytes !== null) {
                $sink = self::downloadSink(\GuzzleHttp\Psr7\Utils::tryFopen($partial, 'w+'), $maxBytes);
                $result = self::getObjectLimited($client, $args, $sink);
            } else {
                $result = $client->getObject($args);
            }
        } catch (\Throwable $e) {
            // The HTTP layer may still hold the partial file open through the error response;
            // Windows cannot delete an open file.
            if ($e instanceof AwsException) {
                $e->getResponse()?->getBody()->close();
            }
            $sink?->close();
            if (is_file($partial)) {
                @unlink($partial);
            }
            if ($sink !== null && $sink->exceeded) {
                self::$lastError = self::overLimitMessage((string) $args['Key'], (string) $args['Bucket'], $maxBytes, $sink->declared);
                return false;
            }
            throw $e;
        }

        $body = $result['Body'] ?? null;
        if ($sink !== null) {
            // A handler that did not write into the sink (a custom or mock one): copy the body
            // through it, still bounded.
            if ($body instanceof \Psr\Http\Message\StreamInterface && $body !== $sink) {
                while (!$sink->exceeded && !$body->eof()) {
                    $sink->write($body->read(1048576));
                }
                $body->close();
            }
            $sink->close();
            if ($sink->exceeded) {
                @unlink($partial);
                self::$lastError = self::overLimitMessage((string) $args['Key'], (string) $args['Bucket'], $maxBytes, $sink->declared);
                return false;
            }
        } elseif (!is_file($partial)) {
            // A zero-byte object may never have made the HTTP layer open its sink.
            file_put_contents($partial, $body instanceof \Psr\Http\Message\StreamInterface ? (string) $body : '');
        }
        // Release the sink before renaming: Windows refuses to rename a file that is still open.
        if ($body instanceof \Psr\Http\Message\StreamInterface) {
            $body->close();
        }

        if (!@rename($partial, $saveAs)) {
            @unlink($partial);
            self::$lastError = "[AWS S3] download(): The object was downloaded but could not be moved into place at '{$saveAs}' (is it a directory, or not writable?). The destination was left unchanged.";
            return false;
        }

        return true;
    }

    /**
     * Formats metadata of an S3 object according to the class standard.
     *
     * @param string                         $key          Full object key.
     * @param int|float|null                 $size         Size in bytes.
     * @param \DateTimeInterface|string|null $lastModified Modification date (DateTime, string or null).
     * @param string|null                    $mime         MIME type (optional).
     * @param string|null                    $checkSum     File checksum (optional).
     *
     * @return array{
     *   key:string,
     *   name:string,
     *   size:int|float,
     *   last_modified:string,
     *   mime:?string,
     *   check_sum:?string
     * }
     */
    private static function formatS3Item(string $key, int|float|null $size = 0, \DateTimeInterface|string|null $lastModified = null, ?string $mime = null, ?string $checkSum = null): array
    {
        $last = $lastModified instanceof \DateTimeInterface ? $lastModified->format('Y-m-d H:i:s') : (string)($lastModified ?? '');

        return [
            'key'          => $key,
            'name'         => self::extractName($key),
            'size'         => ($size ?? 0),
            'last_modified' => $last,
            'mime'         => $mime,
            'check_sum'    => $checkSum,
        ];
    }

    /**
     * Lists objects in a bucket/prefix.
     *
     * Options:
     * - $withMeta = true: performs a HeadObject call per item to obtain Content‑Type (additional cost).
     *
     * Return behaviour:
     * - S3 disabled (no‑op): returns [].
     * - Success: returns an array of items with (key, name, size, last_modified, mime?).
     * - Real failure (AWS/IO): returns false and populates getLastError().
     * - A listing that does not move forward — a key outside the prefix or not after the previous
     *   one, a continuation token already followed — or that is still truncated after
     *   getMaxListPages() pages (see setMaxListPages()) returns false: never a partial list.
     *
     * @param string $prefix   Prefix to filter objects (e.g. 'stock_adjustments/'), matched
     *                         verbatim: '/stock_adjustments/' only matches keys that really
     *                         start with '/'. The result is keyed by object key; each item's
     *                         last_modified is in UTC.
     * @param bool   $withMeta If true, includes the 'mime' field via HeadObject (N+1 requests).
     * @param string $bucket   Bucket name (optional; uses the class default bucket if empty).
     *
     * @return array|false Array of objects, [] in no‑op, or false on error.
     */
    public static function list(string $prefix = '', bool $withMeta = false, string $bucket = ''): array|false
    {
        $client = self::getClient();
        if (self::isNoOperation()) {
            return [];
        } elseif ($client === null) {
            return false;
        }

        $bucket = self::requireBucket('list', $bucket);
        if ($bucket === false) {
            return false;
        }

        try {
            $files = [];
            $continuation = null;
            $pages = 0;
            $markers = [];
            $lastKey = null;
            do {
                $args = ['Bucket' => $bucket, 'Prefix' => $prefix];
                if (!empty($continuation)) {
                    $args['ContinuationToken'] = $continuation;
                }

                $result = $client->listObjectsV2($args);
                $pages++;
                if (!self::listedKeysMoveForward($result['Contents'] ?? [], $prefix, $lastKey)) {
                    self::$lastError = "[AWS S3] list(): The listing of bucket '{$bucket}', prefix '{$prefix}' returned a key outside the prefix or not after the previous one (S3 lists in ascending order); refusing to return it.";
                    return false;
                }
                if (!empty($result['Contents'])) {
                    foreach ($result['Contents'] as $object) {
                        $head = $withMeta ? self::getHead($object['Key'], $bucket) : [];

                        $files[$object['Key']] = self::formatS3Item(
                            $object['Key'],
                            $object['Size'],
                            $object['LastModified'],
                            $head['ContentType'] ?? null,
                            $head['ChecksumSHA256'] ?? null
                        );
                    }
                }

                $continuation = null;
                if (!empty($result['IsTruncated'])) {
                    $continuation = $result['NextContinuationToken'] ?? null;
                    // Stopping here used to return the partial listing as if it were complete —
                    // and delete($recursive) acted on it.
                    if (empty($continuation)) {
                        self::$lastError = "[AWS S3] list(): Listing of bucket '{$bucket}', prefix '{$prefix}' is truncated but carries no continuation token; refusing to return a partial list as complete.";
                        return false;
                    }
                    $stop = self::listingCannotContinue('list', "bucket '{$bucket}', prefix '{$prefix}'", $pages, (string) $continuation, $markers);
                    if ($stop !== null) {
                        self::$lastError = "{$stop} Refusing to return a partial list as complete.";
                        return false;
                    }
                }
            } while ($continuation !== null);
            return $files;
        } catch (AwsException $e) {
            self::$lastError = "[AWS S3] list(): Error listing bucket '{$bucket}', prefix '{$prefix}': " . self::awsErrorMessage($e);
            return false;
        } catch (\Throwable $e) {
            self::$lastError = "[AWS S3] list(): Unexpected error listing bucket '{$bucket}', prefix '{$prefix}': " . $e->getMessage();
            return false;
        }
    }

    /**
     * Fetches a specific object by key from the bucket.
     *
     * - If the object does not exist, returns null.
     * - If an error occurs (other than 404), returns false and populates getLastError().
     *
     * @param string $key    Object key in S3.
     * @param string $bucket Bucket name (optional; uses the class default bucket).
     *
     * @return array|null|false Array with metadata; null if not found; false on error.
     */
    public static function find(string $key, string $bucket = ''): array|null|false
    {
        $client = self::getClient();
        if (self::isNoOperation()) {
            return null;
        } elseif ($client === null) {
            return false;
        }

        $bucket = self::requireBucket('find', $bucket);
        if ($bucket === false) {
            return false;
        }

        try {
            $result = self::getHead($key, $bucket);

            return self::formatS3Item(
                $key,
                $result['ContentLength'] ?? 0,
                $result['LastModified'] ?? null,
                $result['ContentType'] ?? null,
                $result['ChecksumSHA256'] ?? null
            );
        } catch (AwsException $e) {
            if ($e->getStatusCode() === 404) {
                return null; // object not found
            }
            self::$lastError = "[AWS S3] find(): Error fetching object '{$key}' from bucket '{$bucket}': " . self::awsErrorMessage($e);
            return false;
        } catch (\Throwable $e) {
            self::$lastError = "[AWS S3] find(): Unexpected error fetching object '{$key}' from bucket '{$bucket}': " . $e->getMessage();
            return false;
        }
    }

    /**
     * Checks whether an object exists in the bucket by reusing find().
     *
     * - Returns true if the object exists.
     * - Returns false if it does not exist or on error (getLastError() may contain details).
     *
     * @param string $key    Object key in S3.
     * @param string $bucket Bucket name (optional; uses the class default bucket if empty).
     *
     * @return bool
     */
    public static function exists(string $key, string $bucket = ''): bool
    {
        $result = self::find($key, $bucket);

        // On error find() already populates lastError; here we normalise to bool
        return $result !== null && $result !== false;
    }

    // ---------------------------------------------------------------------
    // Presigned URLs
    // ---------------------------------------------------------------------

    /**
     * A presigned GET URL: whoever holds it may download the object until it expires, with no
     * credentials of their own. Built locally (SigV4 query signing, the SDK's
     * createPresignedRequest()); nothing is sent to S3, and the object is not checked to exist.
     *
     * - The URL is signed for the "host" header only, so any client can use it. It carries
     *   X-Amz-Algorithm, X-Amz-Credential (the access key id and the scope), X-Amz-Date,
     *   X-Amz-Expires, X-Amz-SignedHeaders and X-Amz-Signature; changing any part of it — key,
     *   bucket, expiry, a response-* parameter — makes S3 answer 403.
     * - $options adds GetObject parameters that are signed into the URL: ResponseContentType,
     *   ResponseContentDisposition ('attachment; filename="report.pdf"'), ResponseCacheControl,
     *   VersionId … They may not carry Bucket or Key (see requireNoReservedOptions()).
     * - Works with an S3-compatible endpoint (setEndpoint()), e.g. Cloudflare R2 with region
     *   "auto". On R2, presigned URLs work only on the S3 API host
     *   (<account>.r2.cloudflarestorage.com), not on a custom domain of the bucket.
     * - Anyone who obtains the URL can use it until it expires (logs, browser history, a shared
     *   link): keep the expiry short.
     *
     * Return conventions: '' in no‑op mode; false on error (missing configuration, an invalid
     * bucket, an empty key, a reserved option, an expiry outside 1..604800) with getLastError().
     *
     * @param string $key              Object key, verbatim; must not be ''.
     * @param int    $expiresInSeconds Lifetime of the URL: 1 to 604800 (7 days, the SigV4 maximum).
     * @param array  $options          ADDITIONAL GetObject parameters (see above).
     * @param string $bucket           Bucket name (optional; uses the class default bucket if empty).
     *
     * @return string|false The URL; '' in no‑op mode; false on error.
     */
    public static function presignedGetUrl(string $key, int $expiresInSeconds = 900, array $options = [], string $bucket = ''): string|false
    {
        $client = self::getClient();
        if (self::isNoOperation()) {
            return '';
        } elseif ($client === null) {
            return false;
        }

        $bucket = self::requireBucket('presignedGetUrl', $bucket);
        if ($bucket === false
            || !self::requireNoReservedOptions('presignedGetUrl', $options, self::PRESIGN_GET_RESERVED_OPTIONS)
            || !self::requireObjectKey('presignedGetUrl', $key, $bucket)
            || !self::requirePresignExpiry('presignedGetUrl', $expiresInSeconds)
        ) {
            return false;
        }

        try {
            $request = self::presign($client, 'GetObject', array_merge(['Bucket' => $bucket, 'Key' => $key], $options), $expiresInSeconds, false);

            return (string) $request->getUri();
        } catch (AwsException $e) {
            self::$lastError = "[AWS S3] presignedGetUrl(): Error presigning '{$key}' in bucket '{$bucket}': " . self::awsErrorMessage($e);
            return false;
        } catch (\Throwable $e) {
            self::$lastError = "[AWS S3] presignedGetUrl(): Unexpected error presigning '{$key}' in bucket '{$bucket}': " . $e->getMessage();
            return false;
        }
    }

    /**
     * A presigned PUT: whoever holds it may upload ONE object to $key (replacing any object
     * there) until it expires — the usual way to let a browser upload straight to the bucket.
     * Built locally; nothing is sent to S3.
     *
     * WHAT IS BOUND INTO THE SIGNATURE, and what the client must therefore send exactly:
     * - $contentType, when given, is a SIGNED HEADER: the upload must carry exactly that
     *   Content-Type, or S3 (and R2) answers 403 SignatureDoesNotMatch. This is what keeps a
     *   client from storing "text/html" in a slot meant for an image, to be served back from
     *   the bucket's domain. (Recent AWS SDKs leave Content-Type out of presigned signatures on
     *   purpose; this method signs it anyway when you ask for it.) Without $contentType the
     *   client chooses the Content-Type — and S3 stores whatever it sends.
     * - $metadata becomes x-amz-meta-* entries, signed both as query parameters and as headers.
     * - The returned 'headers' list everything the client must send besides Host: send them
     *   verbatim (a browser's fetch() adds "; charset=UTF-8" to a text/* string body — send a
     *   Blob). For a browser upload, the bucket's CORS rules must allow the PUT method and these
     *   headers.
     *
     * WHAT IS NOT BOUND: the SIZE. A presigned PUT cannot cap the upload (Content-Length is not
     * signable); S3 accepts up to 5 GiB. Check the object afterwards (find()) and delete what is
     * too large, or use a multipart upload, whose parts you hand out one by one.
     *
     * Like upload(), the key must end with an extension. $options adds PutObject parameters
     * (ContentDisposition, StorageClass, Tagging, ACL …); whatever the SDK signs as a header shows
     * up in 'headers'. Parameters SigV4 cannot sign (CacheControl, ContentLength, IfNoneMatch)
     * are dropped by the SDK and NOT enforced. Bucket, Key, ContentType, Metadata, Body and
     * SourceFile are rejected (they are this method's own arguments or meaningless here).
     *
     * On Cloudflare R2 (region "auto", setEndpoint()): presigned PUT works on the S3 API host
     * only, and R2 has no presigned POST (HTML form) uploads, which is why this is a PUT.
     *
     * Return conventions: [] in no‑op mode; false on error, with getLastError(): missing
     * configuration, an invalid bucket, a key without an extension, a reserved option, an
     * expiry outside 1..604800, a malformed $contentType or $metadata (see setMetadata() for the
     * metadata rules).
     *
     * @param string      $key              Object key (must have an extension).
     * @param int         $expiresInSeconds Lifetime of the URL: 1 to 604800.
     * @param string|null $contentType      The Content-Type the upload must carry ("image/png"),
     *                                      or NULL to leave it to the client.
     * @param array       $metadata         User metadata (key => value) the object will carry.
     * @param array       $options          ADDITIONAL PutObject parameters (see above).
     * @param string      $bucket           Bucket name (optional; uses the class default bucket if empty).
     *
     * @return array{url: string, method: string, headers: array<string, string>}|array{}|false
     *         'url' to PUT to, 'method' ("PUT"), and the 'headers' the request must carry; [] in
     *         no‑op mode; false on error.
     */
    public static function presignedPutRequest(
        string $key,
        int $expiresInSeconds = 900,
        ?string $contentType = null,
        array $metadata = [],
        array $options = [],
        string $bucket = ''
    ): array|false {
        $client = self::getClient();
        if (self::isNoOperation()) {
            return [];
        } elseif ($client === null) {
            return false;
        }

        $bucket = self::requireBucket('presignedPutRequest', $bucket);
        if ($bucket === false
            || !self::requireNoReservedOptions('presignedPutRequest', $options, self::PRESIGN_PUT_RESERVED_OPTIONS)
            || !self::requirePresignExpiry('presignedPutRequest', $expiresInSeconds)
        ) {
            return false;
        }

        if (!self::hasExtension($key)) {
            self::$lastError = "[AWS S3] presignedPutRequest(): The key '{$key}' in bucket '{$bucket}' must end with an extension.";
            return false;
        }

        if ($contentType !== null && !self::isMediaType($contentType)) {
            self::$lastError = "[AWS S3] presignedPutRequest(): The content type '" . addcslashes($contentType, "\0..\37\177") . "' is not a media type (expected e.g. 'image/png').";
            return false;
        }

        $metadata = self::normaliseUserMetadata('presignedPutRequest', $metadata);
        if ($metadata === false) {
            return false;
        }

        try {
            $args = array_merge(['Bucket' => $bucket, 'Key' => $key], $options);
            if ($contentType !== null) {
                $args['ContentType'] = $contentType;
            }
            if ($metadata !== []) {
                $args['Metadata'] = $metadata;
            }

            $request = self::presign($client, 'PutObject', $args, $expiresInSeconds, $contentType !== null);

            $headers = [];
            foreach ($request->getHeaders() as $name => $values) {
                if (strcasecmp((string) $name, 'Host') !== 0) {
                    $headers[(string) $name] = implode(', ', $values);
                }
            }

            return ['url' => (string) $request->getUri(), 'method' => $request->getMethod(), 'headers' => $headers];
        } catch (AwsException $e) {
            self::$lastError = "[AWS S3] presignedPutRequest(): Error presigning '{$key}' in bucket '{$bucket}': " . self::awsErrorMessage($e);
            return false;
        } catch (\Throwable $e) {
            self::$lastError = "[AWS S3] presignedPutRequest(): Unexpected error presigning '{$key}' in bucket '{$bucket}': " . $e->getMessage();
            return false;
        }
    }

    // ---------------------------------------------------------------------
    // Multipart uploads, with the parts uploaded by the client
    // ---------------------------------------------------------------------

    /**
     * Starts a multipart upload and returns its UploadId. The flow, for a client that uploads the
     * parts itself (a browser sending a large video straight to the bucket):
     *
     *     $uploadId = S3Storage::createMultipartUpload('videos/v1.mp4', ['ContentType' => 'video/mp4']);
     *     // for each part 1..N:  $url = S3Storage::presignedUploadPartUrl('videos/v1.mp4', $uploadId, $n);
     *     //   the client PUTs the bytes of part N to $url and keeps the ETag response header
     *     // resuming:            S3Storage::listUploadedParts('videos/v1.mp4', $uploadId)
     *     S3Storage::completeMultipartUpload('videos/v1.mp4', $uploadId, $partsFromTheClient);
     *     // or give up:         S3Storage::abortMultipartUpload('videos/v1.mp4', $uploadId);
     *
     * The object's Content-Type, metadata, storage class … are fixed HERE, by the server, through
     * $options (CreateMultipartUpload parameters: ContentType, Metadata, ContentDisposition,
     * StorageClass …): a part carries only bytes, so the client cannot change them.
     *
     * Limits (S3): 1 to 10,000 parts, each from 5 MiB to 5 GiB except the last, which may be
     * smaller. Cloudflare R2 has the same limits and ALSO requires every part except the last to
     * be the SAME size. Parts left behind by an upload that is never completed or aborted are
     * stored (and billed) until removed: give the bucket a lifecycle rule that aborts incomplete
     * multipart uploads (R2 aborts them after 7 days by default).
     *
     * Like upload(), the key must end with an extension. $options may not carry Bucket or Key.
     * Do not set a ChecksumAlgorithm in $options unless the client sends that checksum with
     * every part: S3 then refuses parts without it.
     *
     * @param string $key     Object key (must have an extension).
     * @param array  $options ADDITIONAL CreateMultipartUpload parameters (see above).
     * @param string $bucket  Bucket name (optional; uses the class default bucket if empty).
     *
     * @return string|false The UploadId; '' in no‑op mode; false on error (getLastError()).
     */
    public static function createMultipartUpload(string $key, array $options = [], string $bucket = ''): string|false
    {
        $client = self::getClient();
        if (self::isNoOperation()) {
            return '';
        } elseif ($client === null) {
            return false;
        }

        $bucket = self::requireBucket('createMultipartUpload', $bucket);
        if ($bucket === false || !self::requireNoReservedOptions('createMultipartUpload', $options, self::MULTIPART_CREATE_RESERVED_OPTIONS)) {
            return false;
        }

        if (!self::hasExtension($key)) {
            self::$lastError = "[AWS S3] createMultipartUpload(): The key '{$key}' in bucket '{$bucket}' must end with an extension.";
            return false;
        }

        try {
            $result = $client->createMultipartUpload(array_merge(['Bucket' => $bucket, 'Key' => $key], $options));
            $uploadId = $result['UploadId'] ?? null;
            if (!is_string($uploadId) || $uploadId === '') {
                self::$lastError = "[AWS S3] createMultipartUpload(): The server started no upload for '{$key}' in bucket '{$bucket}' (no UploadId in the response).";
                return false;
            }

            return $uploadId;
        } catch (AwsException $e) {
            self::$lastError = "[AWS S3] createMultipartUpload(): Error starting the upload of '{$key}' to bucket '{$bucket}': " . self::awsErrorMessage($e);
            return false;
        } catch (\Throwable $e) {
            self::$lastError = "[AWS S3] createMultipartUpload(): Unexpected error starting the upload of '{$key}' to bucket '{$bucket}': " . $e->getMessage();
            return false;
        }
    }

    /**
     * A presigned UploadPart URL: whoever holds it may PUT the bytes of part $partNumber of the
     * upload, until it expires. Built locally; nothing is sent to S3. The response to that PUT
     * carries the part's ETag header, which completeMultipartUpload() needs: for a browser, the
     * bucket's CORS rules must EXPOSE the ETag header, or the page cannot read it.
     *
     * Uploading a part number again replaces that part. The URL is signed for "host" only.
     *
     * @param string $key              Object key the upload was created for.
     * @param string $uploadId         The UploadId from createMultipartUpload(); must not be '' and
     *                                 must not contain control characters.
     * @param int    $partNumber       1 to 10000.
     * @param int    $expiresInSeconds Lifetime of the URL: 1 to 604800.
     * @param string $bucket           Bucket name (optional; uses the class default bucket if empty).
     *
     * @return string|false The URL; '' in no‑op mode; false on error (getLastError()).
     */
    public static function presignedUploadPartUrl(
        string $key,
        string $uploadId,
        int $partNumber,
        int $expiresInSeconds = 900,
        string $bucket = ''
    ): string|false {
        $client = self::getClient();
        if (self::isNoOperation()) {
            return '';
        } elseif ($client === null) {
            return false;
        }

        $bucket = self::requireBucket('presignedUploadPartUrl', $bucket);
        if ($bucket === false
            || !self::requireObjectKey('presignedUploadPartUrl', $key, $bucket)
            || !self::requireUploadId('presignedUploadPartUrl', $uploadId)
            || !self::requirePresignExpiry('presignedUploadPartUrl', $expiresInSeconds)
        ) {
            return false;
        }

        if ($partNumber < 1 || $partNumber > self::MAX_PART_NUMBER) {
            self::$lastError = "[AWS S3] presignedUploadPartUrl(): The part number must be from 1 to " . self::MAX_PART_NUMBER . ", got {$partNumber}.";
            return false;
        }

        try {
            $request = self::presign($client, 'UploadPart', [
                'Bucket'     => $bucket,
                'Key'        => $key,
                'UploadId'   => $uploadId,
                'PartNumber' => $partNumber,
            ], $expiresInSeconds, false);

            return (string) $request->getUri();
        } catch (AwsException $e) {
            self::$lastError = "[AWS S3] presignedUploadPartUrl(): Error presigning part {$partNumber} of '{$key}' in bucket '{$bucket}': " . self::awsErrorMessage($e);
            return false;
        } catch (\Throwable $e) {
            self::$lastError = "[AWS S3] presignedUploadPartUrl(): Unexpected error presigning part {$partNumber} of '{$key}' in bucket '{$bucket}': " . $e->getMessage();
            return false;
        }
    }

    /**
     * The parts of a multipart upload that S3 already holds, to resume an interrupted upload:
     * upload the missing part numbers, then complete with the whole list. Follows the listing
     * page by page (S3 returns at most 1000 parts per page); each page's NextPartNumberMarker must
     * be above the previous one and below 10000, S3's last part number, so the loop always ends.
     *
     * Each item has S3's own names, so the list can go straight to completeMultipartUpload():
     * 'PartNumber' (int), 'ETag' (string, quoted as S3 returns it), 'Size' (int, bytes) and
     * 'LastModified' ('Y-m-d H:i:s', UTC, or '' when S3 gives none). Sorted by part number.
     *
     * @param string $key      Object key the upload was created for.
     * @param string $uploadId The UploadId from createMultipartUpload().
     * @param string $bucket   Bucket name (optional; uses the class default bucket if empty).
     *
     * @return array|false The parts ([] when none yet; [] in no‑op mode); false on error, including
     *                     an UploadId that S3 does not know (NoSuchUpload: never created, already
     *                     completed or aborted) and a truncated listing that cannot be continued.
     */
    public static function listUploadedParts(string $key, string $uploadId, string $bucket = ''): array|false
    {
        $client = self::getClient();
        if (self::isNoOperation()) {
            return [];
        } elseif ($client === null) {
            return false;
        }

        $bucket = self::requireBucket('listUploadedParts', $bucket);
        if ($bucket === false
            || !self::requireObjectKey('listUploadedParts', $key, $bucket)
            || !self::requireUploadId('listUploadedParts', $uploadId)
        ) {
            return false;
        }

        try {
            $parts = [];
            $marker = null;
            do {
                $args = ['Bucket' => $bucket, 'Key' => $key, 'UploadId' => $uploadId];
                if ($marker !== null) {
                    $args['PartNumberMarker'] = $marker;
                }
                $page = $client->listParts($args);

                foreach ($page['Parts'] ?? [] as $part) {
                    $modified = $part['LastModified'] ?? null;
                    $number = (int) ($part['PartNumber'] ?? 0);
                    $parts[$number] = [
                        'PartNumber'   => $number,
                        'ETag'         => (string) ($part['ETag'] ?? ''),
                        'Size'         => (int) ($part['Size'] ?? 0),
                        'LastModified' => $modified instanceof \DateTimeInterface
                            ? (new \DateTimeImmutable('@' . $modified->getTimestamp()))->format('Y-m-d H:i:s')
                            : (string) ($modified ?? ''),
                    ];
                }

                $previous = $marker;
                $marker = null;
                if (!empty($page['IsTruncated'])) {
                    $next = $page['NextPartNumberMarker'] ?? null;
                    // A marker that does not move forward would loop for ever; one at the last part
                    // number or beyond leaves no part to list. So at most 9,999 pages are followed.
                    $next = filter_var($next, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1, 'max_range' => self::MAX_PART_NUMBER - 1]]);
                    if ($next === false || ($previous !== null && $next <= (int) $previous)) {
                        self::$lastError = "[AWS S3] listUploadedParts(): The part listing of '{$key}' in bucket '{$bucket}' is truncated but cannot be continued; refusing to return a partial list as complete.";
                        return false;
                    }
                    $marker = (int) $next;
                }
            } while ($marker !== null);

            ksort($parts);

            return array_values($parts);
        } catch (AwsException $e) {
            self::$lastError = "[AWS S3] listUploadedParts(): Error listing the parts of '{$key}' in bucket '{$bucket}': " . self::awsErrorMessage($e);
            return false;
        } catch (\Throwable $e) {
            self::$lastError = "[AWS S3] listUploadedParts(): Unexpected error listing the parts of '{$key}' in bucket '{$bucket}': " . $e->getMessage();
            return false;
        }
    }

    /**
     * Completes a multipart upload: S3 joins the parts, in part-number order, into the object.
     *
     * $parts usually comes from the CLIENT (the ETags it collected), so it is validated here and a
     * malformed list returns false — no exception, and nothing is sent: it must be a non-empty
     * list of at most 10,000 entries, each an array with 'PartNumber' (an int, or a string of
     * digits, from 1 to 10000) and 'ETag' (a non-empty string of printable ASCII, quoted or not);
     * other keys are ignored, so listUploadedParts()'s items work as they are. A part number given
     * twice is refused. The entries are sent sorted by part number, which S3 requires. That covers
     * the CONTENT of the list (and S3's refusals below), not an argument of the wrong type: $parts
     * is an array parameter, so a decoded body whose "parts" is a string or null raises PHP's
     * \TypeError. Check is_array() on what the client sent before passing it.
     *
     * S3 refuses (and this returns false) a part that was never uploaded, an ETag that does not
     * match, and a part smaller than 5 MiB that is not the last. Until it succeeds, the parts stay
     * stored; abortMultipartUpload() removes them.
     *
     * @param string $key      Object key the upload was created for.
     * @param string $uploadId The UploadId from createMultipartUpload().
     * @param array  $parts    The parts, as described above.
     * @param string $bucket   Bucket name (optional; uses the class default bucket if empty).
     *
     * @throws \TypeError When an argument is not of its declared type ($parts not an array).
     * @return bool True on success or no‑op; false on error (getLastError()).
     */
    public static function completeMultipartUpload(string $key, string $uploadId, array $parts, string $bucket = ''): bool
    {
        $client = self::getClient();
        if (self::isNoOperation()) {
            return true;
        } elseif ($client === null) {
            return false;
        }

        $bucket = self::requireBucket('completeMultipartUpload', $bucket);
        if ($bucket === false
            || !self::requireObjectKey('completeMultipartUpload', $key, $bucket)
            || !self::requireUploadId('completeMultipartUpload', $uploadId)
        ) {
            return false;
        }

        $sorted = self::normaliseCompletedParts($parts);
        if (is_string($sorted)) {
            self::$lastError = "[AWS S3] completeMultipartUpload(): {$sorted} Nothing was sent.";
            return false;
        }

        try {
            $client->completeMultipartUpload([
                'Bucket'          => $bucket,
                'Key'             => $key,
                'UploadId'        => $uploadId,
                'MultipartUpload' => ['Parts' => $sorted],
            ]);

            return true;
        } catch (AwsException $e) {
            self::$lastError = "[AWS S3] completeMultipartUpload(): Error completing the upload of '{$key}' to bucket '{$bucket}': " . self::awsErrorMessage($e);
            return false;
        } catch (\Throwable $e) {
            self::$lastError = "[AWS S3] completeMultipartUpload(): Unexpected error completing the upload of '{$key}' to bucket '{$bucket}': " . $e->getMessage();
            return false;
        }
    }

    /**
     * Aborts a multipart upload: S3 deletes the parts uploaded so far, and a part still being
     * uploaded may complete after this (abort again once it has, if you must be sure).
     *
     * An UploadId S3 does not know (NoSuchUpload — never created, already completed or already
     * aborted) returns TRUE: either way no upload is pending under it. getLastError() then says so.
     *
     * @param string $key      Object key the upload was created for.
     * @param string $uploadId The UploadId from createMultipartUpload().
     * @param string $bucket   Bucket name (optional; uses the class default bucket if empty).
     *
     * @return bool True when the upload is no longer pending, or in no‑op; false on error.
     */
    public static function abortMultipartUpload(string $key, string $uploadId, string $bucket = ''): bool
    {
        $client = self::getClient();
        if (self::isNoOperation()) {
            return true;
        } elseif ($client === null) {
            return false;
        }

        $bucket = self::requireBucket('abortMultipartUpload', $bucket);
        if ($bucket === false
            || !self::requireObjectKey('abortMultipartUpload', $key, $bucket)
            || !self::requireUploadId('abortMultipartUpload', $uploadId)
        ) {
            return false;
        }

        try {
            $client->abortMultipartUpload(['Bucket' => $bucket, 'Key' => $key, 'UploadId' => $uploadId]);

            return true;
        } catch (AwsException $e) {
            if ($e->getStatusCode() === 404 || $e->getAwsErrorCode() === 'NoSuchUpload') {
                self::$lastError = "[AWS S3] abortMultipartUpload(): No such upload for '{$key}' in bucket '{$bucket}' (already completed or aborted); nothing is pending under it.";
                return true;
            }
            self::$lastError = "[AWS S3] abortMultipartUpload(): Error aborting the upload of '{$key}' to bucket '{$bucket}': " . self::awsErrorMessage($e);
            return false;
        } catch (\Throwable $e) {
            self::$lastError = "[AWS S3] abortMultipartUpload(): Unexpected error aborting the upload of '{$key}' to bucket '{$bucket}': " . $e->getMessage();
            return false;
        }
    }

    // ---------------------------------------------------------------------
    // User metadata
    // ---------------------------------------------------------------------

    /**
     * The user metadata of an object (what was stored as x-amz-meta-* headers), read with one
     * HeadObject. Keys come back lowercase and without the "x-amz-meta-" prefix, as S3 returns
     * them: ['owner' => '42']. A value S3 stored from non-ASCII text comes back RFC 2047-encoded
     * ("=?UTF-8?B?...?="); setMetadata() refuses non-ASCII values for that reason.
     *
     * @param string $key    Object key.
     * @param string $bucket Bucket name (optional; uses the class default bucket if empty).
     *
     * @return array|null|false The metadata ([] when there is none; [] in no‑op mode); null when
     *                          the object does not exist; false on error (getLastError()).
     */
    public static function getMetadata(string $key, string $bucket = ''): array|null|false
    {
        $client = self::getClient();
        if (self::isNoOperation()) {
            return [];
        } elseif ($client === null) {
            return false;
        }

        $bucket = self::requireBucket('getMetadata', $bucket);
        if ($bucket === false || !self::requireObjectKey('getMetadata', $key, $bucket)) {
            return false;
        }

        try {
            $head = self::getHead($key, $bucket);
            $metadata = [];
            foreach ((array) ($head['Metadata'] ?? []) as $name => $value) {
                $metadata[strtolower((string) $name)] = (string) $value;
            }

            return $metadata;
        } catch (AwsException $e) {
            if ($e->getStatusCode() === 404) {
                return null;
            }
            self::$lastError = "[AWS S3] getMetadata(): Error reading the metadata of '{$key}' in bucket '{$bucket}': " . self::awsErrorMessage($e);
            return false;
        } catch (\Throwable $e) {
            self::$lastError = "[AWS S3] getMetadata(): Unexpected error reading the metadata of '{$key}' in bucket '{$bucket}': " . $e->getMessage();
            return false;
        }
    }

    /**
     * REPLACES the user metadata of an object with $metadata ([] removes it all). S3 cannot edit
     * metadata in place: this is a copy of the object onto itself with MetadataDirective=REPLACE,
     * preceded by a HeadObject. To add one entry, read with getMetadata(), merge, and write back.
     *
     * What the copy-to-self keeps, and what it does not:
     * - REPLACE replaces the system headers too, so ContentType, CacheControl, ContentDisposition,
     *   ContentEncoding, ContentLanguage, Expires and WebsiteRedirectLocation are read from the
     *   HeadObject and sent again, and so are a StorageClass other than STANDARD and an SSE-KMS
     *   key (an SSE-S3 object is re-encrypted by the bucket default). $options overrides any of
     *   them — e.g. $options['ContentType'] changes the type in the same copy.
     * - Tags are kept (S3 copies them by default). An object ACL is NOT: pass $options['ACL']
     *   again if the object had one (buckets with ACLs disabled, the default, have none).
     * - The copy is conditional on the ETag the HeadObject saw (CopySourceIfMatch), so an object
     *   replaced in between is not overwritten with stale headers: that returns false and the
     *   object is left as the other writer left it. Pass $options['CopySourceIfMatch'] yourself
     *   to make it conditional on an ETag you read earlier.
     * - LastModified changes; on a versioned bucket a new version is written and the old one
     *   stays. One CopyObject: an object larger than 5 GiB is refused by S3 (false). An object
     *   encrypted with a customer-provided key (SSE-C) cannot be read by the HeadObject and fails.
     * - No ChecksumAlgorithm is sent on any endpoint, whatever setCopyChecksumAlgorithm() says
     *   (copy() follows that setting): Cloudflare R2 does not support it on CopyObject. R2
     *   supports the REPLACE directive and the copy-source conditions used here.
     *
     * METADATA RULES (shared with presignedPutRequest()), checked before any request: keys are
     * HTTP header-name tokens (letters, digits and !#$%&'*+.^_`|~-), lowercased here as S3 would
     * — two keys that differ only in case are refused; values are strings (an int is accepted and
     * cast) of printable ASCII without leading or trailing spaces, so they read back exactly as
     * written (S3 would trim, and RFC 2047-encode non-ASCII); keys and values together may not
     * exceed 2048 bytes, S3's limit. Percent-encode or base64 a value that needs more.
     *
     * @param string $key      Object key (the object must exist).
     * @param array  $metadata The new user metadata, key => value, keys without "x-amz-meta-".
     * @param array  $options  ADDITIONAL CopyObject parameters (ContentType, CacheControl,
     *                         StorageClass, ACL, CopySourceIfMatch …). Must not contain Bucket,
     *                         Key, CopySource, MetadataDirective or Metadata (case-insensitive).
     * @param string $bucket   Bucket name (optional; uses the class default bucket if empty).
     *
     * @return bool True on success or no‑op; false on error (getLastError()), including a missing
     *              object and an object changed during the call.
     */
    public static function setMetadata(string $key, array $metadata, array $options = [], string $bucket = ''): bool
    {
        $client = self::getClient();
        if (self::isNoOperation()) {
            return true;
        } elseif ($client === null) {
            return false;
        }

        $bucket = self::requireBucket('setMetadata', $bucket);
        if ($bucket === false
            || !self::requireNoReservedOptions('setMetadata', $options, self::SET_METADATA_RESERVED_OPTIONS)
            || !self::requireObjectKey('setMetadata', $key, $bucket)
        ) {
            return false;
        }

        $metadata = self::normaliseUserMetadata('setMetadata', $metadata);
        if ($metadata === false) {
            return false;
        }

        try {
            $head = self::getHead($key, $bucket);
        } catch (AwsException $e) {
            self::$lastError = $e->getStatusCode() === 404
                ? "[AWS S3] setMetadata(): The object '{$key}' does not exist in bucket '{$bucket}'."
                : "[AWS S3] setMetadata(): Error reading '{$key}' in bucket '{$bucket}': " . self::awsErrorMessage($e);
            return false;
        } catch (\Throwable $e) {
            self::$lastError = "[AWS S3] setMetadata(): Unexpected error reading '{$key}' in bucket '{$bucket}': " . $e->getMessage();
            return false;
        }

        $args = [
            'Bucket'            => $bucket,
            'Key'               => $key,
            'CopySource'        => $bucket . '/' . str_replace('%2F', '/', rawurlencode($key)),
            'MetadataDirective' => 'REPLACE',
            'Metadata'          => $metadata,
        ];
        foreach (self::PRESERVED_SYSTEM_HEADERS as $header) {
            if (is_string($head[$header] ?? null) && $head[$header] !== '') {
                $args[$header] = $head[$header];
            }
        }
        if (($head['Expires'] ?? null) instanceof \DateTimeInterface) {
            $args['Expires'] = $head['Expires'];
        }
        if (is_string($head['StorageClass'] ?? null) && $head['StorageClass'] !== '' && $head['StorageClass'] !== 'STANDARD') {
            $args['StorageClass'] = $head['StorageClass'];
        }
        if (in_array($head['ServerSideEncryption'] ?? null, ['aws:kms', 'aws:kms:dsse'], true)) {
            $args['ServerSideEncryption'] = $head['ServerSideEncryption'];
            if (is_string($head['SSEKMSKeyId'] ?? null) && $head['SSEKMSKeyId'] !== '') {
                $args['SSEKMSKeyId'] = $head['SSEKMSKeyId'];
            }
            if (!empty($head['BucketKeyEnabled'])) {
                $args['BucketKeyEnabled'] = true;
            }
        }
        if (is_string($head['ETag'] ?? null) && $head['ETag'] !== '') {
            $args['CopySourceIfMatch'] = $head['ETag'];
        }
        // The caller's options win over what was carried over (but never over the reserved keys).
        $args = array_merge($args, $options);

        try {
            $client->copyObject($args);

            return true;
        } catch (AwsException $e) {
            if ($e->getStatusCode() === 412) {
                self::$lastError = "[AWS S3] setMetadata(): The object '{$key}' in bucket '{$bucket}' changed while its metadata was being replaced; nothing was changed. Read it again and retry.";
                return false;
            }
            self::$lastError = "[AWS S3] setMetadata(): Error replacing the metadata of '{$key}' in bucket '{$bucket}': " . self::awsErrorMessage($e);
            return false;
        } catch (\Throwable $e) {
            self::$lastError = "[AWS S3] setMetadata(): Unexpected error replacing the metadata of '{$key}' in bucket '{$bucket}': " . $e->getMessage();
            return false;
        }
    }

    // ---------------------------------------------------------------------
    // Helpers of the presigned, multipart and metadata methods
    // ---------------------------------------------------------------------

    /**
     * Presigns $operation with SigV4 query signing, valid from now for $expiresIn seconds.
     *
     * The start time is passed explicitly, so X-Amz-Expires is exactly $expiresIn (the SDK would
     * otherwise read the clock twice, and a second boundary in between shortens it by one).
     *
     * $signContentType: recent SDK versions leave Content-Type out of a presigned signature on
     * purpose (getPresignHeaderDenyList()), which lets the client upload any type. When it is
     * TRUE, the request is serialized as createPresignedRequest() does and signed by an S3 signer
     * whose deny list keeps Content-Type, so it becomes a signed header. On an SDK that signs
     * Content-Type anyway, the override changes nothing.
     *
     * @throws \Throwable Whatever the SDK throws.
     */
    private static function presign(S3Client $client, string $operation, array $args, int $expiresIn, bool $signContentType): \Psr\Http\Message\RequestInterface
    {
        $now = time();
        $command = $client->getCommand($operation, $args);
        if (!$signContentType) {
            return $client->createPresignedRequest($command, $now + $expiresIn, ['start_time' => $now]);
        }

        $handlers = $command->getHandlerList();
        $handlers->remove('signer');
        if (empty($command['ChecksumAlgorithm']) && empty($command['AddContentMD5'])) {
            $handlers->remove('s3.checksum');
        }
        $request = \Aws\serialize($command);

        $signer = new class('s3', (string) $client->getConfig('signing_region')) extends \Aws\Signature\S3SignatureV4 {
            protected function getPresignHeaderDenyList(): array
            {
                return ['x-amz-user-agent' => true];
            }
        };

        return $signer->presign($request, $client->getCredentials()->wait(), $now + $expiresIn, ['start_time' => $now]);
    }

    /** Fails (lastError set) when $seconds is outside 1..604800. */
    private static function requirePresignExpiry(string $method, int $seconds): bool
    {
        if ($seconds < 1 || $seconds > self::PRESIGN_MAX_SECONDS) {
            self::$lastError = "[AWS S3] {$method}(): The expiry must be from 1 to " . self::PRESIGN_MAX_SECONDS . " seconds (7 days, the SigV4 maximum), got {$seconds}.";
            return false;
        }

        return true;
    }

    /**
     * Fails (lastError set) on an empty key: presigning or listing with no key addresses the
     * BUCKET (a presigned GET of "" is a presigned ListObjects).
     */
    private static function requireObjectKey(string $method, string $key, string $bucket): bool
    {
        if ($key === '') {
            self::$lastError = "[AWS S3] {$method}(): The key in bucket '{$bucket}' cannot be empty.";
            return false;
        }

        return true;
    }

    /** Fails (lastError set) on an empty UploadId or one with control characters. */
    private static function requireUploadId(string $method, string $uploadId): bool
    {
        if ($uploadId === '' || preg_match('/[\x00-\x1F\x7F]/', $uploadId) === 1) {
            self::$lastError = "[AWS S3] {$method}(): The UploadId must be a non-empty string without control characters.";
            return false;
        }

        return true;
    }

    /** Whether $value is a media type such as "image/png" or "text/plain; charset=utf-8". */
    private static function isMediaType(string $value): bool
    {
        return preg_match('~^[A-Za-z0-9!#$&^_.+\-]+/[A-Za-z0-9!#$&^_.+\-]+(?:[ \t]*;[\x20-\x7E]*)?$~D', $value) === 1;
    }

    /**
     * User metadata checked against the rules in setMetadata()'s docblock, with lowercase keys.
     *
     * @return array<string, string>|false False with lastError set when a rule is broken.
     */
    private static function normaliseUserMetadata(string $method, array $metadata): array|false
    {
        $normalised = [];
        $bytes = 0;
        foreach ($metadata as $name => $value) {
            if (is_int($name)) {
                self::$lastError = "[AWS S3] {$method}(): The metadata must be key => value pairs; got the integer key {$name} (a list instead of a map?).";
                return false;
            }
            $shownName = addcslashes($name, "\0..\37\177");
            if ($name === '' || strspn($name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!#$%&'*+.^_`|~-") !== strlen($name)) {
                self::$lastError = "[AWS S3] {$method}(): The metadata key '{$shownName}' is not a header-name token (letters, digits and !#\$%&'*+.^_`|~-).";
                return false;
            }
            if (is_int($value)) {
                $value = (string) $value;
            }
            if (!is_string($value)) {
                self::$lastError = "[AWS S3] {$method}(): The value of metadata key '{$shownName}' must be a string, got " . get_debug_type($value) . '.';
                return false;
            }
            if (preg_match('/[^\x20-\x7E]/', $value) === 1 || trim($value, ' ') !== $value) {
                self::$lastError = "[AWS S3] {$method}(): The value of metadata key '{$shownName}' must be printable ASCII without leading or trailing spaces (percent-encode or base64 it).";
                return false;
            }

            $lower = strtolower($name);
            if (isset($normalised[$lower])) {
                self::$lastError = "[AWS S3] {$method}(): The metadata key '{$shownName}' is given twice (keys are case-insensitive).";
                return false;
            }
            $normalised[$lower] = $value;
            $bytes += strlen($lower) + strlen($value);
        }

        if ($bytes > self::USER_METADATA_MAX_BYTES) {
            self::$lastError = "[AWS S3] {$method}(): The metadata takes {$bytes} bytes; S3 allows " . self::USER_METADATA_MAX_BYTES . ' (keys and values together).';
            return false;
        }

        return $normalised;
    }

    /**
     * The parts of completeMultipartUpload(), validated and sorted.
     *
     * @return list<array{PartNumber: int, ETag: string}>|string The parts, or what is wrong with them.
     */
    private static function normaliseCompletedParts(array $parts): array|string
    {
        if ($parts === []) {
            return 'The list of parts is empty.';
        }
        if (count($parts) > self::MAX_PART_NUMBER) {
            return 'The list holds more than ' . self::MAX_PART_NUMBER . ' parts.';
        }

        $sorted = [];
        foreach ($parts as $index => $part) {
            $at = 'Part entry ' . var_export($index, true);
            if (!is_array($part)) {
                return "{$at} is not an array with PartNumber and ETag.";
            }

            $number = $part['PartNumber'] ?? null;
            if (is_string($number) && $number !== '' && strlen($number) <= 5 && ctype_digit($number)) {
                $number = (int) $number;
            }
            if (!is_int($number) || $number < 1 || $number > self::MAX_PART_NUMBER) {
                return "{$at} has no PartNumber from 1 to " . self::MAX_PART_NUMBER . '.';
            }

            $etag = $part['ETag'] ?? null;
            if (!is_string($etag) || $etag === '' || strlen($etag) > 1024 || preg_match('/[^\x20-\x7E]/', $etag) === 1) {
                return "{$at} has no ETag (a non-empty string of printable ASCII).";
            }

            if (isset($sorted[$number])) {
                return "Part number {$number} is given twice.";
            }
            $sorted[$number] = ['PartNumber' => $number, 'ETag' => $etag];
        }
        ksort($sorted);

        return array_values($sorted);
    }

    /**
     * The detail of an AwsException for getLastError(), on one line.
     *
     * The service's own message when there is one. A failure with no service answer — a refused
     * connection, a pinned connection refusing an unpinned host, a redirect that is not followed —
     * has none (getAwsErrorMessage() is null), and used to leave the detail EMPTY; the transport's
     * message (the exception the SDK wrapped) is given instead.
     */
    private static function awsErrorMessage(AwsException $e): string
    {
        $message = $e->getAwsErrorMessage();
        if (!is_string($message) || $message === '') {
            $message = $e->getPrevious()?->getMessage() ?? $e->getMessage();
        }

        return self::oneLine((string) $message);
    }

    /**
     * The end of a deleteAllVersions() message that stops a listing early: '' when S3 has refused
     * no version so far, else "; N version(s) could NOT be deleted (first failure: version 'v' —
     * Code: Message)", the service's text through oneLine().
     *
     * @param array<string, mixed>|null $firstFailure The first entry of a DeleteObjects Errors.
     */
    private static function refusedVersions(int $failed, ?array $firstFailure): string
    {
        if ($failed === 0) {
            return '';
        }

        return sprintf(
            "; %d version(s) could NOT be deleted (first failure: version '%s' — %s: %s)",
            $failed,
            self::oneLine((string) ($firstFailure['VersionId'] ?? '?')),
            self::oneLine((string) ($firstFailure['Code'] ?? '?')),
            self::oneLine((string) ($firstFailure['Message'] ?? ''))
        );
    }

    /**
     * Text that came from outside (a service's message), made safe for one log line: runs of
     * whitespace become one space, the text is cut to its first SERVICE_TEXT_MAX_BYTES bytes (on a
     * UTF-8 character boundary, "…" appended), and every other control byte is escaped ("\033",
     * "\000" …), which can make the result up to four times that long.
     */
    private static function oneLine(string $text): string
    {
        $text = trim((string) preg_replace('/\s+/', ' ', $text));
        if (strlen($text) > self::SERVICE_TEXT_MAX_BYTES) {
            // Back off to the start of the character the cut falls in (UTF-8 continuation bytes are
            // 10xxxxxx; at most 3 of them, so invalid UTF-8 cannot move the cut further).
            $cut = self::SERVICE_TEXT_MAX_BYTES;
            for ($i = 0; $i < 3 && (ord($text[$cut]) & 0xC0) === 0x80; $i++) {
                $cut--;
            }
            $text = substr($text, 0, $cut) . '…';
        }

        return addcslashes($text, "\0..\37\177");
    }

    /**
     * Returns the last error message recorded.
     * It is set when an error occurs in any method of the class.
     *
     * @return string|null Error message or null if there has been no error since the last call to getClient().
     */
    public static function getLastError(): ?string
    {
        return self::$lastError;
    }
}
