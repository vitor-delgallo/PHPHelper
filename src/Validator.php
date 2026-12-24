<?php

namespace VD\PHPHelper;

class Validator {
    /**
     * Values that isCompletelyEmpty() treats as "empty" once normalized
     * (whitespace stripped, uppercased). See isCompletelyEmpty().
     *
     * @var string[]
     */
    private const COMPLETELY_EMPTY_SENTINELS = [
        'UNDEFINED', 'NULL', 'FALSE', '{}', '[]', 'N', 'NO', 'TNO',
    ];

    /**
     * The characters validatePassword() counts as "special".
     * Anything outside this set (and outside A-Z a-z 0-9) counts only toward the total length.
     *
     * @var string
     */
    private const PASSWORD_SPECIAL_CHARS = '!@#$%^&*()-_=+{};:,<.>';

    /**
     * Checks whether the given string is a valid hexadecimal value.
     *
     * Accepts only the characters 0-9 a-f A-F. There is no "0x" prefix handling, no sign and
     * no whitespace tolerance: "0xFF", "+FF" and " FF" are all rejected.
     *
     * @param string|null $value The string to test.
     * @return bool TRUE only if every character is a hex digit. FALSE for null, for the empty
     *              string, and — because this check cannot be answered without it — FALSE if
     *              ext-ctype is not loaded. ctype ships with PHP and is enabled by default, so
     *              that last case means "unable to tell", not "not hex".
     *
     * @ref https://stackoverflow.com/questions/13112934/ishex-and-isocta-functions
     */
    public static function isHex(?string $value): bool {
        if(!extension_loaded('ctype') || $value === null || $value === '') {
            return false;
        }
        return ctype_xdigit($value);
    }

    /**
     * Checks whether the given string is a valid octal value.
     *
     * Validates the CHARACTER SET directly: every character must be 0-7. There is no sign, no
     * whitespace and no prefix tolerance — "+7", " 7", "7 ", "-0", "0o7" and "8" are all
     * rejected. A leading zero is fine ("0700"), since that is how octal is normally written.
     *
     * This method does NOT round-trip through octdec()/decoct(). octdec() silently DISCARDS
     * invalid characters, which made "+7" and " 7" report as octal and additionally raised
     * E_DEPRECATED on exactly the invalid input a validator exists to reject.
     * File::getPermissionMode() gates chmod modes on this method, so a false positive here
     * becomes a wrong file permission.
     *
     * @param string|null $value The string to test.
     * @return bool TRUE only if the string is non-empty and consists solely of the digits 0-7.
     *              FALSE for null and for the empty string.
     *
     * @ref https://stackoverflow.com/questions/13112934/ishex-and-isocta-functions
     */
    public static function isOctal(?string $value): bool {
        if($value === null || $value === '') {
            return false;
        }
        return strspn($value, '01234567') === strlen($value);
    }

    /**
     * Checks whether the given date string is valid according to the specified format.
     *
     * The date must match the format EXACTLY: the parsed date is re-formatted and compared
     * against the input, so "2024-1-5" is NOT valid for "Y-m-d" and overflow dates such as
     * "2024-02-30" are rejected rather than rolled over into March. Fields the format lacks are
     * never taken from the clock, so the answer does not depend on the day it is asked; the full
     * rules (DST gaps, yearless formats) are on DateTime::validateDate().
     *
     * @param string|null $date The date string to validate. Null or "" returns FALSE.
     * @param string|null $format The expected format (see date()). When null or "", the
     *                            PROCESS-WIDE default from DateTime::getDefaultFormat() is used
     *                            — which is mutable global state (DateTime::setDefaultFormat())
     *                            and defaults to "Y-m-d". Pass an explicit format if the result
     *                            must not depend on that global.
     * @return bool TRUE only if $date is a real date exactly matching $format.
     *
     * @ref https://stackoverflow.com/questions/19271381/correctly-determine-if-date-string-is-a-valid-date-in-that-format
     */
    public static function validateDate(?string $date, ?string $format = null): bool {
        return DateTime::validateDate($date, $format);
    }

    /**
     * Validates the SYNTAX of an email address, refusing what SMTP's rules do not allow, and
     * PHPMailer refuses to send to. This is the library's one rule for it: Mailer::validateMail()
     * answers the same.
     *
     * This is a check of the form only. It does NOT verify that the domain resolves, that an MX
     * record exists, or that the mailbox can receive mail — a syntactically valid address may
     * still be undeliverable. Do not treat a TRUE here as proof the address is real; for the
     * domain, see emailDomainReceivesMail().
     *
     *   - Before the "@": 1 to 64 characters, letters, digits and !#$%&'*+-/=?^_`{|}~, with single
     *     dots between them (RFC 5321, 4.5.3.1.1; RFC 5322, 3.2.3). The quoted form ("a b"@...) is
     *     not accepted.
     *   - The domain: two labels or more, each of 1 to 63 letters, digits and hyphens, with no
     *     hyphen at its ends, the last one starting with a letter as every top-level domain does
     *     (RFC 1123, 2.1; RFC 1035, 2.3.4) — or an IPv4 address in brackets,
     *     "user@[192.168.0.1]"; without them it is refused, and so are leading zeros, which SMTP
     *     allows and PHPMailer does not. An underscore is not a host name's.
     *   - 254 characters in all: SMTP's path has 256, and its "<" and ">" take two (RFC 5321,
     *     4.5.3.1.3; erratum 1690 of RFC 3696).
     *
     * A label ending in a hyphen, an underscore in the domain, a last label starting with a digit
     * and the two lengths used to pass, so an address could be stored that PHPMailer refused at
     * every later send. Whitespace and control characters (CR, LF, TAB, NUL, DEL...) are refused
     * anywhere, the ends included: "user@example.com\n" in a To:/Reply-To: header is a header
     * injection.
     *
     * An accented address is not accepted as typed: put its domain in punycode first
     * (idn_to_ascii()).
     *
     * @param string|null $email The email address to validate. Null or "" returns FALSE.
     * @return bool TRUE if the address is syntactically valid, FALSE otherwise.
     */
    public static function validateMail(?string $email): bool {
        $at = strrpos($email ?? '', '@');
        // $at is the length of the local part. The domain needs no limit of its own (253): with an
        // "@" and one character before it, 254 in all leave it 252.
        if ($at === false || $at > 64 || strlen($email) > 254) {
            return false;
        }

        $atom = '[A-Za-z0-9_!#$%&\'*+\-\/=?^`{|}~]+';
        if (preg_match('/^' . $atom . '(?:\.' . $atom . ')*$/D', substr($email, 0, $at)) !== 1) {
            return false;
        }

        // A label is its first character and $rest; only the last one must start with a letter.
        $rest = '(?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?';
        $octet = '(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])';

        return preg_match(
            '/^(?:(?:[A-Za-z0-9]' . $rest . '\.)+[A-Za-z]' . $rest . '|\[(?:' . $octet . '\.){3}' . $octet . '\])$/D',
            substr($email, $at + 1)
        ) === 1;
    }

    /**
     * Whether the DOMAIN of an e-mail address can receive mail at all, asked of the DNS: a domain
     * with a mail server (MX), or without one but with an address of its own, which is where mail
     * goes then (RFC 5321, 5.1). FALSE for a domain that does not exist and for one that says it
     * takes no mail ("MX 0 .", RFC 7505). A letter to either would only come back, and letters
     * that come back are what a mail provider counts against the mailbox that sent them — a typo
     * such as "gmial.com" in a form that sends a confirmation costs that mailbox reputation.
     *
     * Whether the MAILBOX exists cannot be known without writing to it. Check the syntax first
     * (validateMail()): this only looks at what follows the last "@".
     *
     * It FAILS OPEN when the DNS of this side is down: finding nothing only means "does not exist"
     * while the resolver is answering, and a failed lookup looks the same as an empty one (on some
     * systems PHP reports them alike). So before saying FALSE the root of the DNS is asked for; if
     * not even that answers, the address passes. Nobody is turned away because the server's DNS
     * is down. Likewise, an internationalized domain passes unchecked when the intl extension is
     * missing (it cannot be put in the ASCII form the DNS needs).
     *
     * @param string $email The address; only the part after the last "@" is used.
     * @param callable|null $lookup fn(string $name, int $type): array, the records found ([] for
     *                              none and for a failed lookup); NULL asks the DNS through
     *                              dns_get_record(). For tests, and for a resolver of your own.
     * @return bool FALSE when the domain is missing, does not exist or takes no mail.
     */
    public static function emailDomainReceivesMail(string $email, ?callable $lookup = null): bool {
        $at = strrpos($email, '@');
        $domain = $at === false ? '' : rtrim(trim(substr($email, $at + 1)), '.');
        if ($domain === '' || preg_match('/[\x00-\x20\x7F]/', $domain) === 1) {
            return false;
        }
        if (preg_match('/[^\x21-\x7E]/', $domain) === 1) {
            if (!function_exists('idn_to_ascii')) {
                return true;
            }
            $ascii = idn_to_ascii($domain, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46);
            if ($ascii === false || $ascii === '') {
                return false;
            }
            $domain = $ascii;
        }

        $lookup ??= static function (string $name, int $type): array {
            $found = function_exists('dns_get_record') ? @dns_get_record($name, $type) : false;

            return is_array($found) ? $found : [];
        };

        // The final dot makes the name absolute: the resolver must not try it inside its own domain.
        $name = strtolower($domain) . '.';
        $servers = $lookup($name, DNS_MX);
        if ($servers !== []) {
            foreach ($servers as $server) {
                if (rtrim((string) ($server['target'] ?? ''), '.') !== '') {
                    return true;
                }
            }

            // Every MX is the null MX ("."): the domain says it takes no mail.
            return false;
        }
        if ($lookup($name, DNS_A | DNS_AAAA) !== []) {
            return true;
        }

        return $lookup('.', DNS_NS) === [];
    }

    /**
     * Whether a password appears in the Have I Been Pwned "Pwned Passwords" corpus of passwords
     * exposed in data breaches — the blocklist check NIST SP 800-63B asks for — without the
     * password, or even its full hash, ever leaving the server.
     *
     * K-ANONYMITY. Only the first 5 hex characters of the password's SHA-1 (uppercase) are sent:
     * GET https://api.pwnedpasswords.com/range/{prefix}. The service answers with every suffix it
     * knows under that prefix, one "SUFFIX:COUNT" line each (hundreds of them), and the match is
     * made here. The request carries "Add-Padding: true", so the service pads the answer with
     * dummy entries of count 0 and its size does not reveal the prefix; those entries are ignored.
     *
     * THE DEFAULT LOOKUP (when $lookup is NULL) needs ext-curl. It verifies TLS, follows no
     * redirect, speaks https only, gives up after 3 s connecting and 5 s in total, and sends the
     * generic User-Agent "PHPHelper" — nothing that identifies the site or a person. A proxy set in
     * the environment (https_proxy) is honoured.
     *
     * WHEN THE LOOKUP FAILS — unreachable, too slow, a status other than 200, a body that is not a
     * range response — a PwnedPasswordLookupException is thrown: an unanswered lookup is never
     * reported as "not pwned". Decide what it means for you:
     *
     *     try {
     *         $pwned = Validator::isPasswordPwned($password);
     *     } catch (PwnedPasswordLookupException $e) {
     *         error_log('Pwned Passwords unavailable: ' . $e->getMessage());
     *         $pwned = false;   // fail OPEN: an outage of the service never blocks a sign-up
     *         // $pwned = true; // fail CLOSED: refuse new passwords until the check is back
     *     }
     *
     * Failing open is the usual choice for sign-ups and password changes (the check is one layer
     * among several); failing closed suits a forced reset after a breach.
     *
     * NO EXCEPTION CARRIES THE HASH. The rest of the SHA-1 (35 of its 40 hex characters, unsalted:
     * enough to test guesses offline) never leaves this method, not even in a trace: the password,
     * the hash suffix and the response body are #[\SensitiveParameter] in every frame they pass
     * through, and no message quotes them. Only the 5-character prefix reaches a $lookup of yours.
     *
     * @param string $password The password, as the user typed it (no trimming or normalization is
     *                         applied: the corpus holds the exact strings that leaked).
     * @param callable|null $lookup fn(string $prefix): string — given the 5 uppercase hex
     *                         characters, returns the range response body ("SUFFIX:COUNT" lines;
     *                         CRLF, LF, lowercase hex and zero-padded counts are all read; a
     *                         count is read by its value, one above PHP_INT_MAX as PHP_INT_MAX).
     *                         NULL asks the API as described above. Inject it for tests, a local
     *                         copy of the corpus (offline use) or a cache in front of the API; an
     *                         exception it throws reaches the caller unchanged, so throw
     *                         PwnedPasswordLookupException from it to keep one failure type.
     * @param int $minCount How many breaches make a password count as pwned: 1 (the default) is
     *                      "seen even once"; a higher threshold lets through passwords seen only
     *                      rarely. At least 1.
     * @return bool TRUE when the password was seen in at least $minCount breaches; FALSE when it
     *              was seen fewer times or never.
     *
     * @throws \InvalidArgumentException When $minCount is below 1, or $lookup returns something
     *                                   other than a string.
     * @throws PwnedPasswordLookupException When the default lookup gets no answer (getCode() is the
     *                                   HTTP status, 0 when none was received), or the body
     *                                   (from either lookup) holds a line that is not
     *                                   "SUFFIX:COUNT" or no line at all.
     *
     * @see https://haveibeenpwned.com/API/v3#PwnedPasswords
     */
    public static function isPasswordPwned(
        #[\SensitiveParameter] string $password,
        ?callable $lookup = null,
        int $minCount = 1
    ): bool {
        if ($minCount < 1) {
            throw new \InvalidArgumentException("Validator::isPasswordPwned(): \$minCount must be at least 1, got {$minCount}.");
        }

        $hash = strtoupper(sha1($password));
        $prefix = substr($hash, 0, 5);
        $suffix = substr($hash, 5);

        $body = $lookup !== null ? $lookup($prefix) : self::fetchPwnedRange($prefix);
        if (!is_string($body)) {
            throw new \InvalidArgumentException(
                'Validator::isPasswordPwned(): $lookup must return the range response body as a string, got '
                . get_debug_type($body) . '.'
            );
        }

        return self::pwnedRangeCount($body, $suffix) >= $minCount;
    }

    /**
     * The count of $suffix in a range response body; 0 when it is absent or only a padding entry.
     * A count is read by its value: leading zeros do not make it large, and one above PHP_INT_MAX
     * is PHP_INT_MAX.
     *
     * Both parameters are #[\SensitiveParameter]: this is the frame a malformed body throws from,
     * and $suffix is 35 of the 40 hex characters of the password's unsalted SHA-1.
     *
     * @throws PwnedPasswordLookupException On a line that is not "SUFFIX:COUNT", or no line at all.
     *                                      The message quotes neither the body nor the suffix.
     */
    private static function pwnedRangeCount(
        #[\SensitiveParameter] string $body,
        #[\SensitiveParameter] string $suffix
    ): int {
        if (str_starts_with($body, "\xEF\xBB\xBF")) {
            $body = substr($body, 3);
        }

        $count = 0;
        $lines = 0;
        foreach (explode("\n", $body) as $number => $line) {
            $line = trim($line, " \t\r");
            if ($line === '') {
                continue;
            }
            // Anchored, linear, and /D so "$" does not match before a trailing newline. The body
            // is not quoted in the message: it may be a whole HTML page.
            if (preg_match('/^([0-9A-Fa-f]{35}):([0-9]{1,20})$/D', $line, $match) !== 1) {
                throw new PwnedPasswordLookupException(
                    'Validator::isPasswordPwned(): the lookup did not return a range response (line '
                    . ($number + 1) . ' is not "SUFFIX:COUNT").'
                );
            }
            $lines++;

            if (strtoupper($match[1]) === $suffix) {
                // By value, not by length: "0000000000000000000" is a padding entry (0), and
                // "00000000000000000002" is 2. Without its leading zeros ('' for 0, which (int)
                // reads as 0), a count is compared with PHP_INT_MAX as a digit string: at equal
                // lengths the string order is the numeric order, so nothing overflows.
                $digits = ltrim($match[2], '0');
                $max = (string) PHP_INT_MAX;
                $fits = strlen($digits) < strlen($max)
                    || (strlen($digits) === strlen($max) && strcmp($digits, $max) <= 0);
                $seen = $fits ? (int) $digits : PHP_INT_MAX;
                // A padding entry has a count of 0, and never wins over a real one.
                $count = max($count, $seen);
            }
        }

        if ($lines === 0) {
            throw new PwnedPasswordLookupException('Validator::isPasswordPwned(): the lookup returned an empty range response.');
        }

        return $count;
    }

    /**
     * The default lookup of isPasswordPwned(): the range response for $prefix, from the API.
     *
     * $prefix is what the API sees anyway, but it is still the first 5 hex characters of the
     * password's hash: #[\SensitiveParameter] keeps it out of the traces this frame throws with,
     * where it would complete a suffix leaked elsewhere.
     *
     * @throws PwnedPasswordLookupException When there is no 200 answer. The message carries the
     *                                      cURL error or the status, never the body.
     */
    private static function fetchPwnedRange(#[\SensitiveParameter] string $prefix): string {
        if (!extension_loaded('curl')) {
            throw new PwnedPasswordLookupException(
                'Validator::isPasswordPwned(): the default lookup needs ext-curl; pass a $lookup of your own.'
            );
        }

        $ch = curl_init('https://api.pwnedpasswords.com/range/' . $prefix);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_CONNECTTIMEOUT => 3,
            CURLOPT_TIMEOUT        => 5,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_USERAGENT      => 'PHPHelper',
            CURLOPT_HTTPHEADER     => ['Add-Padding: true', 'Accept: text/plain'],
            // '' advertises every encoding cURL can decode; the answers are large and compress well.
            CURLOPT_ENCODING       => '',
        ]);
        if (defined('CURLOPT_PROTOCOLS_STR')) {
            curl_setopt($ch, CURLOPT_PROTOCOLS_STR, 'https');
            curl_setopt($ch, CURLOPT_REDIR_PROTOCOLS_STR, 'https');
        } else {
            curl_setopt($ch, CURLOPT_PROTOCOLS, CURLPROTO_HTTPS);
            curl_setopt($ch, CURLOPT_REDIR_PROTOCOLS, CURLPROTO_HTTPS);
        }

        $body = curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $errNo = curl_errno($ch);
        $errMsg = curl_error($ch);
        unset($ch);

        if ($body === false || $errNo !== 0) {
            throw new PwnedPasswordLookupException(
                'Validator::isPasswordPwned(): the Pwned Passwords API could not be reached: ' . ($errMsg !== '' ? $errMsg : 'unknown cURL error') . '.',
                $status
            );
        }
        if ($status !== 200) {
            throw new PwnedPasswordLookupException(
                "Validator::isPasswordPwned(): the Pwned Passwords API answered HTTP {$status}.",
                $status
            );
        }

        return (string) $body;
    }

    /**
     * Validates whether the given password meets the configured strength requirements.
     *
     * RULES. Every rule is optional; only the keys below are accepted. Each value must be an
     * integer >= 0 (an integer-like string such as "8" is accepted). Passing null for a rule
     * means "omitted". Anything else — a float, a bool, a negative number, "abc", or a key not
     * on this list — throws \InvalidArgumentException instead of being silently discarded: a
     * password policy that quietly degrades to "no requirement" is worse than a loud error.
     *
     *   'minLength'       Minimum total characters       (default 8)
     *   'maxLength'       Maximum total characters       (default: NO limit)
     *   'minLowercase'    Minimum a-z                    (default 1)
     *   'maxLowercase'    Maximum a-z                    (default: NO limit)
     *   'minUppercase'    Minimum A-Z                    (default 1)
     *   'maxUppercase'    Maximum A-Z                    (default: NO limit)
     *   'minDigits'       Minimum 0-9                    (default 1)
     *   'maxDigits'       Maximum 0-9                    (default: NO limit)
     *   'minSpecialChars' Minimum special characters     (default 1)
     *   'maxSpecialChars' Maximum special characters     (default: NO limit)
     *   'notEqualTo'      Values the password must differ from (default: none) — see below
     *
     * 'notEqualTo' takes a LIST of strings, not an integer: the context-specific words a password
     * must not be — the user's e-mail address, username, name, the site's or company's name. The
     * password is refused when it EQUALS one of them, ignoring case with full Unicode case folding
     * ("STRASSE" equals "Straße"); with ext-intl both sides are also NFKC-normalized first, so a
     * fullwidth or decomposed spelling ("ｊｏｈｎ", "e" + combining accent) is the same word. It is
     * an equality test, not a substring one: "ana@example.com" refuses exactly that password, not
     * "ana@example.com!". Pass the local part of the e-mail as a value of its own to refuse it too.
     * NULL entries and "" are skipped (an optional field that is empty), and so is a value that is
     * not valid UTF-8 (it cannot equal a valid password). Anything else that is not a string — or
     * a 'notEqualTo' that is not an array — throws.
     *
     * A max* rule of 0 means AT MOST ZERO — it is honoured, not treated as "unset". Because the
     * matching min* rules default to 1, forbidding a category requires passing BOTH bounds:
     * ['minSpecialChars' => 0, 'maxSpecialChars' => 0]. Passing 'maxSpecialChars' => 0 alone
     * contradicts the default 'minSpecialChars' => 1 and throws rather than silently raising the
     * maximum to 1.
     *
     * EXACT CHARACTER CLASSES — a caller who assumes "special == non-alphanumeric" is wrong:
     *   - special chars are exactly: ! @ # $ % ^ & * ( ) - _ = + { } ; : , < . >
     *   - characters outside that set AND outside A-Z a-z 0-9 (for example ~ [ ] ' " / ? | \ `
     *     space, and every accented or non-Latin letter) count toward 'minLength'/'maxLength'
     *     ONLY — they are neither letters, digits nor special characters here. "É" does not
     *     satisfy 'minUppercase'.
     *
     * Digits are the ASCII 0-9 only: an Arabic-Indic or fullwidth digit counts toward the length
     * ONLY, like any other non-ASCII character.
     *
     * Lengths are counted in CHARACTERS, not bytes. A password that is not valid UTF-8, or that
     * contains a line break (CR or LF), returns FALSE.
     *
     * The check counts each class directly (linear time). It used to build one regex of nested
     * lookaheads, which hit PCRE's backtrack limit on long passwords with large min/max rules
     * and then returned FALSE for passwords that satisfied every rule.
     *
     * A NIST SP 800-63B STYLE POLICY. The defaults above are composition rules, which NIST no
     * longer recommends: it asks for length (at least 15 characters for a password that is the
     * only factor, 8 with a second factor; accept at least 64), no composition rules, and a
     * blocklist of breached and context-specific values. That is:
     *
     *     $ok = Validator::validatePassword($password, [
     *         'minLength' => 15, 'maxLength' => 128,
     *         'minLowercase' => 0, 'minUppercase' => 0, 'minDigits' => 0, 'minSpecialChars' => 0,
     *         'notEqualTo' => [
     *             is_string($email) ? $email : null,
     *             is_string($email) ? (strstr($email, '@', true) ?: null) : null,
     *             $username, 'Example Corp',
     *         ],
     *     ]) && !Validator::isPasswordPwned($password);   // see isPasswordPwned() for its failures
     *
     * The is_string() guards and the "?: null" matter: $email is what a visitor typed, before the
     * e-mail itself is validated — NULL for a missing field ($_POST['email'] ?? null), an array
     * for "email[]=", an address without "@", for which strstr() returns FALSE — and 'notEqualTo'
     * throws on a value that is neither a string nor NULL (strstr() itself raises a deprecation
     * for NULL and a \TypeError for an array). NULL is skipped, so the policy still answers TRUE or
     * FALSE. $username here is the account's own, a string or NULL; guard it the same way if it
     * is raw input too.
     *
     * Every printable character counts toward the length, spaces included; only line breaks and
     * invalid UTF-8 are refused (see above).
     *
     * @param string|null $password The password to test. Null or "" returns FALSE.
     * @param array $rules Rule overrides; see above. Defaults to the rule set above.
     * @return bool TRUE if the password satisfies every rule, FALSE otherwise.
     *
     * @throws \InvalidArgumentException If a rule key is unknown, or a rule value is not an
     *                                   integer >= 0, or a max* rule is lower than its min*, or
     *                                   'notEqualTo' is not an array of strings (and NULLs).
     *
     * @ref https://stackoverflow.com/questions/2637896/php-regular-expression-for-strong-password-validation/2639151
     */
    public static function validatePassword(#[\SensitiveParameter] ?string $password, array $rules = []): bool {
        $defaultKeys = [
            'minLength', 'maxLength',
            'minLowercase', 'maxLowercase',
            'minUppercase', 'maxUppercase',
            'minDigits', 'maxDigits',
            'minSpecialChars', 'maxSpecialChars'
        ];

        $unknownKeys = array_diff(array_keys($rules), $defaultKeys, ['notEqualTo']);
        if (!empty($unknownKeys)) {
            throw new \InvalidArgumentException(
                'Validator::validatePassword(): unknown rule(s) "' . implode('", "', $unknownKeys)
                . '". Accepted rules: ' . implode(', ', $defaultKeys) . ', notEqualTo.'
            );
        }

        // Checked before the password is looked at, like the integer rules: a malformed policy
        // throws whatever the password is.
        $forbidden = self::passwordForbiddenValues($rules['notEqualTo'] ?? null);
        unset($rules['notEqualTo']);

        $minDefaults = [
            'minLength' => 8,
            'minLowercase' => 1,
            'minUppercase' => 1,
            'minDigits' => 1,
            'minSpecialChars' => 1,
        ];

        foreach ($defaultKeys as $key) {
            // An omitted (or null) rule falls back to its default: 0 for min*, "" for max*.
            // "" builds the open-ended quantifier {n,} — i.e. no maximum.
            if (!isset($rules[$key])) {
                $rules[$key] = str_starts_with($key, 'min') ? ($minDefaults[$key] ?? 0) : "";
                continue;
            }

            // filter_var() returns int(0) for a legitimate 0, which is FALSY — testing its
            // truthiness (rather than `=== false`) is what used to turn "at most 0" into
            // "no maximum". Reject anything that is not a non-negative integer outright.
            $parsed = (is_int($rules[$key]) || is_string($rules[$key]))
                ? filter_var($rules[$key], FILTER_VALIDATE_INT)
                : false;

            if ($parsed === false || $parsed < 0) {
                throw new \InvalidArgumentException(
                    'Validator::validatePassword(): rule "' . $key . '" must be an integer >= 0, got '
                    . var_export($rules[$key], true) . '.'
                );
            }

            $rules[$key] = $parsed;
        }

        foreach (['Length', 'Lowercase', 'Uppercase', 'Digits', 'SpecialChars'] as $suffix) {
            $minKey = 'min' . $suffix;
            $maxKey = 'max' . $suffix;

            if ($rules[$maxKey] !== "" && $rules[$maxKey] < $rules[$minKey]) {
                throw new \InvalidArgumentException(
                    'Validator::validatePassword(): rule "' . $maxKey . '" (' . $rules[$maxKey] . ') is lower than "'
                    . $minKey . '" (' . $rules[$minKey] . '), so no password could ever satisfy both.'
                    . ' To forbid this category pass both "' . $minKey . '" => 0 and "' . $maxKey . '" => 0.'
                );
            }
        }

        if (
            $password === null ||
            $password === '' ||
            !mb_check_encoding($password, 'UTF-8') ||
            strpbrk($password, "\r\n") !== false
        ) {
            return false;
        }

        // Byte-level counts are exact here: in valid UTF-8 no byte of a multi-byte character
        // falls in the ASCII range, so an accented letter can never be counted as [A-Za-z0-9].
        $counts = [
            'Length'       => mb_strlen($password, 'UTF-8'),
            'Uppercase'    => preg_match_all('/[A-Z]/', $password),
            'Lowercase'    => preg_match_all('/[a-z]/', $password),
            'Digits'       => preg_match_all('/[0-9]/', $password),
            'SpecialChars' => preg_match_all('/[' . preg_quote(self::PASSWORD_SPECIAL_CHARS, '/') . ']/', $password),
        ];

        foreach ($counts as $suffix => $count) {
            if ($count < $rules['min' . $suffix]) {
                return false;
            }
            if ($rules['max' . $suffix] !== "" && $count > $rules['max' . $suffix]) {
                return false;
            }
        }

        if ($forbidden !== []) {
            $folded = self::foldForComparison($password);
            foreach ($forbidden as $value) {
                if (hash_equals($value, $folded)) {
                    return false;
                }
            }
        }

        return true;
    }

    /**
     * The 'notEqualTo' rule of validatePassword(), validated and folded for comparison.
     *
     * @param mixed $values The rule as given (NULL when omitted).
     * @return list<string> The values, NFKC-normalized (with ext-intl) and case-folded.
     *
     * @throws \InvalidArgumentException When it is not an array of strings and NULLs.
     */
    private static function passwordForbiddenValues(mixed $values): array {
        if ($values === null) {
            return [];
        }
        if (!is_array($values)) {
            throw new \InvalidArgumentException(
                'Validator::validatePassword(): rule "notEqualTo" must be an array of strings, got '
                . get_debug_type($values) . '.'
            );
        }

        $folded = [];
        foreach ($values as $index => $value) {
            if ($value === null) {
                continue;
            }
            if (!is_string($value)) {
                throw new \InvalidArgumentException(
                    'Validator::validatePassword(): rule "notEqualTo" must hold strings (or NULL), got '
                    . get_debug_type($value) . ' at index ' . var_export($index, true) . '.'
                );
            }
            if ($value === '' || !mb_check_encoding($value, 'UTF-8')) {
                continue;
            }
            $folded[] = self::foldForComparison($value);
        }

        return $folded;
    }

    /**
     * A valid UTF-8 string in the form two spellings of one word share: NFKC (when ext-intl is
     * loaded), then full Unicode case folding. $value is the password too, hence
     * #[\SensitiveParameter].
     */
    private static function foldForComparison(#[\SensitiveParameter] string $value): string {
        if (class_exists(\Normalizer::class)) {
            $normalized = \Normalizer::normalize($value, \Normalizer::FORM_KC);
            if (is_string($normalized)) {
                $value = $normalized;
            }
        }

        return mb_convert_case($value, MB_CASE_FOLD, 'UTF-8');
    }

    /**
     * Validates whether a given string is well-formed JSON.
     *
     * Any JSON value is accepted, not just objects and arrays: "0", "false", "null" and a bare
     * quoted string are all valid JSON documents and return TRUE. The empty string is NOT valid
     * JSON and returns FALSE.
     *
     * Nesting deeper than 512 levels (json_decode()'s default depth) is reported as FALSE, even
     * when otherwise well-formed. A UTF-8 BOM is not JSON whitespace and makes the input invalid.
     *
     * @param string|null $jsonString The string to test. Null or "" returns FALSE.
     * @return bool TRUE if the string parses as JSON, FALSE otherwise.
     *
     * @ref https://stackoverflow.com/questions/6041741/fastest-way-to-check-if-a-string-is-json-in-php
     */
    public static function validateJson(?string $jsonString): bool {
        // NOT empty(): empty("0") is true, and "0" is a valid JSON document.
        if ($jsonString === null || $jsonString === '') {
            return false;
        }

        // json_validate() (PHP 8.3+) checks without building the decoded value in memory.
        if (function_exists('json_validate')) {
            return json_validate($jsonString);
        }

        json_decode($jsonString);
        return json_last_error() === JSON_ERROR_NONE;
    }

    /**
     * Checks whether a given string is CANONICAL standard Base64.
     *
     * The check is a strict round-trip: the input is decoded and re-encoded, and the result must
     * be byte-identical to the input. Non-canonical but decodable input therefore returns FALSE
     * (wrong or missing padding, embedded whitespace/newlines, an alphabet that is not +/).
     *
     * @param string|null $input The string to verify. Null or "" returns FALSE.
     * @return bool TRUE only if the input is canonical standard Base64.
     */
    public static function isBase64Encoded(?string $input): bool {
        if (empty($input)) {
            return false;
        }

        return base64_encode(Parser::base64Decode($input)) === $input;
    }

    /**
     * Checks whether a given string is CANONICAL URL-safe Base64, in the dialect this library
     * produces — Parser::base64UrlEncode(), which maps "+/=" to "._-".
     *
     * Note this is NOT RFC 4648 base64url (which uses "-_" and strips padding): a token produced
     * by another library's base64url encoder will normally return FALSE here. It matches only
     * what Parser::base64UrlEncode() emits.
     *
     * The check is a strict round-trip: decode, re-encode, compare byte-for-byte. Anything that
     * fails to decode returns FALSE rather than throwing.
     *
     * @param string|null $input The string to verify. Null or "" returns FALSE.
     * @return bool TRUE only if the input is canonical URL-safe Base64 in this dialect.
     */
    public static function isBase64UrlEncoded(?string $input): bool {
        if (empty($input)) {
            return false;
        }

        // These were bare calls to base64_url_encode()/base64_url_decode(), which exist neither
        // in this package nor in PHP: every non-empty input raised a fatal Error (an Error, so
        // `catch (\Exception)` did not stop it). The real helpers live on Parser, and
        // base64UrlDecode() takes ONE argument.
        return Parser::base64UrlEncode(Parser::base64UrlDecode($input)) === $input;
    }

    /**
     * Validates whether a given string is well-formed XML.
     *
     * Checks WELL-FORMEDNESS only — it does not validate against any DTD or schema. HTML5
     * documents are deliberately rejected: a string containing "<!DOCTYPE html>" returns FALSE
     * even when it would otherwise parse (this method exists to tell XML from HTML).
     *
     * SECURITY: entity substitution is NOT enabled (LIBXML_NOENT is not passed), so an XXE
     * payload in $xmlContent is not expanded and no external entity is fetched by this method.
     * That property belongs to this method only — it says nothing about what a caller's own
     * parser will do with the same string afterwards.
     *
     * Only ERROR/FATAL diagnostics count: a libxml WARNING (e.g. a relative namespace URI such as
     * xmlns="foo") does not make well-formed XML invalid.
     *
     * The libxml internal-error flag is saved and restored. Errors a caller had already buffered
     * (with libxml_use_internal_errors(true)) are neither mistaken for this parse's errors nor
     * wiped — both used to happen: valid XML was reported invalid because of the caller's stale
     * errors, which were then cleared. With that flag on, this parse's own errors are appended to
     * the caller's buffer, as for any other libxml call.
     *
     * @param string|null $xmlContent The string to test. Null, "" or whitespace-only returns
     *                                FALSE.
     * @return bool TRUE if the string is well-formed XML. FALSE if it is not, and — because the
     *              check cannot be performed without them — FALSE if ext-simplexml or ext-libxml
     *              is not loaded.
     *
     * @ref https://stackoverflow.com/questions/4554233/how-check-if-a-string-is-a-valid-xml-with-out-displaying-a-warning-in-php
     */
    public static function validateXml(?string $xmlContent): bool {
        // The signature accepts null, so trim() must not be handed one (E_DEPRECATED on 8.1+).
        $xmlContent = trim($xmlContent ?? '');

        if (
            !extension_loaded('simplexml') ||
            !extension_loaded('libxml') ||
            $xmlContent === '' ||
            stripos($xmlContent, '<!DOCTYPE html>') !== false
        ) {
            return false;
        }

        $previousUseInternalErrors = libxml_use_internal_errors(true);
        $alreadyBuffered = count(libxml_get_errors());

        $document = simplexml_load_string($xmlContent);

        $isWellFormed = $document !== false;
        foreach (array_slice(libxml_get_errors(), $alreadyBuffered) as $error) {
            if ($error->level >= LIBXML_ERR_ERROR) {
                $isWellFormed = false;
                break;
            }
        }

        if (!$previousUseInternalErrors) {
            // The buffer only exists because it was switched on above: everything in it is ours.
            libxml_clear_errors();
        }
        libxml_use_internal_errors($previousUseInternalErrors);

        return $isWellFormed;
    }

    /**
     * Checks whether a value is ABSENT, as opposed to merely falsy.
     *
     * This is deliberately NOT PHP's empty(). A value counts as empty here only when it is one
     * of: null, "", "\0", an empty array, or an object with no properties — except that an object
     * implementing __toString() is judged by its string form (a property-less value object that
     * renders as "yes" is present).
     *
     * Every other value is reported as PRESENT (FALSE) — including the falsy scalars 0, 0.0,
     * "0" and false, and a whitespace-only string such as " ". That is the whole point of the
     * method: it is meant to back required-field guards, and empty() would wrongly reject a
     * legitimately submitted 0 or false. Note that boolean false is present here, not just
     * numeric zero; a submitted `false` is a value, not an absence.
     *
     * Contrast isCompletelyEmpty(), the lenient sibling, which DOES report 0, "0", false and
     * whitespace-only strings as empty.
     *
     * @param mixed $value Value to check. Every type is accepted; arrays and non-Stringable
     *                     objects are never cast to string, so they are safe to pass.
     * @return bool TRUE only if the value is absent (per the list above); FALSE for every
     *              present value, falsy scalars included.
     */
    public static function emptyExceptZero(mixed $value): bool {
        if ($value instanceof \Stringable) {
            $value = (string) $value;
        }

        return
            $value === null ||
            $value === "" ||
            $value === "\0" ||
            (
                is_object($value) &&
                empty((array) $value)
            ) ||
            (
                is_array($value) &&
                count($value) <= 0
            );
    }

    /**
     * Checks whether a property/key exists on an array, an ArrayAccess object, or any object.
     *
     *  - array: the key exists (array_key_exists() semantics — a key holding null EXISTS). Integer
     *    keys are matched by their string form: hasProperty('0', [0 => 'a']) is TRUE.
     *  - ArrayAccess (ArrayObject, collections...): offsetExists() is asked first, so the
     *    object's offsets count; its declared properties count too.
     *  - any other object: property_exists().
     *  - anything else (null, scalars, resources): FALSE, never a TypeError.
     *
     * VISIBILITY IS IGNORED for objects: this reports declared private and protected properties
     * as existing, because it is built on property_exists(). `hasProperty('secret', $obj)`
     * returning TRUE does NOT mean `$obj->secret` is readable from the caller's scope. Properties
     * served only through __get()/__isset() are NOT seen.
     *
     * @param string $property Property/key name to look for.
     * @param mixed $target The value to inspect.
     * @return bool TRUE if the property/key exists, FALSE otherwise.
     */
    public static function hasProperty(string $property, mixed $target): bool {
        if (is_array($target)) {
            // A lookup, not a cast: `(object) $target` copied the whole array on every call.
            return array_key_exists($property, $target);
        }

        if (!is_object($target)) {
            return false;
        }

        if ($target instanceof \ArrayAccess) {
            try {
                if ($target->offsetExists($property)) {
                    return true;
                }
            } catch (\Throwable) {
                // Some implementations reject a string offset outright (SplFixedArray throws a
                // TypeError): such an object has no offset of that name.
            }
        }

        return property_exists($target, $property);
    }

    /**
     * Checks whether EVERY key of the given array is an integer key.
     *
     * All keys are inspected, not just the first. PHP normalizes canonical decimal integer
     * strings to int keys on insertion, so any key still typed as a string ("name", "01",
     * "1.5") makes this FALSE.
     *
     * This does NOT require the keys to be sequential or to start at 0 — [5 => 'a', 2 => 'b']
     * is TRUE. Use array_is_list() when list semantics (0..n-1, in order) are what you need.
     *
     * @param array $array Array to be checked.
     * @return bool TRUE if every key is an integer. FALSE for an EMPTY array: it has no keys to
     *              inspect, so it cannot be shown to be numerically keyed.
     */
    public static function isNumericArray(array $array): bool {
        if (empty($array)) return false;

        foreach ($array as $key => $ignored) {
            if (!is_int($key)) {
                return false;
            }
        }

        return true;
    }

    /**
     * Checks whether a value is "completely empty" — the LENIENT sibling of emptyExceptZero(),
     * for sloppy input where absence arrives as a placeholder string.
     *
     * TRUE for all of:
     *   - everything emptyExceptZero() calls absent (null, "", "\0", empty array/object);
     *   - boolean false;
     *   - a string made only of ASCII whitespace (" ", "\t\n");
     *   - numeric zero in any notation: 0, 0.0, "0", "0.0", "00", "-0", " 0 ";
     *   - these placeholders, ignoring case and ALL ASCII whitespace (internal too, so "n o" is
     *     "no"): "undefined", "null", "false", "{}", "[]", "n", "no", "tno".
     *
     * FALSE for every other value, including a NON-EMPTY array or a non-Stringable object — such
     * a value holds content, so it is not empty. An object with __toString() is judged ONLY by
     * its string form (it used to be reported empty whenever it had no properties, whatever it
     * rendered as).
     *
     * Numeric zero is what separates this from emptyExceptZero(), which reports zero as PRESENT.
     * Pick deliberately: this method backs Parser::getBool() and Security's `asBoolean` sanitize
     * option, where a submitted "0" must become false.
     *
     * NOT a security control and not a type check — it is a leniency helper. Never use it to
     * decide whether input is safe.
     *
     * @param mixed $value The value to check. Every type is accepted and none of them throws.
     * @return bool TRUE if considered completely empty, FALSE otherwise.
     */
    public static function isCompletelyEmpty(mixed $value): bool {
        if ($value instanceof \Stringable) {
            $value = (string) $value;
        }

        if (self::emptyExceptZero($value) || $value === false) {
            return true;
        }

        // A non-empty array/object/resource is content. Guard BEFORE any string cast: casting
        // an array warns, and casting an object without __toString throws.
        if (is_array($value) || is_object($value) || is_resource($value)) {
            return false;
        }

        $stringValue = (string) $value;

        // Numeric zero, whatever the notation. This has to test `!== false` explicitly:
        // filter_var() returns a falsy int(0)/float(0) for exactly the zero we are looking for.
        if (filter_var($stringValue, FILTER_VALIDATE_FLOAT) === 0.0) {
            return true;
        }

        // Whitespace-only collapses to "" here — it used to stay "not empty" even though the
        // same stripping already made "  n o  " empty.
        // Explicit ASCII classes rather than \s/\d: without /u, PCRE builds those from the current
        // LC_CTYPE, so under a cp1252 locale \s also matched 0xA0 and \d matched ²³¹ (0xB2/B3/B9).
        $normalized = strtoupper(preg_replace('/[\t\n\x0B\f\r ]+/', '', $stringValue));

        return $normalized === '' || in_array($normalized, self::COMPLETELY_EMPTY_SENTINELS, true);
    }

    /**
     * Checks whether a value's string form starts with a minus sign.
     *
     * This is a LEADING-SIGN test, not a numeric test: it does not check that the value is a
     * number, so isNegativeNumber("-abc") is TRUE and isNegativeNumber("1-2") is FALSE. All
     * ASCII whitespace is stripped before the test, so " - 5" is TRUE.
     *
     * Both the ASCII hyphen-minus "-" and the Unicode MINUS SIGN "−" (U+2212, what typeset
     * documents and some locales' number formatters emit) count as a minus.
     *
     * @param mixed $value The value to check. Every type is accepted and none of them throws;
     *                     arrays and objects without __toString are simply FALSE (they have no
     *                     meaningful string form, and casting them used to raise E_WARNING /
     *                     throw an Error). Any value PHP considers empty is FALSE.
     * @return bool TRUE if the string form starts with a minus sign, FALSE otherwise.
     *
     * @see https://stackoverflow.com/questions/15814592/how-do-i-include-negative-decimal-numbers-in-this-regular-expression
     */
    public static function isNegativeNumber(mixed $value): bool {
        if (empty($value)) {
            return false;
        }

        if (
            is_array($value) ||
            is_resource($value) ||
            (is_object($value) && !$value instanceof \Stringable)
        ) {
            return false;
        }

        $compact = preg_replace('/[\t\n\x0B\f\r ]+/', '', (string) $value);

        return str_starts_with($compact, '-') || str_starts_with($compact, "\u{2212}");
    }

    /**
     * Validates a Brazilian CPF number, including its two check digits.
     *
     * Only digits and the mask separators "." "-" "/" and ASCII whitespace are accepted, so both
     * "529.982.247-25" and "52998224725" are valid. ANY other character makes the value invalid:
     * "52998224725abc" and "CPF: 529.982.247-25" used to validate because every non-digit was
     * silently discarded — a caller storing the raw input persisted the garbage too.
     *
     * After dropping the separators the value must be EXACTLY 11 digits: a shorter string is
     * rejected, NOT zero-padded ("191" padded to "00000000191" is checksum-valid).
     *
     * CPFs whose digits are all the same ("111.111.111-11") are rejected: they satisfy the
     * checksum but are not valid CPFs.
     *
     * Validates STRUCTURE only — a true here means the number is well-formed, not that it was
     * ever issued to anyone or belongs to the person supplying it.
     *
     * @param string $cpf CPF number, masked or bare.
     * @return bool TRUE if the CPF is structurally valid, FALSE otherwise.
     *
     * @see https://www.geradorcpf.com/script-validar-cpf-php.htm
     */
    public static function validateCpf(string $cpf): bool {
        $cpf = self::stripDocumentMask($cpf);
        if ($cpf === null || preg_match('/^[0-9]{11}$/D', $cpf) !== 1 || preg_match('/^([0-9])\1{10}$/', $cpf)) {
            return false;
        }

        for ($t = 9; $t < 11; $t++) {
            $d = 0;
            for ($c = 0; $c < $t; $c++) {
                $d += (int) $cpf[$c] * (($t + 1) - $c);
            }
            $d = ((10 * $d) % 11) % 10;
            if ((int) $cpf[$c] !== $d) return false;
        }

        return true;
    }

    /**
     * Validates a Brazilian CNPJ number, including its two check digits — in both the classic
     * all-numeric format and the ALPHANUMERIC format the Receita Federal issues from July 2026
     * (IN RFB 2.229/2024).
     *
     * Only the mask separators "." "-" "/" and ASCII whitespace are dropped, so
     * "11.222.333/0001-81", "11222333000181" and "12.ABC.345/01DE-35" are all valid. Any other
     * character makes the value invalid (it used to be silently discarded).
     *
     * After dropping the separators the value must be exactly 14 characters: 12 of [0-9A-Z]
     * (root + branch) followed by 2 check DIGITS. Letters must be UPPERCASE, as issued — pass the
     * value through strtoupper() first if your input may be lowercase. Each character weighs its
     * ASCII code minus 48 ('0' = 0 ... '9' = 9, 'A' = 17 ... 'Z' = 42), which leaves the classic
     * numeric CNPJ computation unchanged. (Alphanumeric CNPJs used to be rejected outright.)
     *
     * CNPJs whose characters are all the same are rejected: "00000000000000" satisfies the
     * checksum but is not a valid CNPJ.
     *
     * Validates STRUCTURE only — a true here means the number is well-formed, not that it is
     * registered or active.
     *
     * @param string $cnpj CNPJ number, masked or bare.
     * @return bool TRUE if the CNPJ is structurally valid, FALSE otherwise.
     *
     * @see https://www.gov.br/receitafederal/pt-br/acesso-a-informacao/acoes-e-programas/programas-e-atividades/cnpj-alfanumerico
     */
    public static function validateCnpj(string $cnpj): bool {
        $cnpj = self::stripDocumentMask($cnpj);
        if ($cnpj === null || preg_match('/^[0-9A-Z]{12}[0-9]{2}$/D', $cnpj) !== 1 || preg_match('/^(.)\1{13}$/', $cnpj)) {
            return false;
        }

        $checkDigit = function (string $base): int {
            $sum = 0;
            $weight = 2;
            for ($i = strlen($base) - 1; $i >= 0; $i--) {
                $sum += (ord($base[$i]) - 48) * $weight;
                $weight = $weight === 9 ? 2 : $weight + 1;
            }
            $remainder = $sum % 11;
            return $remainder < 2 ? 0 : 11 - $remainder;
        };

        $base = substr($cnpj, 0, 12);
        $base .= $checkDigit($base);
        $base .= $checkDigit($base);

        return $base === $cnpj;
    }

    /**
     * Checks whether a given string contains HTML/XML markup: an opening or closing TAG
     * ("<p>", "</p>", "<br/>", '<a href="x">'), a comment or declaration ("<!--", "<!DOCTYPE",
     * "<![CDATA["), or a processing instruction ("<?xml", "<?php").
     *
     * A tag must start with a letter after "<" (or "</") and be closed by ">". So a bare
     * comparison is not markup whether or not it is spaced ("5 < 6", "1<2", "a<b", "I <3 you"),
     * and neither is an entity ("&amp;", "&lt;script&gt;"). (The old strip_tags() comparison
     * reported "1<2" and "<3" as HTML, and any string containing a NUL byte — strip_tags() drops
     * NUL — as HTML too.)
     *
     * NOT a security check. A FALSE here does not mean the string is safe to render, and a TRUE
     * does not mean it is dangerous — use Security::xssClean() to sanitize output. Do not build
     * an XSS guard on this method.
     *
     * @param string|null $text The string to test. Null or "" returns FALSE.
     * @return bool TRUE if the string contains markup, FALSE otherwise.
     *
     * @link https://subinsb.com/php-check-if-string-is-html/
     */
    public static function validateHtml(?string $text): bool {
        if ($text === null || $text === '') {
            return false;
        }

        // Linear: every alternative is anchored on a literal and [^<>]* cannot backtrack into
        // another '<'.
        return preg_match('/<(?:\/?[a-zA-Z][^<>]*>|!--|![a-zA-Z\[]|\?[a-zA-Z])/', $text) === 1;
    }

    /**
     * Drops the separators a CPF/CNPJ mask may carry ("." "-" "/" and ASCII whitespace).
     *
     * The whitespace class is spelled out: \s (and \d, in the callers) are built from the current
     * LC_CTYPE when /u is off, so under a cp1252 locale \s swallowed a 0xA0 byte and \d accepted
     * the superscript digits ²³¹ — "\xB21234567890" validated as a CPF.
     *
     * @return string|null The remaining characters, or null when nothing is left.
     */
    private static function stripDocumentMask(string $document): ?string {
        $stripped = preg_replace('/[.\-\/\t\n\x0B\f\r ]+/', '', $document);
        return ($stripped === null || $stripped === '') ? null : $stripped;
    }
}
