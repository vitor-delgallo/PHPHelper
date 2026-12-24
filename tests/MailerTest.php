<?php

namespace VD\PHPHelper\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\PreserveGlobalState;
use PHPUnit\Framework\Attributes\RunInSeparateProcess;
use PHPUnit\Framework\TestCase;
use VD\PHPHelper\Mailer;

/**
 * Contract tests for VD\PHPHelper\Mailer.
 *
 * Delivery is exercised against a throwaway SMTP sink: a tiny PHP script, spawned as a child
 * process, bound to 127.0.0.1 on an OS-assigned port. It speaks just enough SMTP for PHPMailer and
 * dumps the session + the raw DATA blob to temp files, so a test can assert what was ACTUALLY put
 * on the wire. Nothing leaves the loopback interface and no real mail is sent.
 */
final class MailerTest extends TestCase
{
    /**
     * The sink. Responds 220 / EHLO+AUTH / 334 / 235 / 250 / 354, logs every command line to
     * "<log>" and everything between DATA and the terminating "." to "<log>.eml". It does NOT speak
     * TLS: STARTTLS is refused with 454, and a TLS ClientHello is just a garbage line to it.
     * $argv[2] is how long to wait for the one connection it serves. $argv[3] is the mode: 'ok'
     * (default); 'refuse-data' answers the end of DATA with a 554; 'refuse-rcpt' answers RCPT
     * with a two-line 550; 'silent' accepts and never says a word, not even the 220, until the
     * client hangs up (or 20 s pass).
     */
    private const SINK_SOURCE = <<<'SINK'
<?php
$log = $argv[1];
$mode = $argv[3] ?? 'ok';
$srv = stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
if (!$srv) { file_put_contents($log, "ERR $errstr\n"); exit(1); }
$name = stream_socket_get_name($srv, false);
file_put_contents($log . '.port', (string) (int) substr($name, strrpos($name, ':') + 1));
$conn = @stream_socket_accept($srv, (float) ($argv[2] ?? 5));
if (!$conn) { file_put_contents($log, "NOACCEPT\n"); exit(1); }
if ($mode === 'silent') {
    $r = [$conn]; $w = null; $e = null;
    @stream_select($r, $w, $e, 20);
    file_put_contents($log, "SILENT\n");
    fclose($conn);
    exit(0);
}
$session = '';
$data    = '';
$inData  = false;
$expect  = null;
fwrite($conn, "220 sink ESMTP\r\n");
while (($line = fgets($conn, 8192)) !== false) {
    if ($inData) {
        if (rtrim($line, "\r\n") === '.') {
            $inData = false;
            fwrite($conn, $mode === 'refuse-data' ? "554 5.7.1 Daily sending quota exceeded\r\n" : "250 OK queued\r\n");
            continue;
        }
        $data .= $line;
        continue;
    }
    $session .= $line;
    $cmd = strtoupper(substr(trim($line), 0, 4));
    if ($cmd === 'RCPT' && $mode === 'refuse-rcpt') {
        fwrite($conn, "550-5.1.1 <to@example.com>: Recipient address rejected:\r\n550 5.1.1 User unknown in virtual mailbox table\r\n");
        continue;
    }
    if ($expect === 'user')  { $expect = 'pass'; fwrite($conn, "334 UGFzc3dvcmQ6\r\n"); continue; }
    if ($expect === 'pass' || $expect === 'plain') { $expect = null; fwrite($conn, "235 2.7.0 ok\r\n"); continue; }
    if ($cmd === 'EHLO') { fwrite($conn, "250-sink\r\n250-AUTH LOGIN PLAIN\r\n250 HELP\r\n"); continue; }
    if ($cmd === 'HELO') { fwrite($conn, "250 sink\r\n"); continue; }
    if ($cmd === 'AUTH') { $expect = (stripos($line, 'PLAIN') !== false) ? 'plain' : 'user'; fwrite($conn, "334 VXNlcm5hbWU6\r\n"); continue; }
    if ($cmd === 'DATA') { $inData = true; fwrite($conn, "354 go\r\n"); continue; }
    if ($cmd === 'STAR') { fwrite($conn, "454 4.7.0 TLS not available\r\n"); continue; }
    if ($cmd === 'QUIT') { fwrite($conn, "221 bye\r\n"); break; }
    fwrite($conn, "250 OK\r\n");
}
file_put_contents($log, $session);
file_put_contents($log . '.eml', $data);
fclose($conn);
exit(0);
SINK;

    private string $tmpDir = '';
    private string $sinkLog = '';
    /** @var resource|null */
    private $sinkProc = null;
    /** @var array<int, resource> */
    private array $sinkPipes = [];

    protected function setUp(): void
    {
        $this->tmpDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'vdmailer-' . bin2hex(random_bytes(8));
        mkdir($this->tmpDir);
    }

    protected function tearDown(): void
    {
        $this->killSink();

        if ($this->tmpDir !== '') {
            self::removeTree($this->tmpDir);
        }
    }

    /**
     * Removes a directory and everything under it.
     *
     * A symlink is UNLINKED, never followed and never descended into: the allow-list tests plant
     * links that point OUT of the fixture on purpose, and a cleanup that recursed through one would
     * delete the very thing the test aimed it at.
     */
    private static function removeTree(string $dir): void
    {
        if (is_link($dir)) {
            @unlink($dir);
            return;
        }
        if (!is_dir($dir)) {
            @unlink($dir);
            return;
        }

        foreach ((array) scandir($dir) as $entry) {
            if ($entry === '.' || $entry === '..') {
                continue;
            }
            $path = $dir . DIRECTORY_SEPARATOR . $entry;
            if (is_link($path)) {
                // A Windows link to a directory is a junction/dir-symlink: rmdir, not unlink.
                if (!@unlink($path)) {
                    @rmdir($path);
                }
                continue;
            }
            if (is_dir($path)) {
                self::removeTree($path);
                continue;
            }
            @unlink($path);
        }

        @rmdir($dir);
    }

    // ---------------------------------------------------------------- sink plumbing

    /**
     * Spawns the sink and returns the port it is listening on.
     *
     * @param float $acceptTimeout How long the sink waits for a connection. A test that expects
     *                             NOTHING to connect passes a short one, or it pays the full wait.
     * @param string $mode How the sink behaves; see SINK_SOURCE.
     */
    private function startSink(float $acceptTimeout = 5.0, string $mode = 'ok'): int
    {
        $script = $this->tmpDir . DIRECTORY_SEPARATOR . 'sink.php';
        file_put_contents($script, self::SINK_SOURCE);
        $this->sinkLog = $this->tmpDir . DIRECTORY_SEPARATOR . 'session';

        $proc = proc_open(
            [PHP_BINARY, $script, $this->sinkLog, (string) $acceptTimeout, $mode],
            [['pipe', 'r'], ['pipe', 'w'], ['pipe', 'w']],
            $this->sinkPipes
        );
        self::assertIsResource($proc, 'could not spawn the SMTP sink');
        $this->sinkProc = $proc;
        fclose($this->sinkPipes[0]);

        $portFile = $this->sinkLog . '.port';
        $deadline = microtime(true) + 5.0;
        while (microtime(true) < $deadline) {
            if (is_file($portFile)) {
                $port = (int) file_get_contents($portFile);
                if ($port > 0) {
                    return $port;
                }
            }
            usleep(10000);
        }

        self::fail('the SMTP sink never reported a port');
    }

    /**
     * Waits (bounded) for the sink to finish, then returns what it captured.
     *
     * @return array{session: string, eml: string}
     */
    private function sinkCapture(): array
    {
        $deadline = microtime(true) + 8.0;
        while (microtime(true) < $deadline) {
            $status = proc_get_status($this->sinkProc);
            if (!$status['running']) {
                break;
            }
            usleep(10000);
        }
        $this->killSink();

        return [
            'session' => is_file($this->sinkLog) ? (string) file_get_contents($this->sinkLog) : '',
            'eml'     => is_file($this->sinkLog . '.eml') ? (string) file_get_contents($this->sinkLog . '.eml') : '',
        ];
    }

    private function killSink(): void
    {
        if (!is_resource($this->sinkProc)) {
            return;
        }
        foreach ($this->sinkPipes as $key => $pipe) {
            if ($key !== 0 && is_resource($pipe)) {
                fclose($pipe);
            }
        }
        $status = proc_get_status($this->sinkProc);
        if ($status['running']) {
            proc_terminate($this->sinkProc);
        }
        proc_close($this->sinkProc);
        $this->sinkProc  = null;
        $this->sinkPipes = [];
    }

    /**
     * A complete, valid $configs pointed at the sink.
     *
     * 'secure' => 'none' is deliberate: the sink speaks plaintext, and 'none' is now the EXPLICIT —
     * and only — way to ask for that. It used to be just one of infinitely many junk values that
     * happened to mean "no encryption", which is exactly the hole that made a typo a credential
     * leak; see testSendMailRefusesATypoInSecureInsteadOfDowngradingToCleartext.
     */
    private function configs(int $port): array
    {
        return [
            'email'   => 'from@example.com',
            'name'    => 'From Name',
            'user'    => 'smtp-user',
            'pass'    => 'secret',
            'host'    => '127.0.0.1',
            'port'    => $port,
            'secure'  => 'none',
            // Bounds every SMTP wait: PHPMailer's own default is 300s, so a misbehaving exchange
            // would stall the suite for five minutes instead of failing.
            'timeout' => 5,
        ];
    }

    /**
     * Calls sendMail() with only the arguments a guard test cares about, and hands back $error.
     *
     * The guard tests all used to point at port 1 and assert a bare FALSE — which a send that
     * sailed PAST the guard also returns, once port 1 refuses the connection. Asserting the
     * reason is what makes them prove the guard.
     *
     * @return array{0: bool, 1: string|null} [return value, $error]
     */
    private static function send(array $configs, array $sendTo, string $subject, string $body, array $named = []): array
    {
        $error = 'untouched';
        $ok = Mailer::sendMail($configs, $sendTo, $subject, $body, ...$named, error: $error);

        return [$ok, $error];
    }

    /** A $configs that would be valid if the named key were not removed. Never reaches the network. */
    private function configsWithout(string $key): array
    {
        $configs = $this->configs(1);
        unset($configs[$key]);

        return $configs;
    }

    private function makePng(string $filename = 'dot.png'): string
    {
        $path = $this->tmpDir . DIRECTORY_SEPARATOR . $filename;
        // Smallest valid 1x1 PNG.
        file_put_contents($path, base64_decode(
            'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=='
        ));

        return $path;
    }

    // ---------------------------------------------------------------- $configs guard

    public function testSendMailReturnsFalseWhenConfigsIsEmpty(): void
    {
        [$ok, $error] = self::send([], [['email' => 'to@example.com']], 'Subject', 'Body');

        self::assertFalse($ok);
        self::assertStringContainsString('secure', (string) $error, 'refused by the guard, not by the network');
    }

    /**
     * @return array<string, array{0: string, 1: string}>
     */
    public static function requiredConfigKeyProvider(): array
    {
        return [
            'name is required'   => ['name', 'A required value is missing'],
            'pass is required'   => ['pass', 'A required value is missing'],
            'host is required'   => ['host', 'A required value is missing'],
            'port is required'   => ['port', 'A required value is missing'],
            'secure is required' => ['secure', "\$configs['secure']"],
        ];
    }

    /**
     * The docblock promises a bare FALSE — not an exception — for a missing required $configs key.
     *
     * The reason is asserted because FALSE alone proves nothing here: without the guard the send
     * goes on to port 1, is refused, and returns FALSE just the same.
     */
    #[DataProvider('requiredConfigKeyProvider')]
    public function testSendMailReturnsFalseWhenARequiredConfigKeyIsMissing(string $key, string $reason): void
    {
        [$ok, $error] = self::send(
            $this->configsWithout($key),
            [['email' => 'to@example.com', 'name' => 'To']],
            'Subject',
            '<p>Body</p>'
        );

        self::assertFalse($ok);
        self::assertStringContainsString($reason, (string) $error);
    }

    /**
     * Pins the fix: a non-string $configs value reached string-typed calls (validateMail(),
     * PHPMailer's setFrom()) and escaped as a TypeError from a function that promises bool.
     *
     * @return array<string, array{0: string, 1: mixed}>
     */
    public static function nonStringConfigProvider(): array
    {
        return [
            'user as array'  => ['user', ['x']],
            'email as array' => ['email', ['from@example.com']],
            'pass as int'    => ['pass', 1234],
            'timeout string' => ['timeout', '5'],
            'timeout zero'   => ['timeout', 0],
        ];
    }

    #[DataProvider('nonStringConfigProvider')]
    public function testSendMailReturnsFalseForAMistypedConfigValue(string $key, mixed $value): void
    {
        $configs = $this->configs(1);
        $configs[$key] = $value;

        [$ok, $error] = self::send($configs, [['email' => 'to@example.com']], 'Subject', '<p>Body</p>');

        self::assertFalse($ok);
        self::assertStringContainsString("\$configs['{$key}']", (string) $error);
    }

    /** 'user' is documented as OPTIONAL: it defaults to 'email'. Dropping it must NOT fail the guard. */
    public function testSendMailTreatsUserAsOptionalAndDefaultsItToEmail(): void
    {
        $port = $this->startSink();
        $configs = $this->configs($port);
        unset($configs['user']);

        self::assertTrue(Mailer::sendMail(
            $configs,
            [['email' => 'to@example.com', 'name' => 'To']],
            'Subject',
            '<p>Body</p>'
        ));

        $capture = $this->sinkCapture();
        // 'user' fell back to 'email', so that is what was sent as the AUTH username.
        self::assertStringContainsString(base64_encode('from@example.com'), $capture['session']);
    }

    /** 'email' may be omitted ONLY when 'user' is itself a valid address — then it becomes the From. */
    public function testSendMailDerivesEmailFromUserWhenUserIsAValidAddress(): void
    {
        $port = $this->startSink();
        $configs = $this->configs($port);
        unset($configs['email']);
        $configs['user'] = 'sender@example.com';

        self::assertTrue(Mailer::sendMail(
            $configs,
            [['email' => 'to@example.com', 'name' => 'To']],
            'Subject',
            '<p>Body</p>'
        ));

        self::assertStringContainsString('From: From Name <sender@example.com>', $this->sinkCapture()['eml']);
    }

    /** ...and a 'user' that is NOT an address cannot stand in for a missing 'email'. */
    public function testSendMailReturnsFalseWhenEmailIsMissingAndUserIsNotAnAddress(): void
    {
        $configs = $this->configs(1);
        unset($configs['email']);
        $configs['user'] = 'not-an-address';

        [$ok, $error] = self::send($configs, [['email' => 'to@example.com', 'name' => 'To']], 'Subject', '<p>Body</p>');

        self::assertFalse($ok);
        self::assertStringContainsString('A required value is missing', (string) $error);
    }

    // ---------------------------------------------------------------- $configs['secure'] (closed set)

    /**
     * FINDING (fixed): the guard rejected an EMPTY 'secure' but handed ANY other string straight to
     * PHPMailer's SMTPSecure, where everything that is not 'tls'/'ssl' silently means NO encryption.
     * So the only way to say "no encryption" was a junk value — and a one-letter typo ('tsl' for
     * 'tls') was indistinguishable from one. The send SUCCEEDED and put 'user'/'pass' on the wire in
     * the clear, which is about as quiet as a credential leak gets.
     *
     * The sink is what makes this a real proof: it speaks plaintext and logs every command, so
     * before the fix this test observes a TRUE return AND the password sitting in the session log.
     * Now the typo is refused before a socket is ever opened.
     */
    public function testSendMailRefusesATypoInSecureInsteadOfDowngradingToCleartext(): void
    {
        // Nothing may connect, so a short accept window: the default 5s was pure dead time.
        $port = $this->startSink(1.0);
        $configs = $this->configs($port);
        $configs['secure'] = 'tsl'; // the typo

        self::assertFalse(
            Mailer::sendMail($configs, [['email' => 'to@example.com', 'name' => 'To']], 'Subject', '<p>Body</p>'),
            'a typo in secure must fail the send, not silently downgrade it'
        );

        $session = $this->sinkCapture()['session'];
        self::assertStringNotContainsString(base64_encode('secret'), $session, 'the password reached the wire in the clear');
        self::assertStringNotContainsString(base64_encode('smtp-user'), $session);
        self::assertStringNotContainsString('MAIL FROM', $session, 'nothing at all should have been sent');
    }

    /**
     * The accepted set is CLOSED: 'tls' | 'ssl' | 'none'. Anything else returns FALSE, so cleartext
     * is never reachable by accident — it costs the caller the exact word 'none'.
     *
     * @return array<string, array{0: mixed}>
     */
    public static function invalidSecureProvider(): array
    {
        return [
            'typo for tls'      => ['tsl'],
            'typo for ssl'      => ['sll'],
            'empty string'      => [''],
            'blank string'      => ['   '],
            'spelled out'       => ['starttls'],
            'protocol version'  => ['tlsv1.2'],
            'boolean-ish true'  => ['true'],
            'boolean-ish no'    => ['no'],
            'junk'              => ['whatever'],
            'not a string'      => [true],
            'null'              => [null],
        ];
    }

    /**
     * Every case now asserts the REASON. The bare-FALSE version could not tell the guard's refusal
     * from port 1 refusing the connection, so it passed with the guard deleted.
     */
    #[DataProvider('invalidSecureProvider')]
    public function testSendMailReturnsFalseForASecureOutsideTheAcceptedSet(mixed $secure): void
    {
        $configs = $this->configs(1);
        $configs['secure'] = $secure;

        [$ok, $error] = self::send($configs, [['email' => 'to@example.com', 'name' => 'To']], 'Subject', '<p>Body</p>');

        self::assertFalse($ok);
        self::assertSame("\$configs['secure'] must be exactly 'tls', 'ssl' or 'none'.", $error);
    }

    /** 'none' is the explicit cleartext opt-out, matched case-insensitively with the edges trimmed. */
    public function testSendMailAcceptsTheExplicitCleartextOptOutCaseInsensitively(): void
    {
        $port = $this->startSink();
        $configs = $this->configs($port);
        $configs['secure'] = '  NoNe  ';

        self::assertTrue(Mailer::sendMail(
            $configs,
            [['email' => 'to@example.com', 'name' => 'To']],
            'Subject',
            '<p>explicitly cleartext</p>'
        ));

        self::assertStringContainsString('<p>explicitly cleartext</p>', $this->sinkCapture()['eml']);
    }

    /**
     * 'tls' is STARTTLS and it never falls back. The sink refuses STARTTLS (454), so the send must
     * fail right there — with EHLO and STARTTLS on the wire and NOT ONE credential after them.
     *
     * The previous version of this test pointed 'tls' and 'ssl' at port 1 and asserted FALSE,
     * which a connection refusal produces whatever the mapping is; it proved neither that the
     * values were accepted nor what they meant.
     */
    public function testSendMailTlsIsStartTlsAndNeverFallsBackToCleartextAuth(): void
    {
        $port = $this->startSink();
        $configs = $this->configs($port);
        $configs['secure'] = 'TLS'; // also pins case-insensitivity

        [$ok, $error] = self::send($configs, [['email' => 'to@example.com', 'name' => 'To']], 'Subject', '<p>Body</p>');

        self::assertFalse($ok);
        self::assertNotSame("\$configs['secure'] must be exactly 'tls', 'ssl' or 'none'.", $error, 'tls is an accepted value');

        $session = $this->sinkCapture()['session'];
        self::assertStringContainsString('STARTTLS', $session);
        self::assertStringNotContainsString('AUTH', $session, 'credentials were offered after STARTTLS was refused');
        self::assertStringNotContainsString(base64_encode('secret'), $session);
        self::assertStringNotContainsString('MAIL FROM', $session);
    }

    /**
     * 'ssl' is implicit TLS (SMTPS): the handshake starts before any SMTP command, so this
     * plaintext sink never sees a single readable command — in particular no EHLO and no AUTH.
     */
    public function testSendMailSslIsImplicitTlsAndSendsNoPlaintextCommand(): void
    {
        $port = $this->startSink();
        $configs = $this->configs($port);
        $configs['secure'] = 'ssl';

        [$ok, $error] = self::send($configs, [['email' => 'to@example.com', 'name' => 'To']], 'Subject', '<p>Body</p>');

        self::assertFalse($ok);
        self::assertNotSame("\$configs['secure'] must be exactly 'tls', 'ssl' or 'none'.", $error, 'ssl is an accepted value');

        $session = $this->sinkCapture()['session'];
        self::assertStringNotContainsString('EHLO', $session);
        self::assertStringNotContainsString('AUTH', $session);
        self::assertStringNotContainsString(base64_encode('secret'), $session);
    }

    // ---------------------------------------------------------------- other guard branches

    public function testSendMailReturnsFalseWhenSendToIsEmpty(): void
    {
        [$ok, $error] = self::send($this->configs(1), [], 'Subject', '<p>Body</p>');

        self::assertFalse($ok);
        self::assertStringContainsString('A required value is missing', (string) $error);
    }

    public function testSendMailReturnsFalseWhenSubjectIsEmpty(): void
    {
        [$ok, $error] = self::send($this->configs(1), [['email' => 'to@example.com']], '', '<p>Body</p>');

        self::assertFalse($ok);
        self::assertStringContainsString('A required value is missing', (string) $error);
    }

    public function testSendMailReturnsFalseWhenBodyIsEmpty(): void
    {
        [$ok, $error] = self::send($this->configs(1), [['email' => 'to@example.com']], 'Subject', '');

        self::assertFalse($ok);
        self::assertStringContainsString('A required value is missing', (string) $error);
    }

    /** Pins the fix: empty() rejected the perfectly good subject "0". */
    public function testSendMailAcceptsTheSubjectZero(): void
    {
        $port = $this->startSink();

        [$ok, $error] = self::send($this->configs($port), [['email' => 'to@example.com']], '0', '<p>Body</p>');

        self::assertTrue($ok, (string) $error);
        self::assertNull($error, '$error is reset to NULL on success');
        self::assertStringContainsString('Subject: 0', $this->sinkCapture()['eml']);
    }

    /** A body of "0" stays refused: PHPMailer itself treats it as empty ("Message body empty"). */
    public function testSendMailRefusesTheBodyZeroUpFront(): void
    {
        [$ok, $error] = self::send($this->configs(1), [['email' => 'to@example.com']], 'Subject', '0');

        self::assertFalse($ok);
        self::assertStringContainsString('A required value is missing', (string) $error);
    }

    /**
     * Pins the fix: a malformed entry reached `$to['email']` & co. and escaped as a TypeError
     * ("Cannot access offset of type string on string") from a function that promises bool — or,
     * for a missing key, raised an "Undefined array key" warning that a strict handler rethrows.
     *
     * @return array<string, array{0: array<string, mixed>, 1: string}>
     */
    public static function malformedEntryProvider(): array
    {
        return [
            'recipient as a bare string' => [['sendTo' => ['to@example.com']], '$sendTo[0] must be an array'],
            'recipient without email'    => [['sendTo' => [['name' => 'x']]], "\$sendTo[0]['email']"],
            'recipient with array email' => [['sendTo' => [['email' => ['a@b.c']]]], "\$sendTo[0]['email']"],
            'recipient with array name'  => [['sendTo' => [['email' => 'to@example.com', 'name' => ['x']]]], "\$sendTo[0]['name']"],
            'cc as a bare string'        => [['cc' => ['cc@example.com']], '$cc[0] must be an array'],
            'bcc without email'          => [['cco' => [[]]], "\$cco[0]['email']"],
            'reply-to as null'           => [['reply' => [null]], '$reply[0] must be an array'],
            'attachment as a bare path'  => [['files' => ['/etc/passwd']], '$files[0] must be an array'],
            'attachment without file'    => [['files' => [['name' => 'x.txt']]], "\$files[0]['file']"],
            'string attachment w/o body' => [['stringFiles' => [['name' => 'x.txt']]], "\$stringFiles[0]['string']"],
        ];
    }

    #[DataProvider('malformedEntryProvider')]
    public function testSendMailReturnsFalseForAMalformedEntryInsteadOfThrowing(array $arguments, string $reason): void
    {
        $sendTo = $arguments['sendTo'] ?? [['email' => 'to@example.com']];
        unset($arguments['sendTo']);

        [$ok, $error] = self::send($this->configs(1), $sendTo, 'Subject', '<p>Body</p>', $arguments);

        self::assertFalse($ok);
        self::assertStringContainsString($reason, (string) $error);
    }

    /** An EMPTY string attachment is a legitimate (empty) file, not a malformed entry. */
    public function testSendMailAcceptsAnEmptyStringAttachment(): void
    {
        $port = $this->startSink();

        [$ok, $error] = self::send(
            $this->configs($port),
            [['email' => 'to@example.com']],
            'Subject',
            '<p>Body</p>',
            ['stringFiles' => [['string' => '', 'name' => 'empty.txt']]]
        );

        self::assertTrue($ok, (string) $error);
        self::assertStringContainsString('empty.txt', $this->sinkCapture()['eml']);
    }

    // ---------------------------------------------------------------- $useConfig (closed set)

    /**
     * FINDING: $useConfig was documented as an open set of "common providers ('gmail', 'yahoo',
     * etc.)". It is CLOSED. An unrecognised value is not a shortcut, so host/secure/port go back to
     * being required — and omitting them, exactly as a caller relying on the advertised shortcut
     * would, silently returns FALSE on every send.
     */
    public function testSendMailReturnsFalseForAnUnrecognisedUseConfigWithoutOwnHostConfig(): void
    {
        $configs = $this->configs(1);
        unset($configs['host'], $configs['port'], $configs['secure']);

        [$ok, $error] = self::send(
            $configs,
            [['email' => 'to@example.com', 'name' => 'To']],
            'Subject',
            '<p>Body</p>',
            ['useConfig' => 'outlook']
        );

        self::assertFalse($ok);
        self::assertStringContainsString("\$configs['secure']", (string) $error, 'refused by the guard, not by the network');
    }

    /**
     * A recognised shortcut fills in host/secure/port itself, so the guard must NOT demand them.
     * The shortcut's real host is never contacted: the message is aborted by a malformed header
     * AFTER the guard, which is enough to prove the guard let it through.
     */
    public function testSendMailAcceptsAProviderShortcutWithoutOwnHostConfig(): void
    {
        $configs = $this->configs(1);
        unset($configs['host'], $configs['port'], $configs['secure']);

        [$ok, $error] = self::send(
            $configs,
            [['email' => 'to@example.com']],
            'Subject',
            '<p>Body</p>',
            ['useConfig' => 'GMAIL', 'headers' => ["X-Stop: here\r\nX-Injected: 1"]]
        );

        self::assertFalse($ok);
        self::assertStringStartsWith('Invalid custom header', (string) $error);
    }

    /** ...and an unrecognised value is otherwise IGNORED: the caller's own host config still rules. */
    public function testSendMailIgnoresAnUnrecognisedUseConfigWhenOwnHostConfigIsSupplied(): void
    {
        $port = $this->startSink();

        self::assertTrue(Mailer::sendMail(
            $this->configs($port),
            [['email' => 'to@example.com', 'name' => 'To']],
            'Subject',
            '<p>Body</p>',
            'protonmail'
        ));

        self::assertStringContainsString('Subject: Subject', $this->sinkCapture()['eml']);
    }

    // ---------------------------------------------------------------- $body / $template

    /**
     * FINDING: $body only ever reached the message from inside
     * `if (class_exists(Illuminate\Support\Facades\View::class))`. Laravel is not installed here —
     * as it is not for any plain-Composer consumer of this library — so $template stayed null,
     * `$mail->Body = null`, and the recipient got an EMPTY email while sendMail returned TRUE.
     *
     * Laravel is genuinely absent from this test run, so this test is the non-Laravel consumer.
     */
    public function testSendMailUsesBodyAsTheMessageBodyWithoutLaravelInstalled(): void
    {
        self::assertFalse(
            class_exists(\Illuminate\Support\Facades\View::class),
            'this test is meaningless if Laravel is installed'
        );

        $port = $this->startSink();
        $body = '<p>Vitor, this exact body must reach the wire.</p>';

        self::assertTrue(Mailer::sendMail(
            $this->configs($port),
            [['email' => 'to@example.com', 'name' => 'To']],
            'Subject',
            $body
        ));

        self::assertStringContainsString($body, $this->sinkCapture()['eml']);
    }

    /** A $template naming no existing view (and with no View facade at all) falls back to $body. */
    public function testSendMailFallsBackToBodyWhenTemplateNamesNoExistingView(): void
    {
        $port = $this->startSink();
        $body = '<p>fallback body wins</p>';

        self::assertTrue(Mailer::sendMail(
            $this->configs($port),
            [['email' => 'to@example.com', 'name' => 'To']],
            'Subject',
            $body,
            null,
            null,
            [],
            [],
            0,
            0,
            [],
            [],
            [],
            [],
            'emails.no_such_view'
        ));

        self::assertStringContainsString($body, $this->sinkCapture()['eml']);
    }

    /** The AltBody is derived from the delivered body, so it must carry the body's text. */
    public function testSendMailDerivesAltBodyFromTheDeliveredBody(): void
    {
        $port = $this->startSink();

        self::assertTrue(Mailer::sendMail(
            $this->configs($port),
            [['email' => 'to@example.com', 'name' => 'To']],
            'Subject',
            '<p>plain text marker</p>'
        ));

        $eml = $this->sinkCapture()['eml'];
        self::assertStringContainsString('text/plain', $eml);
        self::assertStringContainsString('plain text marker', $eml);
    }

    /**
     * FINDING (fixed): the AltBody was strip_tags() of the whole body, so the CSS of a <style>
     * block, a <script> and the <title> all landed in the text/plain part, and entities stayed
     * encoded ("&amp;"). PHPMailer's own html2text() drops those elements and decodes.
     */
    public function testSendMailAltBodyLeavesStylesScriptsAndEntitiesOut(): void
    {
        $port = $this->startSink();

        self::assertTrue(Mailer::sendMail(
            $this->configs($port),
            [['email' => 'to@example.com', 'name' => 'To']],
            'Subject',
            '<html><head><title>page title</title><style>.wrap{color:#B08D57}</style></head>'
            . '<body><script>alert(1)</script><p>Tom &amp; Jerry &lt;3</p></body></html>'
        ));

        $plain = self::plainPart($this->sinkCapture()['eml']);
        self::assertStringContainsString('Tom & Jerry <3', $plain);
        self::assertStringNotContainsString('color:#B08D57', $plain, 'no stylesheet in the text part');
        self::assertStringNotContainsString('alert(1)', $plain, 'no script in the text part');
        self::assertStringNotContainsString('page title', $plain, 'no <title> in the text part');
    }

    /**
     * The derived text part keeps a link's text and drops its address, so a reader of the plain
     * part could not confirm or leave a list. A caller's own $altBody goes out verbatim, URLs and
     * all, and the HTML part is still the body.
     */
    public function testSendMailUsesTheCallersAltBodyVerbatim(): void
    {
        $port = $this->startSink();
        $text = "Confirm here: https://example.com/confirm?t=abc123\nLeave the list: https://example.com/leave?t=xyz";

        [$ok, $error] = self::send(
            $this->configs($port),
            [['email' => 'to@example.com']],
            'Subject',
            '<p><a href="https://example.com/confirm?t=abc123">Confirm</a></p>',
            ['altBody' => $text]
        );

        self::assertTrue($ok, (string) $error);
        $eml = $this->sinkCapture()['eml'];
        $plain = self::plainPart($eml);
        self::assertStringContainsString('Confirm here: https://example.com/confirm?t=abc123', $plain);
        self::assertStringContainsString('Leave the list: https://example.com/leave?t=xyz', $plain);
        self::assertStringContainsString('<a href="https://example.com/confirm?t=abc123">Confirm</a>', $eml, 'the HTML part is the body');
    }

    /** '' means "no text part of my own", like NULL: the part is derived, never sent empty. */
    public function testSendMailDerivesAltBodyWhenTheCallersIsEmpty(): void
    {
        $port = $this->startSink();

        [$ok, $error] = self::send(
            $this->configs($port),
            [['email' => 'to@example.com']],
            'Subject',
            '<p>derived text marker</p>',
            ['altBody' => '']
        );

        self::assertTrue($ok, (string) $error);
        $plain = self::plainPart($this->sinkCapture()['eml']);
        self::assertStringContainsString('derived text marker', $plain);
        self::assertStringNotContainsString('<p>', $plain);
    }

    // ---------------------------------------------------------------- failures and waits

    /**
     * FINDING (fixed): a refused message makes PHPMailer THROW with its own line only, "SMTP Error:
     * data not accepted.", and $error was that exception message: the server's reason (a quota, a
     * policy block) never reached the caller. It is in ErrorInfo, which $error now carries.
     */
    public function testSendMailErrorCarriesTheServersReasonForARefusedMessage(): void
    {
        $port = $this->startSink(5.0, 'refuse-data');

        [$ok, $error] = self::send($this->configs($port), [['email' => 'to@example.com']], 'Subject', '<p>Body</p>');

        self::assertFalse($ok);
        self::assertStringContainsString('data not accepted', (string) $error);
        self::assertStringContainsString('Daily sending quota exceeded', (string) $error, "the server's own reason");
        self::assertStringContainsString('554', (string) $error);
    }

    /**
     * A server's answer can span lines and name the recipient. $error is one line (no line break
     * a server could plant in a log), and the address it may hold is what Str::redactEmails()
     * is documented for.
     */
    public function testSendMailErrorIsOneLineAndMayNameTheRefusedRecipient(): void
    {
        $port = $this->startSink(5.0, 'refuse-rcpt');

        [$ok, $error] = self::send($this->configs($port), [['email' => 'to@example.com']], 'Subject', '<p>Body</p>');

        self::assertFalse($ok);
        self::assertStringContainsString('User unknown in virtual mailbox table', (string) $error);
        self::assertDoesNotMatchRegularExpression('/[\r\n]/', (string) $error);
        self::assertStringContainsString('to@example.com', (string) $error);
        self::assertStringNotContainsString('to@example.com', \VD\PHPHelper\Str::redactEmails((string) $error));
    }

    /**
     * FINDING (fixed): 'timeout' set PHPMailer's Timeout only, but SMTP::get_lines() waits for a
     * reply to START with stream_select() for Timelimit seconds, 300 unless set. A server that
     * accepted the connection and never spoke held the caller for five minutes, whatever 'timeout'
     * said. This sink gives up after 20 s, so a send still bound by the old wait takes all of them.
     */
    public function testSendMailTimeoutAlsoBoundsTheWaitForASilentServer(): void
    {
        $port = $this->startSink(5.0, 'silent');
        $configs = $this->configs($port);
        $configs['timeout'] = 2;

        $started = microtime(true);
        [$ok, $error] = self::send($configs, [['email' => 'to@example.com']], 'Subject', '<p>Body</p>');
        $elapsed = microtime(true) - $started;

        self::assertFalse($ok);
        self::assertNotNull($error);
        self::assertLessThan(10.0, $elapsed, sprintf('gave up after %.1f s; the bound was 2 s', $elapsed));
    }

    /** The text/plain part of a multipart message as the sink captured it. */
    private static function plainPart(string $eml): string
    {
        $start = strpos($eml, 'Content-Type: text/plain');
        self::assertNotFalse($start, 'the message has a text/plain part');
        $part = substr($eml, $start);
        $end = strpos($part, "
--", 1);

        return $end === false ? $part : substr($part, 0, $end);
    }

    /**
     * FINDING (fixed): View::make()->render() sat OUTSIDE every try block, so a Blade compile error
     * — an ErrorException/ViewException, which the PHPMailer-only catch would not have held anyway —
     * escaped a function whose signature promises bool.
     *
     * Laravel is not installed, so the facade is faked. That has to happen in a SEPARATE PROCESS:
     * defining Illuminate\Support\Facades\View in the shared one would make class_exists() true for
     * every other test, and testSendMailUsesBodyAsTheMessageBodyWithoutLaravelInstalled explicitly
     * asserts the opposite.
     */
    #[RunInSeparateProcess]
    #[PreserveGlobalState(false)]
    public function testSendMailReturnsFalseWhenTheTemplateFailsToRender(): void
    {
        self::assertFalse(class_exists(\Illuminate\Support\Facades\View::class), 'the facade must start absent');

        // The message deliberately quotes the SMTP password: $error must never hand it back.
        eval('namespace Illuminate\Support\Facades; class View {
            public static function exists($view) { return true; }
            public static function make($view, $data = []) { throw new \RuntimeException("Blade compile error near secret / " . base64_encode("secret")); }
        }');

        // Port 1 is never reached: rendering fails first. No exception may escape. The reason is
        // asserted because a render failure silently falling back to $body would ALSO end in FALSE
        // here, once port 1 refused the connection.
        [$ok, $error] = self::send(
            $this->configs(1),
            [['email' => 'to@example.com', 'name' => 'To']],
            'Subject',
            '<p>Body</p>',
            ['template' => 'emails.broken']
        );

        self::assertFalse($ok);
        self::assertSame('The template could not be rendered: Blade compile error near [hidden] / [hidden]', $error);
    }

    /** The happy path of that same resolution: a view that renders becomes the body. */
    #[RunInSeparateProcess]
    #[PreserveGlobalState(false)]
    public function testSendMailUsesTheRenderedViewAsTheBodyWhenTheTemplateExists(): void
    {
        eval('namespace Illuminate\Support\Facades; class View {
            public static function exists($view) { return $view === "emails.welcome"; }
            public static function make($view, $data = []) { return new class($data) {
                public function __construct(private array $data) {}
                public function render() { return "<p>RENDERED:" . $this->data["subject"] . "</p>"; }
            }; }
        }');

        $port = $this->startSink();

        self::assertTrue(Mailer::sendMail(
            $this->configs($port),
            [['email' => 'to@example.com', 'name' => 'To']],
            'Hello',
            '<p>raw body that the template replaces</p>',
            null,
            null,
            [],
            [],
            0,
            0,
            [],
            [],
            [],
            [],
            'emails.welcome'
        ));

        $eml = $this->sinkCapture()['eml'];
        self::assertStringContainsString('<p>RENDERED:Hello</p>', $eml);
        self::assertStringNotContainsString('raw body that the template replaces', $eml);
    }

    // ---------------------------------------------------------------- $useAuth

    /**
     * FINDING: SMTPSecure/Host/Port were assigned ONLY inside `if ($params['useAuth'])`, while
     * $useAuth was documented as governing "password authentication". So an unauthenticated relay —
     * whose host/port/secure the guard REQUIRES — had its transport config dropped, and PHPMailer
     * quietly fell back to localhost:25.
     *
     * Without the fix nothing ever arrives at the sink, because the message goes to localhost:25.
     */
    public function testSendMailAppliesHostAndPortEvenWhenUseAuthIsFalse(): void
    {
        $port = $this->startSink();

        self::assertTrue(Mailer::sendMail(
            $this->configs($port),
            [['email' => 'to@example.com', 'name' => 'To']],
            'Subject',
            '<p>unauthenticated relay</p>',
            useAuth: false
        ));

        $capture = $this->sinkCapture();
        // It reached the CONFIGURED host/port...
        self::assertStringContainsString('<p>unauthenticated relay</p>', $capture['eml']);
        // ...and $useAuth === false still means no credentials, which is all it ever promised.
        self::assertStringNotContainsString('AUTH', $capture['session']);
        self::assertStringNotContainsString(base64_encode('secret'), $capture['session']);
    }

    /** The default ($useAuth = true) authenticates with the configured credentials. */
    public function testSendMailAuthenticatesWithConfiguredCredentialsByDefault(): void
    {
        $port = $this->startSink();

        self::assertTrue(Mailer::sendMail(
            $this->configs($port),
            [['email' => 'to@example.com', 'name' => 'To']],
            'Subject',
            '<p>Body</p>'
        ));

        $session = $this->sinkCapture()['session'];
        self::assertStringContainsString('AUTH LOGIN', $session);
        self::assertStringContainsString(base64_encode('smtp-user'), $session);
        self::assertStringContainsString(base64_encode('secret'), $session);
    }

    // ---------------------------------------------------------------- $useEmbeddedImages

    /**
     * FINDING: the loop indexed $imgsBody — whose outer index is the CAPTURE GROUP — by the
     * preg_split PART number, handing an ARRAY to getImageSrc(string). That is a TypeError, which
     * is an \Error and therefore sails straight past the PHPMailer-only catch, so ANY body with an
     * <img> in it killed the request instead of returning bool.
     *
     * A second TypeError sat right behind it: $params['template'] was overwritten with the
     * preg_split ARRAY and then handed to strip_tags(string) for the AltBody.
     */
    public function testSendMailEmbedsALocalImageAndRewritesItsTagToACid(): void
    {
        $port = $this->startSink();
        $png  = $this->makePng();

        $ok = Mailer::sendMail(
            $this->configs($port),
            [['email' => 'to@example.com', 'name' => 'To']],
            'Subject',
            '<p>before</p><img src="' . $png . '"><p>after</p>',
            useEmbeddedImages: true,
            embeddedImagesBaseDir: $this->tmpDir // the png lives here
        );

        self::assertTrue($ok);

        $eml = $this->sinkCapture()['eml'];
        self::assertStringContainsString('<img src="cid:attach-0">', $eml);
        self::assertStringContainsString('Content-ID: <attach-0>', $eml);
        // The surrounding markup survives the split/rejoin.
        self::assertStringContainsString('<p>before</p>', $eml);
        self::assertStringContainsString('<p>after</p>', $eml);
        // The local path must NOT be left in the body once it has been embedded.
        self::assertStringNotContainsString('<img src="' . $png . '">', $eml);
    }

    /**
     * The greedy `[\w\W]{0,}` matched from the FIRST `<img` to the LAST `>`, so a two-image body
     * collapsed into one match and the text between the images was silently deleted.
     */
    public function testSendMailEmbedsEveryImageAndKeepsTheTextBetweenThem(): void
    {
        $port  = $this->startSink();
        $first  = $this->makePng('one.png');
        $second = $this->makePng('two.png');

        $ok = Mailer::sendMail(
            $this->configs($port),
            [['email' => 'to@example.com', 'name' => 'To']],
            'Subject',
            '<img src="' . $first . '">MIDDLE-TEXT<img src="' . $second . '">',
            useEmbeddedImages: true,
            embeddedImagesBaseDir: $this->tmpDir
        );

        self::assertTrue($ok);

        $eml = $this->sinkCapture()['eml'];
        self::assertStringContainsString('<img src="cid:attach-0">', $eml);
        self::assertStringContainsString('<img src="cid:attach-1">', $eml);
        self::assertStringContainsString('MIDDLE-TEXT', $eml);
        self::assertStringContainsString('Content-ID: <attach-0>', $eml);
        self::assertStringContainsString('Content-ID: <attach-1>', $eml);
    }

    /**
     * REGRESSION. The lazy `[\w\W]*?` that replaced the greedy quantifier expands ONE CHARACTER AT A
     * TIME, and every one of those steps counts against pcre.backtrack_limit (1,000,000 by default).
     * A single <img> carrying an ordinary inline base64 logo is enough to exhaust it, at which point
     * preg_match_all() and preg_split() both return FALSE — quietly. The FALSE was never checked, so
     * it reached `foreach (false)` AFTER Body had already been reset to "", and the message went out
     * EMPTY while sendMail() still reported success.
     *
     * The regex must therefore be linear, and a failed scan must never be able to blank the body.
     */
    public function testSendMailDeliversTheBodyWhenAnInlineImageExceedsThePcreBacktrackLimit(): void
    {
        $port = $this->startSink();

        // ~600KB of base64 in one src: an unremarkable inline logo, and 600K lazy steps.
        $dataUri = 'data:image/png;base64,' . str_repeat('A', 600000);
        $body    = '<p>Your invoice</p><img src="' . $dataUri . '"><p>Total: 42</p>';

        $ok = Mailer::sendMail(
            $this->configs($port),
            [['email' => 'to@example.com', 'name' => 'To']],
            'Subject',
            $body,
            useEmbeddedImages: true,
            embeddedImagesBaseDir: $this->tmpDir
        );

        self::assertTrue($ok);

        $eml = $this->sinkCapture()['eml'];
        self::assertNotSame('', trim($eml), 'the message was delivered EMPTY');
        // The body the caller wrote must actually be on the wire.
        self::assertStringContainsString('Your invoice', $eml);
        self::assertStringContainsString('Total: 42', $eml);
    }

    /**
     * Many images in one body: every tag embedded, every separator between them preserved.
     *
     * This test used to be titled "proof the scan is linear". It was not, and could not be: every
     * <img> here is WELL-FORMED, so the quadratic implementation it was written against matched each
     * one in a few steps and passed this test identically. A test that cannot fail certifies the
     * property it does not check — the real linearity proof is
     * testImgScanCostPerByteDoesNotGrowWithBodySize, and the end-to-end guard is
     * testSendMailDeliversAMalformedBodyWithoutBurningTheCpu. What this one legitimately covers is
     * the functional split/rejoin over many tags, so it stays, under an honest name.
     */
    public function testSendMailEmbedsEveryOneOfManyImagesAndKeepsEverySeparator(): void
    {
        $port = $this->startSink();
        $png  = $this->makePng();

        $body = '<p>start</p>';
        for ($i = 0; $i < 200; $i++) {
            $body .= '<img src="' . $png . '">TEXT-' . $i;
        }
        $body .= '<p>end</p>';

        $ok = Mailer::sendMail(
            $this->configs($port),
            [['email' => 'to@example.com', 'name' => 'To']],
            'Subject',
            $body,
            useEmbeddedImages: true,
            embeddedImagesBaseDir: $this->tmpDir
        );

        self::assertTrue($ok);

        $eml = $this->sinkCapture()['eml'];
        self::assertStringContainsString('start', $eml);
        self::assertStringContainsString('end', $eml);
        // Every separator between two images survives the split/rejoin.
        self::assertStringContainsString('TEXT-0', $eml);
        self::assertStringContainsString('TEXT-199', $eml);
    }

    /**
     * A body that costs the SCAN quadratic time: many '<img' openings that never reach a '>'.
     *
     * The '"' before the only '>' is the load-bearing detail. Without a '>' in the subject at all,
     * PCRE's required-code-unit check rejects every start position for free and the defect hides. With
     * one present, each '<img' scans all the way to the unbalanced quote, fails, and PCRE restarts
     * the whole attempt at the next '<' — O(n^2). Measured against the pass-3 possessive regex: 4.0x
     * per doubling, 0.69s at 80KB, and no PCRE limit ever fires to stop it (a possessive repeat does
     * not backtrack, so nothing is counted against pcre.backtrack_limit). It just pegs a core.
     *
     * @return string A body of $count '<img ' openings, with markers to prove it still ships
     */
    private static function malformedImgBody(int $count): string
    {
        return '<p>MARKER-START</p>' . str_repeat('<img ', $count) . '"x>' . '<p>MARKER-END</p>';
    }

    /**
     * THE LINEARITY PROOF. Pass 3 asserted "LINEAR" in a comment; this measures it.
     *
     * Per-BYTE scan cost across a 8x range of body sizes. Linear work means a flat per-byte cost;
     * quadratic work means a per-byte cost that grows in step with the input. Measured on this
     * implementation the ratio is 0.89–1.01 over repeated runs (flat, ~1.35 ns/byte); measured on the
     * pass-3 possessive regex behind this very seam it is 8.09 (537 -> 4347 ns/byte).
     *
     * The 3.0 threshold is the geometric midpoint of those two outcomes (sqrt(8.09) ~= 2.84): it sits
     * ~3x above the worst linear reading observed and ~2.7x below the quadratic one, so it takes a
     * 3x timing artefact to false-alarm and a 2.7x one to miss a real regression. Ratios of ratios are
     * what make this safe to run on a busy box — a host that is uniformly 10x slower cancels out
     * entirely, which a wall-clock budget could not do.
     *
     * Each size is timed $trials times and the FASTEST run is kept. Scheduling noise can only ever ADD
     * time, never remove it, so the minimum is the closest estimate of the real cost — and it is what
     * stops one context switch landing in the (sub-millisecond) largest-size window from inflating
     * that reading 3x and false-alarming. Cost when linear: ~12ms for the whole test.
     */
    public function testImgScanCostPerByteDoesNotGrowWithBodySize(): void
    {
        $scan    = new \ReflectionMethod(Mailer::class, 'splitOnImgTags');
        $sizes   = [1000, 2000, 4000, 8000];
        $repeats = 40;
        $trials  = 3;

        $bodies = [];
        foreach ($sizes as $count) {
            $bodies[$count] = self::malformedImgBody($count);
        }
        // Warm the opcode/GC state so the first size is not billed for everyone else's setup.
        $scan->invoke(null, $bodies[$sizes[0]]);

        $perByte = [];
        foreach ($sizes as $count) {
            $body    = $bodies[$count];
            $fastest = PHP_INT_MAX;
            for ($trial = 0; $trial < $trials; $trial++) {
                $started = hrtime(true);
                for ($i = 0; $i < $repeats; $i++) {
                    $scan->invoke(null, $body);
                }
                $fastest = min($fastest, hrtime(true) - $started);
            }

            if ($fastest < 20000) {
                self::markTestSkipped(sprintf(
                    'this host scanned %d bytes x %d in %d ns — below what the clock can resolve, '
                        . 'so a per-byte ratio here would be noise, not a linearity measurement',
                    strlen($body),
                    $repeats,
                    $fastest
                ));
            }

            $perByte[] = ($fastest / $repeats) / strlen($body);
        }

        $growth = $perByte[count($perByte) - 1] / $perByte[0];

        self::assertLessThan(3.0, $growth, sprintf(
            'the <img> scan is not linear: per-byte cost grew %.2fx across an %dx body size range '
                . '(%s ns/byte). A flat cost is linear; a cost that grows with n is quadratic, which '
                . 'is a CPU-burn DoS on a malformed body.',
            $growth,
            end($sizes) / $sizes[0],
            implode(' -> ', array_map(static fn (float $n): string => sprintf('%.2f', $n), $perByte))
        ));
    }

    /**
     * The same defect end to end, through the real delivery path, with no reflection: a malformed
     * body must neither peg the CPU nor cost the caller their message.
     *
     * The budget is wall-clock and therefore generous. The pass-3 regex needs ~17s of pure CPU for
     * this 400KB body (682ms at 80KB, x25 for the 5x size); this implementation needs ~0.6ms, and the
     * measured cost is dominated by spawning the sink and the SMTP round trip (~0.4s). 5s sits ~12x
     * above the real cost and ~3.4x below the regression it must catch — the widest gap available,
     * and the reason the RIGOROUS linearity check above is a ratio rather than a stopwatch.
     */
    public function testSendMailDeliversAMalformedBodyWithoutBurningTheCpu(): void
    {
        $port = $this->startSink();
        // 400KB of '<img ' openings: 80,000 restart points for an <img>-anchored regex.
        $body = self::malformedImgBody(80000);

        $started = hrtime(true);
        $ok      = Mailer::sendMail(
            $this->configs($port),
            [['email' => 'to@example.com', 'name' => 'To']],
            'Subject',
            $body,
            useEmbeddedImages: true,
            embeddedImagesBaseDir: $this->tmpDir
        );
        $elapsed = (hrtime(true) - $started) / 1e9;

        // The CPU budget is asserted FIRST, and deliberately: it is this test's primary claim, and a
        // scan that blows it also blows the sink's 5s accept timeout, so $ok goes false as a knock-on.
        // Asserting delivery first reported "Failed asserting that false is true" — a true failure
        // with a useless message, pointing at the network instead of at the scan that caused it.
        self::assertLessThan(5.0, $elapsed, sprintf(
            'sending a %d-byte malformed body took %.2fs — the <img> scan is burning CPU on markup '
                . 'it cannot match',
            strlen($body),
            $elapsed
        ));
        self::assertTrue($ok);

        // ...and the whole point of not blanking the body: it must still be on the wire.
        $eml = $this->sinkCapture()['eml'];
        self::assertNotSame('', trim($eml), 'the message was delivered EMPTY');
        self::assertStringContainsString('MARKER-START', $eml);
        self::assertStringContainsString('MARKER-END', $eml);
    }

    /**
     * A '>' inside a QUOTED attribute does not end the tag — HTML says so, and the old regex did
     * not. It matched up to that first '>', embedded a truncated tag, and spilled the rest of the
     * attribute ("height\">TAIL") into the delivered body as visible text.
     */
    public function testSendMailDoesNotEndAnImgTagAtAGreaterThanInsideAQuotedAttribute(): void
    {
        $port = $this->startSink();
        $png  = $this->makePng();

        $tag  = '<img src="' . $png . '" alt="width > height">';
        $body = '<p>x</p>' . $tag . 'TAIL';

        $ok = Mailer::sendMail(
            $this->configs($port),
            [['email' => 'to@example.com', 'name' => 'To']],
            'Subject',
            $body,
            useEmbeddedImages: true,
            embeddedImagesBaseDir: $this->tmpDir
        );

        self::assertTrue($ok);

        $eml = $this->sinkCapture()['eml'];
        // The whole tag was recognised, so it is replaced whole...
        self::assertStringContainsString('<img src="cid:attach-0">', $eml);
        // ...and no remnant of the attribute leaked into the body as text.
        self::assertStringNotContainsString('height', $eml);
        self::assertStringContainsString('TAIL', $eml);
    }

    /**
     * The mojibake of getImageSrc(), end to end: an image whose FILENAME is not ASCII. The src was
     * parsed as ISO-8859-1, so the path handed to the allow-list named a file that does not exist,
     * and a perfectly ordinary "ação.png" logo silently never embedded.
     */
    public function testSendMailEmbedsAnImageWhoseFilenameIsNotAscii(): void
    {
        $name = 'ação-日本.png';
        $png  = $this->makePng($name);
        // The filesystem must really hold that name, or this proves nothing about the parser.
        if (!is_file($png) || $png !== $this->tmpDir . DIRECTORY_SEPARATOR . $name) {
            self::markTestSkipped('this filesystem did not store the non-ASCII filename verbatim');
        }

        $port = $this->startSink();
        $ok   = Mailer::sendMail(
            $this->configs($port),
            [['email' => 'to@example.com', 'name' => 'To']],
            'Subject',
            '<p>x</p><img src="' . $name . '">', // relative: resolved against the base dir
            useEmbeddedImages: true,
            embeddedImagesBaseDir: $this->tmpDir
        );

        self::assertTrue($ok);
        self::assertStringContainsString('<img src="cid:attach-0">', $this->sinkCapture()['eml']);
    }

    /**
     * A src that is not a readable local file is documented as being left exactly as written —
     * not embedded, not dropped, and NOT a failed send. addEmbeddedImage() throws on an
     * inaccessible path, which would otherwise have taken the whole message down.
     *
     * @return array<string, array{0: string}>
     */
    public static function unembeddableSrcProvider(): array
    {
        return [
            'remote url'      => ['https://example.com/logo.png'],
            'data uri'        => ['data:image/gif;base64,R0lGODlhAQABAAAAACw='],
            'missing file'    => ['/nonexistent/path/to/nowhere.png'],
            'no src at all'   => [''],
        ];
    }

    #[DataProvider('unembeddableSrcProvider')]
    public function testSendMailLeavesAnUnembeddableImageTagUntouchedAndStillSends(string $src): void
    {
        $port = $this->startSink();
        $tag  = $src === '' ? '<img alt="none">' : '<img src="' . $src . '">';

        $ok = Mailer::sendMail(
            $this->configs($port),
            [['email' => 'to@example.com', 'name' => 'To']],
            'Subject',
            '<p>x</p>' . $tag,
            useEmbeddedImages: true,
            embeddedImagesBaseDir: $this->tmpDir
        );

        self::assertTrue($ok, 'an unembeddable image must not fail the send');

        $eml = $this->sinkCapture()['eml'];
        self::assertStringContainsString($tag, $eml);
        self::assertStringNotContainsString('cid:attach-', $eml);
    }

    /** A body with no <img> at all must survive the embedding path untouched. */
    public function testSendMailWithUseEmbeddedImagesAndNoImagesLeavesTheBodyIntact(): void
    {
        $port = $this->startSink();

        $ok = Mailer::sendMail(
            $this->configs($port),
            [['email' => 'to@example.com', 'name' => 'To']],
            'Subject',
            '<p>no images here</p>',
            useEmbeddedImages: true,
            embeddedImagesBaseDir: $this->tmpDir
        );

        self::assertTrue($ok);
        self::assertStringContainsString('<p>no images here</p>', $this->sinkCapture()['eml']);
    }

    // ------------------------------------------------- $useEmbeddedImages: the allow-list

    /**
     * Builds the exfiltration fixture: an allow-listed base dir holding one legitimate image, and an
     * off-limits file OUTSIDE it that no <img> may ever reach. It stands in for the /etc/passwd of
     * the original report — the point is only that it is a readable file the caller never
     * allow-listed.
     *
     * @return array{base: string, png: string, offLimits: string}
     */
    private function makeAllowListFixture(): array
    {
        $base = $this->tmpDir . DIRECTORY_SEPARATOR . 'allowed';
        mkdir($base);
        file_put_contents($base . DIRECTORY_SEPARATOR . 'logo.png', base64_decode(
            'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=='
        ));

        $outOfBounds = $this->tmpDir . DIRECTORY_SEPARATOR . 'off-limits.txt';
        file_put_contents($outOfBounds, self::OFF_LIMITS_MARKER);

        return [
            'base'      => $base,
            'png'       => $base . DIRECTORY_SEPARATOR . 'logo.png',
            'offLimits' => $outOfBounds,
        ];
    }

    /** Contents of the out-of-bounds file. If this ever reaches the wire, the allow-list failed. */
    private const OFF_LIMITS_MARKER = 'CONTENTS-THAT-MUST-NEVER-BE-MAILED';

    /** Asserts the off-limits file is absent from $eml in every encoding an attachment could use. */
    private function assertNotExfiltrated(string $eml): void
    {
        self::assertStringNotContainsString(
            self::OFF_LIMITS_MARKER,
            $eml,
            'the out-of-bounds file was mailed out verbatim'
        );
        self::assertStringNotContainsString(
            base64_encode(self::OFF_LIMITS_MARKER),
            $eml,
            'the out-of-bounds file was mailed out as a base64 attachment'
        );
        self::assertStringNotContainsString(
            chunk_split(base64_encode(self::OFF_LIMITS_MARKER)),
            $eml
        );
    }

    /**
     * Cleans up the extra directory the allow-list fixture makes, which tearDown()'s flat glob
     * cannot remove.
     */
    protected function tearDownAllowListFixture(): void
    {
        $base = $this->tmpDir . DIRECTORY_SEPARATOR . 'allowed';
        if (is_dir($base)) {
            foreach ((array) glob($base . DIRECTORY_SEPARATOR . '*') as $file) {
                @unlink($file);
            }
            @rmdir($base);
        }
    }

    /**
     * FINDING (fixed): the src of every <img> was passed straight to addEmbeddedImage() with NO
     * allow-list, scheme check, or traversal check. That made $useEmbeddedImages an arbitrary file
     * read on any attacker-influenced body — and worse than an LFI, because the file is mailed OUT.
     *
     * ../ is the classic escape, and it must not work even though the traversal is spelled inside
     * an otherwise legitimate-looking path under the allow-listed directory. Containment is checked
     * AFTER realpath() collapses the ../, so what is compared is where the file REALLY is.
     */
    public function testSendMailRefusesToEmbedAFileReachedByTraversingOutOfTheBaseDir(): void
    {
        $port    = $this->startSink();
        $fixture = $this->makeAllowListFixture();

        // Starts inside the allow-list, climbs out. realpath() resolves it to the off-limits file.
        $traversal = $fixture['base'] . DIRECTORY_SEPARATOR . '..' . DIRECTORY_SEPARATOR . 'off-limits.txt';
        self::assertFileExists($traversal, 'the traversal must really resolve, or this proves nothing');

        $tag = '<img src="' . $traversal . '">';
        $ok  = Mailer::sendMail(
            $this->configs($port),
            [['email' => 'to@example.com', 'name' => 'To']],
            'Subject',
            '<p>x</p>' . $tag,
            useEmbeddedImages: true,
            embeddedImagesBaseDir: $fixture['base']
        );

        self::assertTrue($ok, 'a rejected image must not fail the send');

        $eml = $this->sinkCapture()['eml'];
        $this->assertNotExfiltrated($eml);
        // Rejected means "left exactly as the caller wrote it", not "embedded" and not "dropped".
        self::assertStringContainsString($tag, $eml);
        self::assertStringNotContainsString('cid:attach-', $eml);

        $this->tearDownAllowListFixture();
    }

    /** The plain shape of the same attack: an absolute path that simply is not under the base dir. */
    public function testSendMailRefusesToEmbedAnAbsolutePathOutsideTheBaseDir(): void
    {
        $port    = $this->startSink();
        $fixture = $this->makeAllowListFixture();

        $tag = '<img src="' . $fixture['offLimits'] . '">';
        $ok  = Mailer::sendMail(
            $this->configs($port),
            [['email' => 'to@example.com', 'name' => 'To']],
            'Subject',
            '<p>x</p>' . $tag,
            useEmbeddedImages: true,
            embeddedImagesBaseDir: $fixture['base']
        );

        self::assertTrue($ok);

        $eml = $this->sinkCapture()['eml'];
        $this->assertNotExfiltrated($eml);
        self::assertStringContainsString($tag, $eml);
        self::assertStringNotContainsString('cid:attach-', $eml);

        $this->tearDownAllowListFixture();
    }

    /**
     * THE SIBLING-PREFIX ESCAPE — the case the containment guard exists for, and the one nothing
     * tested. Every other allow-list test here passes with the guard's trailing separator deleted;
     * this one does not.
     *
     * Containment is a string-prefix test, and "/srv/imgs-evil/x.png" starts with "/srv/imgs".
     * Comparing against the base plus DIRECTORY_SEPARATOR is the entire defence: it demands the next
     * character be a separator, so a sibling directory that merely begins with the base dir's name
     * is outside, exactly as it looks.
     */
    public function testSendMailRefusesToEmbedFromASiblingDirSharingTheBaseDirNamePrefix(): void
    {
        $port = $this->startSink();

        $base = $this->tmpDir . DIRECTORY_SEPARATOR . 'imgs';
        $evil = $this->tmpDir . DIRECTORY_SEPARATOR . 'imgs-evil'; // NOT under $base — a sibling
        mkdir($base);
        mkdir($evil);
        file_put_contents($evil . DIRECTORY_SEPARATOR . 'x.png', self::OFF_LIMITS_MARKER);

        // The prefix really does collide, or this test proves nothing.
        self::assertStringStartsWith($base, $evil);

        $tag = '<img src="' . $evil . DIRECTORY_SEPARATOR . 'x.png">';
        $ok  = Mailer::sendMail(
            $this->configs($port),
            [['email' => 'to@example.com', 'name' => 'To']],
            'Subject',
            '<p>x</p>' . $tag,
            useEmbeddedImages: true,
            embeddedImagesBaseDir: $base
        );

        self::assertTrue($ok, 'a rejected image must not fail the send');

        $eml = $this->sinkCapture()['eml'];
        $this->assertNotExfiltrated($eml);
        self::assertStringNotContainsString('cid:attach-', $eml);
    }

    /**
     * A symlink INSIDE the allow-list pointing OUT of it. The docblock promises "neither ../ nor a
     * symlink can escape", and containment is checked after realpath() has followed the link — so
     * what is compared is where the file truly is, not the innocent name inside the base dir.
     */
    public function testSendMailRefusesToEmbedThroughASymlinkLeavingTheBaseDir(): void
    {
        $base      = $this->tmpDir . DIRECTORY_SEPARATOR . 'imgs';
        $offLimits = $this->tmpDir . DIRECTORY_SEPARATOR . 'off-limits.txt';
        mkdir($base);
        file_put_contents($offLimits, self::OFF_LIMITS_MARKER);

        $link = $base . DIRECTORY_SEPARATOR . 'innocent.png';
        if (!@symlink($offLimits, $link)) {
            // Windows needs SeCreateSymbolicLinkPrivilege (admin or Developer Mode).
            self::markTestSkipped('this platform/user cannot create symlinks');
        }

        // The link really resolves out of the base dir, or this test proves nothing.
        self::assertSame(realpath($offLimits), realpath($link));

        $port = $this->startSink();
        $tag  = '<img src="' . $link . '">';
        $ok   = Mailer::sendMail(
            $this->configs($port),
            [['email' => 'to@example.com', 'name' => 'To']],
            'Subject',
            '<p>x</p>' . $tag,
            useEmbeddedImages: true,
            embeddedImagesBaseDir: $base
        );

        self::assertTrue($ok);

        $eml = $this->sinkCapture()['eml'];
        $this->assertNotExfiltrated($eml);
        self::assertStringNotContainsString('cid:attach-', $eml);
    }

    /** A file genuinely inside the base dir is still embedded — the allow-list allows, not just denies. */
    public function testSendMailEmbedsAFileInsideTheBaseDir(): void
    {
        $port    = $this->startSink();
        $fixture = $this->makeAllowListFixture();

        $ok = Mailer::sendMail(
            $this->configs($port),
            [['email' => 'to@example.com', 'name' => 'To']],
            'Subject',
            '<img src="' . $fixture['png'] . '">',
            useEmbeddedImages: true,
            embeddedImagesBaseDir: $fixture['base']
        );

        self::assertTrue($ok);

        $eml = $this->sinkCapture()['eml'];
        self::assertStringContainsString('<img src="cid:attach-0">', $eml);
        self::assertStringContainsString('Content-ID: <attach-0>', $eml);

        $this->tearDownAllowListFixture();
    }

    /** ...and a RELATIVE src is resolved against the base dir, not the process CWD. */
    public function testSendMailResolvesARelativeSrcAgainstTheBaseDir(): void
    {
        $port    = $this->startSink();
        $fixture = $this->makeAllowListFixture();

        $ok = Mailer::sendMail(
            $this->configs($port),
            [['email' => 'to@example.com', 'name' => 'To']],
            'Subject',
            '<img src="logo.png">',
            useEmbeddedImages: true,
            embeddedImagesBaseDir: $fixture['base']
        );

        self::assertTrue($ok);
        self::assertStringContainsString('<img src="cid:attach-0">', $this->sinkCapture()['eml']);

        $this->tearDownAllowListFixture();
    }

    /** ...and a relative traversal out of the base dir is refused just like an absolute one. */
    public function testSendMailRefusesARelativeTraversalOutOfTheBaseDir(): void
    {
        $port    = $this->startSink();
        $fixture = $this->makeAllowListFixture();

        $tag = '<img src="../off-limits.txt">';
        $ok  = Mailer::sendMail(
            $this->configs($port),
            [['email' => 'to@example.com', 'name' => 'To']],
            'Subject',
            '<p>x</p>' . $tag,
            useEmbeddedImages: true,
            embeddedImagesBaseDir: $fixture['base']
        );

        self::assertTrue($ok);

        $eml = $this->sinkCapture()['eml'];
        $this->assertNotExfiltrated($eml);
        self::assertStringContainsString($tag, $eml);

        $this->tearDownAllowListFixture();
    }

    /**
     * Deny-by-default: asking to embed without naming an allow-listed directory is a refusal, not a
     * best-effort "embed whatever the body points at". A silent no-op would be worse — it would send
     * a message whose images are all broken and still report success.
     *
     * @return array<string, array{0: string|null}>
     */
    public static function unusableBaseDirProvider(): array
    {
        return [
            'null'             => [null],
            'empty string'     => [''],
            'blank string'     => ['   '],
            'no such dir'      => ['/no/such/directory/anywhere'],
        ];
    }

    #[DataProvider('unusableBaseDirProvider')]
    public function testSendMailReturnsFalseWhenEmbeddingIsRequestedWithoutAUsableBaseDir(?string $baseDir): void
    {
        [$ok, $error] = self::send(
            $this->configs(1),
            [['email' => 'to@example.com', 'name' => 'To']],
            'Subject',
            '<img src="logo.png">',
            ['useEmbeddedImages' => true, 'embeddedImagesBaseDir' => $baseDir]
        );

        self::assertFalse($ok);
        self::assertStringContainsString('$embeddedImagesBaseDir', (string) $error, 'refused by the guard, not by the network');
    }

    /** A FILE is not a directory: it cannot be an allow-list. */
    public function testSendMailReturnsFalseWhenTheBaseDirIsAFile(): void
    {
        $png = $this->makePng();

        [$ok, $error] = self::send(
            $this->configs(1),
            [['email' => 'to@example.com', 'name' => 'To']],
            'Subject',
            '<img src="dot.png">',
            ['useEmbeddedImages' => true, 'embeddedImagesBaseDir' => $png]
        );

        self::assertFalse($ok);
        self::assertStringContainsString('$embeddedImagesBaseDir', (string) $error);
    }

    /**
     * A network src ("\\host\share\…", "//host/share/…") is refused BEFORE realpath(): on Windows
     * realpath() opens an SMB session to that host — offering it this server's NTLM credentials —
     * before containment is checked. Honest caveat: this can only assert the refusal, not the
     * absence of the SMB round trip, which needs a network fixture this suite does not have.
     *
     * @return array<string, array{0: string}>
     */
    public static function networkSrcProvider(): array
    {
        return [
            'UNC backslashes'      => ['\\\\attacker.invalid\\share\\logo.png'],
            'UNC forward slashes'  => ['//attacker.invalid/share/logo.png'],
            'mixed separators'     => ['\\/attacker.invalid/share/logo.png'],
            'extended-length path' => ['\\\\?\\C:\\Windows\\win.ini'],
            'device namespace'     => ['\\\\.\\pipe\\x'],
        ];
    }

    #[DataProvider('networkSrcProvider')]
    public function testResolveEmbeddableImageRefusesANetworkSrcOutsideTheBaseDir(string $src): void
    {
        $resolve = new \ReflectionMethod(Mailer::class, 'resolveEmbeddableImage');

        self::assertNull($resolve->invoke(null, $src, (string) realpath($this->tmpDir)));
    }

    /** ...while a network BASE dir still embeds from inside itself. Needs the admin share. */
    public function testResolveEmbeddableImageAllowsANetworkSrcInsideANetworkBaseDir(): void
    {
        $png = $this->makePng();
        $local = (string) realpath($png);
        if (DIRECTORY_SEPARATOR !== '\\' || preg_match('#^([A-Za-z]):\\\\#', $local, $drive) !== 1) {
            self::markTestSkipped('Needs a Windows drive-letter path to build an admin-share UNC path.');
        }

        $uncBase = realpath('\\\\localhost\\' . $drive[1] . '$\\' . substr((string) realpath($this->tmpDir), 3));
        if ($uncBase === false) {
            self::markTestSkipped('The \\\\localhost\\' . $drive[1] . '$ admin share is not reachable here.');
        }

        $resolve = new \ReflectionMethod(Mailer::class, 'resolveEmbeddableImage');

        self::assertNotNull($resolve->invoke(null, $uncBase . '\\dot.png', $uncBase));
        self::assertNull($resolve->invoke(null, $uncBase . '\\..\\dot.png', $uncBase), 'no ../ in a network src');
    }

    /** $embeddedImagesBaseDir is inert when embedding is off — it must not become a new way to fail. */
    public function testSendMailIgnoresTheBaseDirWhenEmbeddingIsDisabled(): void
    {
        $port = $this->startSink();

        self::assertTrue(Mailer::sendMail(
            $this->configs($port),
            [['email' => 'to@example.com', 'name' => 'To']],
            'Subject',
            '<p>Body</p>',
            useEmbeddedImages: false,                          // OFF...
            embeddedImagesBaseDir: '/no/such/directory/at/all' // ...never looked at
        ));

        self::assertStringContainsString('<p>Body</p>', $this->sinkCapture()['eml']);
    }

    // ---------------------------------------------------------------- recipient / attachment keys

    /**
     * Regression pin for the 'nome' -> 'name' rename. Every documented English key must be the one
     * the code actually reads, across all five collections at once.
     */
    public function testSendMailReadsTheDocumentedNameKeyForEveryRecipientKind(): void
    {
        $port = $this->startSink();

        $ok = Mailer::sendMail(
            $this->configs($port),
            [['email' => 'to@example.com', 'name' => 'To Person']],
            'Subject',
            '<p>Body</p>',
            null,
            null,
            [],
            [],
            0,
            0,
            [['email' => 'cc@example.com', 'name' => 'Cc Person']],
            [['email' => 'bcc@example.com', 'name' => 'Bcc Person']],
            [['email' => 'reply@example.com', 'name' => 'Reply Person']]
        );

        self::assertTrue($ok);

        $capture = $this->sinkCapture();
        $eml     = $capture['eml'];
        self::assertStringContainsString('From: From Name <from@example.com>', $eml);
        self::assertStringContainsString('To: To Person <to@example.com>', $eml);
        self::assertStringContainsString('Cc: Cc Person <cc@example.com>', $eml);
        self::assertStringContainsString('Reply-To: Reply Person <reply@example.com>', $eml);
        // Bcc is never a header, but it must still be an envelope recipient.
        self::assertStringNotContainsString('Bcc Person', $eml);
        self::assertStringContainsString('RCPT TO:<bcc@example.com>', $capture['session']);
    }

    /** 'name' is documented as OPTIONAL everywhere; omitting it must not warn and must not fail. */
    public function testSendMailAcceptsRecipientsWithNoNameKey(): void
    {
        $port = $this->startSink();

        $ok = Mailer::sendMail(
            $this->configs($port),
            [['email' => 'to@example.com']],
            'Subject',
            '<p>Body</p>',
            null,
            null,
            [],
            [],
            0,
            0,
            [['email' => 'cc@example.com']],
            [['email' => 'bcc@example.com']],
            [['email' => 'reply@example.com']]
        );

        self::assertTrue($ok);
        self::assertStringContainsString('To: to@example.com', $this->sinkCapture()['eml']);
    }

    /** $files uses the documented ['file' => path, 'name' => filename] shape. */
    public function testSendMailAttachesAFileUsingTheDocumentedKeys(): void
    {
        $port = $this->startSink();
        $path = $this->tmpDir . DIRECTORY_SEPARATOR . 'source.txt';
        file_put_contents($path, 'attached file contents');

        $ok = Mailer::sendMail(
            $this->configs($port),
            [['email' => 'to@example.com', 'name' => 'To']],
            'Subject',
            '<p>Body</p>',
            null,
            null,
            [['file' => $path, 'name' => 'renamed.txt']]
        );

        self::assertTrue($ok);

        $eml = $this->sinkCapture()['eml'];
        self::assertStringContainsString('renamed.txt', $eml);
        self::assertStringContainsString(base64_encode('attached file contents'), $eml);
    }

    /** $stringFiles uses the documented ['string' => contents, 'name' => filename] shape. */
    public function testSendMailAttachesAStringUsingTheDocumentedKeys(): void
    {
        $port = $this->startSink();

        $ok = Mailer::sendMail(
            $this->configs($port),
            [['email' => 'to@example.com', 'name' => 'To']],
            'Subject',
            '<p>Body</p>',
            null,
            null,
            [],
            [['string' => 'id,name' . "\n" . '1,ana', 'name' => 'report.csv']]
        );

        self::assertTrue($ok);

        $eml = $this->sinkCapture()['eml'];
        self::assertStringContainsString('report.csv', $eml);
        self::assertStringContainsString(base64_encode('id,name' . "\n" . '1,ana'), $eml);
    }

    // ---------------------------------------------------------------- misc documented options

    public function testSendMailAppliesPriorityAndCustomHeadersAndReadConfirmation(): void
    {
        $port = $this->startSink();

        $ok = Mailer::sendMail(
            $this->configs($port),
            [['email' => 'to@example.com', 'name' => 'To']],
            'Subject',
            '<p>Body</p>',
            null,
            null,
            [],
            [],
            1, // high priority
            0,
            [],
            [],
            [],
            ['X-Campaign' => 'july'],
            null,
            true // $confirm
        );

        self::assertTrue($ok);

        $eml = $this->sinkCapture()['eml'];
        self::assertStringContainsString('X-Priority: 1', $eml);
        self::assertStringContainsString('X-Campaign: july', $eml);
        self::assertStringContainsString('Disposition-Notification-To: <from@example.com>', $eml);
    }

    /**
     * The charset asked for is the charset sent — proven with a NON-default value, because asserting
     * the default 'UTF-8' arrives passes just as happily when $charset is dropped on the floor.
     *
     * It is passed POSITIONALLY on purpose. $charset is the 18th parameter, and this pins it there:
     * when $embeddedImagesBaseDir was inserted mid-signature next to the $useEmbeddedImages it reads
     * nicely beside, it pushed $charset/$useAuth/$isSMTP/$debugMode one slot right, and every
     * positional caller silently handed its charset to a parameter that ignored it. Named arguments
     * elsewhere in this file cannot catch that; only a positional call can.
     */
    public function testSendMailAppliesTheRequestedCharsetGivenPositionally(): void
    {
        $port = $this->startSink();

        self::assertTrue(Mailer::sendMail(
            $this->configs($port),
            [['email' => 'to@example.com', 'name' => 'To']],
            'Subject',
            '<p>acentuação</p>',
            null,
            null,
            [],
            [],
            0,
            0,
            [],
            [],
            [],
            [],
            null,
            false,
            false,
            'ISO-8859-1' // the 18th argument, and it must land on $charset
        ));

        self::assertStringContainsString('charset=iso-8859-1', strtolower($this->sinkCapture()['eml']));
    }

    /**
     * The parameter ORDER is part of the contract for every positional caller, so it is pinned
     * whole. $embeddedImagesBaseDir belongs at the END: a new parameter is APPENDED, never slotted
     * in beside the one it relates to, however much better that reads.
     */
    public function testSendMailParameterOrderIsTheDocumentedOne(): void
    {
        $names = array_map(
            static fn (\ReflectionParameter $p): string => $p->getName(),
            (new \ReflectionMethod(Mailer::class, 'sendMail'))->getParameters()
        );

        self::assertSame([
            'configs', 'sendTo', 'subject', 'body',
            'useConfig', 'lang', 'files', 'stringFiles', 'priority', 'wrap',
            'cc', 'cco', 'reply', 'headers', 'template', 'confirm', 'useEmbeddedImages',
            'charset', 'useAuth', 'isSMTP', 'debugMode',
            'embeddedImagesBaseDir', 'error', 'altBody',
        ], $names);

        $error = (new \ReflectionMethod(Mailer::class, 'sendMail'))->getParameters()[22];
        self::assertTrue($error->isPassedByReference(), '$error is an OUT parameter');
        self::assertTrue($error->isOptional());

        $altBody = (new \ReflectionMethod(Mailer::class, 'sendMail'))->getParameters()[23];
        self::assertFalse($altBody->isPassedByReference());
        self::assertTrue($altBody->isOptional());
    }

    // ---------------------------------------------------------------- injection & leakage

    /**
     * Pins the fix: PHPMailer writes $charset into every MIME part header UNESCAPED (getBoundary()),
     * so a CR/LF in it injected headers — and body text — into the message parts.
     *
     * @return array<string, array{0: string}>
     */
    public static function invalidCharsetProvider(): array
    {
        return [
            'CRLF header injection' => ["UTF-8\r\nX-Evil-Part: 1\r\n\r\nINJECTED-BODY"],
            'bare LF'               => ["UTF-8\nX-Evil: 1"],
            // The ONE input that tells \z from $: a trailing newline alone. With $ the guard
            // accepted it and PHPMailer wrote "charset=UTF-8\n" into every MIME part header.
            'trailing LF only'      => ["UTF-8\n"],
            'trailing CR only'      => ["UTF-8\r"],
            'parameter smuggling'   => ['UTF-8; format=flowed'],
            'quoted'                => ['"UTF-8"'],
            'empty'                 => [''],
        ];
    }

    #[DataProvider('invalidCharsetProvider')]
    public function testSendMailRefusesACharsetThatIsNotACharsetName(string $charset): void
    {
        $port = $this->startSink(1.0);

        [$ok, $error] = self::send(
            $this->configs($port),
            [['email' => 'to@example.com']],
            'Subject',
            '<p>ação</p>', // 8-bit, so PHPMailer really would label the parts with $charset
            ['charset' => $charset]
        );

        self::assertFalse($ok);
        self::assertSame('$charset must be a charset name such as UTF-8.', $error);
        self::assertStringNotContainsString('INJECTED-BODY', $this->sinkCapture()['eml']);
    }

    /**
     * Pins the fix: PHPMailer's Debugoutput defaults to 'echo', so $debugMode printed the SMTP
     * transcript to STDOUT — straight into the HTTP response of a web request. It now goes to
     * error_log(), and the AUTH exchange stays masked. beStrictAboutOutputDuringTests (phpunit.xml)
     * is what catches any stdout here.
     */
    public function testSendMailDebugModeLogsTheTranscriptInsteadOfPrintingIt(): void
    {
        $log = $this->tmpDir . DIRECTORY_SEPARATOR . 'debug.log';
        $previous = ini_set('error_log', $log);

        try {
            $port = $this->startSink();
            [$ok, $error] = self::send(
                $this->configs($port),
                [['email' => 'to@example.com']],
                'Subject',
                '<p>Body</p>',
                ['debugMode' => true]
            );
        } finally {
            ini_set('error_log', $previous === false ? '' : $previous);
        }

        self::assertTrue($ok, (string) $error);
        $this->expectOutputString('');

        $transcript = (string) @file_get_contents($log);
        self::assertStringContainsString('CLIENT -> SERVER', $transcript);
        self::assertStringContainsString('[credentials hidden]', $transcript);
        self::assertStringNotContainsString(base64_encode('secret'), $transcript);
        self::assertStringNotContainsString(base64_encode('smtp-user'), $transcript);
    }

    /**
     * A custom header carrying CR/LF is FALSE with a reason — never an exception. URL's header
     * builder refuses such a header by THROWING, outside the PHPMailer-only catch.
     *
     * @return array<string, array{0: array<int|string, string>}>
     */
    public static function injectedHeaderProvider(): array
    {
        return [
            'named, CRLF in value' => [['X-Tag' => "a\r\nBcc: victim@example.com"]],
            'verbatim, CRLF'       => [["X-Tag: a\r\nBcc: victim@example.com"]],
            'bad header name'      => [['X Tag' => 'a']],
        ];
    }

    #[DataProvider('injectedHeaderProvider')]
    public function testSendMailReturnsFalseForAnInjectedCustomHeader(array $headers): void
    {
        [$ok, $error] = self::send($this->configs(1), [['email' => 'to@example.com']], 'Subject', '<p>Body</p>', ['headers' => $headers]);

        self::assertFalse($ok);
        self::assertStringStartsWith('Invalid custom header', (string) $error);
    }

    /**
     * CR/LF in a display name, the subject, or an attachment name cannot inject a header:
     * PHPMailer strips them. Pinned so a PHPMailer upgrade that stopped doing so is noticed.
     */
    public function testSendMailNamesAndSubjectCannotInjectHeaders(): void
    {
        $port = $this->startSink();
        $attachment = $this->tmpDir . DIRECTORY_SEPARATOR . 'a.txt';
        file_put_contents($attachment, 'ATTACHED');

        [$ok, $error] = self::send(
            $this->configs($port),
            [['email' => 'to@example.com', 'name' => "To\r\nBcc: evil1@example.com"]],
            "Subject\r\nBcc: evil2@example.com",
            '<p>Body</p>',
            [
                'files'       => [['file' => $attachment, 'name' => "ev\"il\r\nX-Evil: 1.txt"]],
                'stringFiles' => [['string' => 'x', 'name' => 'relatório ção.csv']],
            ]
        );

        self::assertTrue($ok, (string) $error);

        $capture = $this->sinkCapture();
        self::assertDoesNotMatchRegularExpression('/^(Bcc|X-Evil):/mi', $capture['eml']);
        self::assertStringNotContainsString('evil', strtolower($capture['session']), 'no injected envelope recipient');
        self::assertStringContainsString('filename="ev\"ilX-Evil: 1.txt"', $capture['eml']);
        self::assertStringContainsString('=?UTF-8?Q?relat=C3=B3rio_=C3=A7=C3=A3o.csv?=', $capture['eml']);
    }

    /** An address carrying CR/LF is refused outright rather than having its break stripped. */
    public function testSendMailRefusesAnAddressContainingALineBreak(): void
    {
        [$ok, $error] = self::send($this->configs(1), [['email' => "to@example.com\r\nBcc: e@example.com"]], 'Subject', '<p>Body</p>');

        self::assertFalse($ok);
        self::assertStringContainsStringIgnoringCase('address', (string) $error);
    }

    /**
     * An address with CR/LF or whitespace at its ENDS used to pass: PHPMailer trim()s before it
     * validates, so the message went out (to the trimmed address) while the documentation — and
     * Validator::validateMail() — said such addresses are refused. Every recipient list, and the
     * sender, go through validateMail() now.
     */
    #[DataProvider('untrimmedAddressProvider')]
    public function testSendMailRefusesAnAddressWithWhitespaceOrALineBreakAtItsEnds(string $address): void
    {
        [$ok, $error] = self::send($this->configs(1), [['email' => $address]], 'Subject', '<p>Body</p>');

        self::assertFalse($ok);
        self::assertSame("\$sendTo[0]['email'] is not a valid e-mail address.", $error);

        [$ok, $error] = self::send($this->configs(1), [['email' => 'to@example.com']], 'Subject', '<p>Body</p>', ['cc' => [['email' => $address]]]);

        self::assertFalse($ok);
        self::assertSame("\$cc[0]['email'] is not a valid e-mail address.", $error);
    }

    public static function untrimmedAddressProvider(): array
    {
        return [
            'trailing CRLF'  => ["to@example.com\r\n"],
            'trailing LF'    => ["to@example.com\n"],
            'leading space'  => [' to@example.com'],
            'trailing tab'   => ["to@example.com\t"],
            'not an address' => ['nope'],
        ];
    }

    public function testSendMailRefusesAnInvalidSenderAddress(): void
    {
        $configs = $this->configs(1);
        $configs['email'] = "from@example.com\r\n";

        [$ok, $error] = self::send($configs, [['email' => 'to@example.com']], 'Subject', '<p>Body</p>');

        self::assertFalse($ok);
        self::assertSame("\$configs['email'] is not a valid e-mail address.", $error);
    }

    /**
     * The SMTP password travels in $configs['pass']. maskSecret() keeps it out of $error, but an
     * exception that ESCAPES sendMail (a strict error handler turning a warning into one) carried
     * the whole $configs array in its trace: both parameters are #[\SensitiveParameter] now.
     */
    public function testTheConfigsArrayAndTheMaskedSecretAreSensitiveParameters(): void
    {
        $configs = (new \ReflectionMethod(Mailer::class, 'sendMail'))->getParameters()[0];
        self::assertSame('configs', $configs->getName());
        self::assertNotEmpty($configs->getAttributes(\SensitiveParameter::class));

        $secret = (new \ReflectionMethod(Mailer::class, 'maskSecret'))->getParameters()[1];
        self::assertSame('secret', $secret->getName());
        self::assertNotEmpty($secret->getAttributes(\SensitiveParameter::class));
    }

    /** A missing attachment fails the WHOLE send, and $error says so. */
    public function testSendMailReturnsFalseForAMissingAttachment(): void
    {
        [$ok, $error] = self::send(
            $this->configs(1),
            [['email' => 'to@example.com']],
            'Subject',
            '<p>Body</p>',
            ['files' => [['file' => $this->tmpDir . DIRECTORY_SEPARATOR . 'missing.pdf']]]
        );

        self::assertFalse($ok);
        self::assertStringContainsStringIgnoringCase('file', (string) $error);
    }

    /** PHPMailer's own failure reaches $error — and never the password. */
    public function testSendMailReportsTheSmtpFailureWithoutTheCredentials(): void
    {
        $deadPort = 1;
        [$ok, $error] = self::send($this->configs($deadPort), [['email' => 'to@example.com']], 'Subject', '<p>Body</p>');

        self::assertFalse($ok);
        self::assertStringContainsString('SMTP', (string) $error);
        self::assertStringNotContainsString('secret', (string) $error);
    }

    // ---------------------------------------------------------------- validateMail

    /**
     * @return array<string, array{0: string}>
     */
    public static function validEmailProvider(): array
    {
        return [
            'simple'            => ['a@b.com'],
            'dotted local part' => ['first.last@sub.domain.co.uk'],
            'plus tag'          => ['user+tag@example.com'],
            'ip literal'        => ['user@[192.168.0.1]'],
            'mixed case'        => ['UPPER@Example.COM'],
            'short tld'         => ['a@b.c'],
        ];
    }

    #[DataProvider('validEmailProvider')]
    public function testValidateMailAcceptsValidAddresses(string $email): void
    {
        self::assertTrue(Mailer::validateMail($email));
    }

    /**
     * @return array<string, array{0: string}>
     */
    public static function invalidEmailProvider(): array
    {
        return [
            'empty string'     => [''],
            'no at sign'       => ['no-at'],
            'no domain'        => ['a@'],
            'no local part'    => ['@b.com'],
            'space in local'   => ['a b@c.com'],
            'no dot in domain' => ['x@b'],
            'leading hyphen'   => ['a@-b.com'],
            'double dot'       => ['a@b..com'],
            // Pin that the rule is Validator's: these used to validate here, and PHPMailer refused
            // them at send time. The full list is in ValidatorTest.
            'label ends in -'  => ['ana@example-.test'],
            'underscore'       => ['ana@foo_bar.com'],
            'bare IPv4'        => ['ana@192.168.0.1'],
            'local part of 65' => [str_repeat('a', 65) . '@example.com'],
            // Pins the fix: without the D modifier `$` also matched before a final "\n", so these
            // validated — a header-injection vector for any caller gating a header on this check.
            'trailing LF'      => ["victim@example.com\n"],
            'trailing CRLF'    => ["victim@example.com\r\n"],
            'LF then header'   => ["victim@example.com\nBcc: x@example.com"],
            'leading LF'       => ["\nvictim@example.com"],
        ];
    }

    #[DataProvider('invalidEmailProvider')]
    public function testValidateMailRejectsInvalidAddresses(string $email): void
    {
        self::assertFalse(Mailer::validateMail($email));
    }

    /** The signature is ?string, and the docblock says null is simply invalid — not a crash. */
    public function testValidateMailReturnsFalseForNull(): void
    {
        self::assertFalse(Mailer::validateMail(null));
    }

    // ---------------------------------------------------------------- getImageSrc

    public function testGetImageSrcReturnsTheSrcAttribute(): void
    {
        self::assertSame('/tmp/a.png', Mailer::getImageSrc('<img src="/tmp/a.png">'));
    }

    public function testGetImageSrcHandlesSingleQuotesAndSelfClosingTags(): void
    {
        self::assertSame('b.png', Mailer::getImageSrc("<img src='b.png'/>"));
    }

    public function testGetImageSrcIsCaseInsensitive(): void
    {
        self::assertSame('C:/x/y.png', Mailer::getImageSrc('<IMG SRC="C:/x/y.png">'));
    }

    public function testGetImageSrcReturnsFirstSrcWhenSeveralImagesArePresent(): void
    {
        self::assertSame('a.png', Mailer::getImageSrc('<img src="a.png"><img src="b.png">'));
    }

    public function testGetImageSrcReturnsEmptyStringWhenTagHasNoSrc(): void
    {
        self::assertSame('', Mailer::getImageSrc('<img alt="nothing">'));
    }

    public function testGetImageSrcReturnsEmptyStringForMarkupWithoutAnImage(): void
    {
        self::assertSame('', Mailer::getImageSrc('<p>not an image</p>'));
    }

    /**
     * FINDING: the docblock promises a total string contract ("or an empty string if not found")
     * and declares no @throws, but DOMDocument::loadHTML() raises a ValueError on an empty string —
     * and `@` cannot suppress a ValueError, because it is an exception, not a diagnostic.
     *
     * @return array<string, array{0: string}>
     */
    public static function blankImgTagProvider(): array
    {
        return [
            'empty string'    => [''],
            'spaces'          => ['   '],
            'newline and tab' => ["\n\t"],
        ];
    }

    #[DataProvider('blankImgTagProvider')]
    public function testGetImageSrcReturnsEmptyStringForBlankInputInsteadOfThrowing(string $input): void
    {
        self::assertSame('', Mailer::getImageSrc($input));
    }

    public function testGetImageSrcDoesNotValidateOrSanitiseTheSrc(): void
    {
        // Documented explicitly: the src comes back raw, whatever it is.
        self::assertSame('javascript:alert(1)', Mailer::getImageSrc('<img src="javascript:alert(1)">'));
        self::assertSame('../../etc/passwd', Mailer::getImageSrc('<img src="../../etc/passwd">'));
    }

    /**
     * DOMDocument::loadHTML() assumes ISO-8859-1 when the markup declares no encoding, so every
     * non-ASCII src came back mojibake'd — "ação.png" as "aÃ§Ã£o.png" — and could never match the
     * file it names. UTF-8 is this library's charset everywhere else; it must be this parser's too.
     *
     * @return array<string, array{0: string}>
     */
    public static function nonAsciiSrcProvider(): array
    {
        return [
            'latin accents'   => ['logotipo-ação.png'],
            'cjk'             => ['日本語.png'],
            'diacritics+path' => ['café/naïve.png'],
            'cyrillic'        => ['логотип.png'],
            'emoji'           => ['logo-🚀.png'],
        ];
    }

    #[DataProvider('nonAsciiSrcProvider')]
    public function testGetImageSrcReturnsANonAsciiSrcUnmangled(string $src): void
    {
        self::assertSame($src, Mailer::getImageSrc('<img src="' . $src . '">'));
    }
}
