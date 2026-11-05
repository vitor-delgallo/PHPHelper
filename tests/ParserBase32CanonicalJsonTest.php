<?php

namespace VD\PHPHelper\Tests;

use InvalidArgumentException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use VD\PHPHelper\Parser;

/**
 * Parser::base32Encode() / base32Decode() (RFC 4648 section 6) and Parser::canonicalJson()
 * (RFC 8785, restricted to integers).
 */
final class ParserBase32CanonicalJsonTest extends TestCase
{
    // ---------------------------------------------------------------------------------------
    // base32
    // ---------------------------------------------------------------------------------------

    /** @return array<string, array{0: string, 1: string}> RFC 4648 section 10 */
    public static function rfc4648Vectors(): array
    {
        return [
            'empty'  => ['', ''],
            'f'      => ['f', 'MY======'],
            'fo'     => ['fo', 'MZXQ===='],
            'foo'    => ['foo', 'MZXW6==='],
            'foob'   => ['foob', 'MZXW6YQ='],
            'fooba'  => ['fooba', 'MZXW6YTB'],
            'foobar' => ['foobar', 'MZXW6YTBOI======'],
        ];
    }

    #[DataProvider('rfc4648Vectors')]
    public function testTheRfc4648VectorsEncodeAndDecode(string $bytes, string $padded): void
    {
        self::assertSame($padded, Parser::base32Encode($bytes, true));
        self::assertSame(rtrim($padded, '='), Parser::base32Encode($bytes), 'unpadded by default');
        self::assertSame($bytes, Parser::base32Decode($padded), 'padded');
        self::assertSame($bytes, Parser::base32Decode(rtrim($padded, '=')), 'unpadded');
        self::assertSame($bytes, Parser::base32Decode(strtolower($padded)), 'lowercase');
    }

    public function testEveryByteValueAndLengthRoundTrips(): void
    {
        $all = '';
        for ($i = 0; $i < 256; $i++) {
            $all .= chr($i);
        }
        for ($length = 0; $length <= 40; $length++) {
            $bytes = substr(str_repeat($all, 2), 7 * $length, $length);
            self::assertSame($bytes, Parser::base32Decode(Parser::base32Encode($bytes)), "length {$length}");
            self::assertSame($bytes, Parser::base32Decode(Parser::base32Encode($bytes, true)), "padded, length {$length}");
        }
        self::assertSame($all, Parser::base32Decode(Parser::base32Encode($all)));
        $random = random_bytes(1000);
        self::assertSame($random, Parser::base32Decode(Parser::base32Encode($random)));
        self::assertMatchesRegularExpression('/\A[A-Z2-7]+\z/', Parser::base32Encode($random));
    }

    /** @return array<string, array{0: string}> */
    public static function invalidBase32(): array
    {
        return [
            'digit 0'                  => ['MZXW6YT0'],
            'digit 1'                  => ['MZXW6YT1'],
            'digit 8'                  => ['MZXW68TB'],
            'space'                    => ['MZXW 6YTB'],
            'hyphen'                   => ['MZXW-6YTB'],
            'trailing newline'         => ["MZXW6YTB\n"],
            'non-ASCII'                => ["MZXW6YT\u{00C9}"],
            'length 1'                 => ['M'],
            'length 3'                 => ['MZX'],
            'length 6'                 => ['MZXW6Y'],
            'length 9'                 => ['MZXW6YTBO'],
            'non-zero trailing bits'   => ['MZ'],          // 'f' is MY: Z sets bits past the byte
            'non-zero bits, 4 chars'   => ['MZXR'],        // 'fo' is MZXQ
            'non-zero bits, 7 chars'   => ['MZXW6YR'],     // 'foob' is MZXW6YQ
            'padding too short'        => ['MY====='],
            'padding too long'         => ['MY======='],
            'padding on a full group'  => ['MZXW6YTB========'],
            'only padding'             => ['========'],
            'padding in the middle'    => ['MY======MZXW6YTB'],
            'padding after 6 chars'    => ['MZXW6Y=='],    // 6 data chars encode no whole byte count
            'padding then data'        => ['MZXQ==A='],
            'wrong pad for length 2'   => ['MY===='],
        ];
    }

    #[DataProvider('invalidBase32')]
    public function testInvalidBase32Throws(string $text): void
    {
        $this->expectException(InvalidArgumentException::class);
        Parser::base32Decode($text);
    }

    public function testTheErrorMessageDoesNotRepeatTheInput(): void
    {
        $secret = 'SECRETSECRETSECRET1';
        try {
            Parser::base32Decode($secret);
            self::fail('expected an exception');
        } catch (InvalidArgumentException $e) {
            self::assertStringNotContainsString('SECRET', $e->getMessage());
        }
    }

    // ---------------------------------------------------------------------------------------
    // canonicalJson
    // ---------------------------------------------------------------------------------------

    /** @return array<string, array{0: mixed, 1: string}> */
    public static function canonicalCases(): array
    {
        $object = new \stdClass();
        $object->b = 2;
        $object->a = 1;

        return [
            'null'                 => [null, 'null'],
            'true'                 => [true, 'true'],
            'false'                => [false, 'false'],
            'zero'                 => [0, '0'],
            'negative'             => [-42, '-42'],
            'max safe'             => [9007199254740991, '9007199254740991'],
            'min safe'             => [-9007199254740991, '-9007199254740991'],
            'empty string'         => ['', '""'],
            'empty array'          => [[], '[]'],
            'empty object'         => [new \stdClass(), '{}'],
            'list'                 => [[3, 'a', null], '[3,"a",null]'],
            'sorted keys'          => [['b' => 1, 'a' => 2, 'c' => ['z' => 1, 'y' => 2]], '{"a":2,"b":1,"c":{"y":2,"z":1}}'],
            'int keys as strings'  => [[1 => 'a', 0 => 'b', 10 => 'c'], '{"0":"b","1":"a","10":"c"}'],
            'gapped list'          => [[0 => 'a', 2 => 'b'], '{"0":"a","2":"b"}'],
            'stdClass'             => [$object, '{"a":1,"b":2}'],
            'nested'               => [['x' => [[], new \stdClass(), [[]]]], '{"x":[[],{},[[]]]}'],
            'slash literal'        => ['a/b', '"a/b"'],
            'quote and backslash'  => ["a\"b\\c", '"a\\"b\\\\c"'],
            'short escapes'        => ["\x08\t\n\x0C\r", '"\\b\\t\\n\\f\\r"'],
            'other controls'       => ["\x00\x01\x1F", '"\\u0000\\u0001\\u001f"'],
            'DEL literal'          => ["\x7F", "\"\x7F\""],
            'U+2028/2029 literal'  => ["\u{2028}\u{2029}", "\"\u{2028}\u{2029}\""],
            'non-ASCII literal'    => ['Ação €😀', '"Ação €😀"'],
        ];
    }

    #[DataProvider('canonicalCases')]
    public function testCanonicalJsonSerializesAsRfc8785(mixed $value, string $expected): void
    {
        self::assertSame($expected, Parser::canonicalJson($value));
    }

    /**
     * RFC 8785 section 3.2.3 sorts names by UTF-16 code units. U+1F600 (😀) is the surrogate pair
     * D83D DE00, which sorts BEFORE U+E000 and U+FFFD — a byte or code point sort puts it after.
     */
    public function testKeysAreSortedByUtf16CodeUnitsNotByBytes(): void
    {
        $data = ["\u{FFFD}" => 3, "\u{E000}" => 2, "\u{1F600}" => 1, 'z' => 0, "\u{00E9}" => 4];

        self::assertSame("{\"z\":0,\"\u{00E9}\":4,\"\u{1F600}\":1,\"\u{E000}\":2,\"\u{FFFD}\":3}", Parser::canonicalJson($data));
    }

    /** The sorting example of RFC 8785 section 3.2.3 (its float-free members). */
    public function testTheRfc8785SortingExample(): void
    {
        $data = [
            "\u{20AC}" => 'Euro Sign',
            "\r" => 'Carriage Return',
            "\u{FB33}" => 'Hebrew Letter Dalet With Dagesh',
            '1' => 'One',
            "\u{1F600}" => 'Emoji: Grinning Face',
            "\u{0080}" => 'Control',
            "\u{00F6}" => 'Latin Small Letter O With Diaeresis',
        ];

        // '\r' in single quotes is the two characters backslash + r: the escape canonicalJson() writes.
        self::assertSame(
            '{"\r":"Carriage Return","1":"One","' . "\u{0080}" . '":"Control","' . "\u{00F6}" . '":"Latin Small Letter O With Diaeresis",'
            . '"' . "\u{20AC}" . '":"Euro Sign","' . "\u{1F600}" . '":"Emoji: Grinning Face","' . "\u{FB33}" . '":"Hebrew Letter Dalet With Dagesh"}',
            Parser::canonicalJson($data)
        );
    }

    /** What PHP's json_decode reads back is the same data. */
    public function testTheOutputIsJsonThatDecodesToTheSameData(): void
    {
        $data = ['name' => "Zoë \"Z\" <z@example.com>\n", 'tags' => ['a', 'b'], 'n' => -7, 'ok' => false, 'none' => null];

        self::assertSame(
            ['n' => -7, 'name' => "Zoë \"Z\" <z@example.com>\n", 'none' => null, 'ok' => false, 'tags' => ['a', 'b']],
            json_decode(Parser::canonicalJson($data), true, 512, JSON_THROW_ON_ERROR)
        );
    }

    /** @return array<string, array{0: mixed}> */
    public static function refusedValues(): array
    {
        return [
            'float'                 => [1.5],
            'integral float'        => [1.0],
            'float in a list'       => [[1, 2.0]],
            'NAN'                   => [NAN],
            'INF'                   => [INF],
            'int above 2^53-1'      => [9007199254740992],
            'int below -(2^53-1)'   => [-9007199254740992],
            'PHP_INT_MAX'           => [PHP_INT_MAX],
            'invalid UTF-8'         => ["\xC3\x28"],
            'overlong UTF-8'        => ["\xC0\xAF"],
            'UTF-8 surrogate'       => ["\xED\xA0\x80"],
            'invalid UTF-8 key'     => [["\xFF" => 1]],
            'DateTime'              => [new \DateTimeImmutable('2020-01-01')],
            'JsonSerializable'      => [new class implements \JsonSerializable {
                public function jsonSerialize(): mixed { return 1; }
            }],
            'stdClass subclass'     => [new class extends \stdClass {}],
            'closure'               => [static fn () => 1],
            'object with state'     => [new \ArrayObject(['a' => 1])],
        ];
    }

    #[DataProvider('refusedValues')]
    public function testWhatHasNoCanonicalFormThrows(mixed $value): void
    {
        $this->expectException(InvalidArgumentException::class);
        Parser::canonicalJson($value);
    }

    public function testAResourceThrows(): void
    {
        $handle = fopen('php://memory', 'r');
        try {
            $this->expectException(InvalidArgumentException::class);
            Parser::canonicalJson(['file' => $handle]);
        } finally {
            fclose($handle);
        }
    }

    /** A reference cycle used to be unbounded recursion; it now stops at the depth limit. */
    public function testAReferenceCycleThrowsInsteadOfExhaustingTheStack(): void
    {
        $cycle = ['a' => 1];
        $cycle['self'] = &$cycle;
        $object = new \stdClass();
        $object->self = $object;

        try {
            Parser::canonicalJson($cycle);
            self::fail('expected an exception for the array cycle');
        } catch (InvalidArgumentException $e) {
            self::assertStringContainsString('512', $e->getMessage());
        }

        $this->expectException(InvalidArgumentException::class);
        Parser::canonicalJson($object);
    }

    public function testTheDepthLimitIsFiveHundredTwelveLevels(): void
    {
        $data = 1;
        for ($i = 0; $i < 512; $i++) {
            $data = [$data];
        }
        self::assertSame(str_repeat('[', 512) . '1' . str_repeat(']', 512), Parser::canonicalJson($data));

        $this->expectException(InvalidArgumentException::class);
        Parser::canonicalJson([$data]);
    }

    /**
     * What the docblock says about reading the deepest output back (review finding F02, where
     * Security::verifyToken() decoded with 512 and refused what signToken() had issued).
     */
    public function testTheDeepestOutputNeedsAJsonDecodeDepthOf513(): void
    {
        $data = 1;
        for ($i = 0; $i < 512; $i++) {
            $data = [$data];
        }
        $json = Parser::canonicalJson($data);

        self::assertSame($data, json_decode($json, true, 513, JSON_THROW_ON_ERROR));
        $this->expectException(\JsonException::class);
        json_decode($json, true, 512, JSON_THROW_ON_ERROR);
    }

    public function testTheMessageNamesWhereTheRefusedValueIs(): void
    {
        try {
            Parser::canonicalJson(['order' => ['items' => [['price' => 9.99]]]]);
            self::fail('expected an exception');
        } catch (InvalidArgumentException $e) {
            self::assertStringContainsString('$.order.items[0].price', $e->getMessage());
        }
    }
}
