<?php

namespace VD\PHPHelper\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\DataProviderExternal;
use PHPUnit\Framework\TestCase;
use VD\PHPHelper\Security;

/**
 * Security::cleanRichText(): what a rich text editor writes survives, everything else leaves.
 */
final class SecurityRichTextTest extends TestCase
{
    /** The class the editor of these samples puts on a task list. */
    private const TASK_LIST = ['classes' => ['ul' => ['task-list']]];

    /**
     * element => attributes the output may carry. A hand-kept MIRROR of the constant, not a read
     * of it: widening what the library lets through must mean editing this list too.
     */
    private const MAY_BE_WRITTEN = [
        'a' => ['href', 'rel'], 'b' => [], 'blockquote' => [], 'br' => [], 'caption' => [], 'code' => [],
        'del' => [], 'div' => ['align'], 'em' => [], 'font' => ['color'], 'h1' => ['align'], 'h2' => ['align'],
        'h3' => ['align'], 'h4' => ['align'], 'h5' => ['align'], 'h6' => ['align'], 'hr' => [], 'i' => [],
        'input' => ['type', 'disabled', 'checked'], 'ins' => [], 'li' => [], 'mark' => [], 'ol' => [],
        'p' => ['align'], 'pre' => [], 's' => [], 'span' => [], 'strike' => [], 'strong' => [], 'sub' => [],
        'sup' => [], 'table' => [], 'tbody' => [], 'td' => ['align', 'colspan', 'rowspan'], 'tfoot' => [],
        'th' => ['align', 'colspan', 'rowspan'], 'thead' => [], 'tr' => [], 'u' => [], 'ul' => ['class'],
    ];

    // --------------------------------------------------------------------------------- the editor

    /**
     * The samples are the innerHTML Chromium 156 wrote for each command of a contentEditable
     * editor (document.execCommand, insertHTML), not markup written by hand.
     */
    #[DataProvider('editorFormatProvider')]
    public function testEveryFormatOfTheEditorSurvivesUnchanged(string $html): void
    {
        $this->assertSame($html, Security::cleanRichText($html, self::TASK_LIST));
    }

    public static function editorFormatProvider(): array
    {
        $indent = '<blockquote style="margin: 0 0 0 40px; border: none; padding: 0px;">';

        return array_map(static fn (string $html): array => [$html], [
            'plain text' => 'um dois três "quatro" l\'água — 5 &lt; 6 &amp;&amp; 7 &gt; 6',
            'paragraph' => '<p>um dois tres</p>',
            'typed lines' => 'ola<div>mundo</div>',
            'line break' => 'ola<br>mundo',
            'headings' => '<h1>um</h1><h2>dois</h2><h3>três</h3>',
            'bold' => '<p>um <b>dois</b> tres</p>',
            'bold off inside a heading' => '<h3>um <span style="font-weight: normal;">dois</span> tres</h3>',
            'italic' => '<p>um <i>dois</i> tres</p>',
            'underline' => '<p>um <u>dois</u> tres</p>',
            'strike' => '<p>um <strike>dois</strike> tres</p>',
            'inline code' => '<p>um&nbsp;<code>dois</code>&nbsp;tres</p>',
            'highlight' => '<p>um&nbsp;<mark>dois</mark>&nbsp;tres</p>',
            'text color' => '<p>um <font color="#008040"><b>dois</b></font> tres</p>',
            'text color by style' => '<p>um <span style="color: rgb(193, 0, 21);">dois</span></p>',
            'background color' => '<p>um<span style="background-color: rgb(243, 245, 244); color: rgb(86, 93, 89);">cit</span></p>',
            'subscript and superscript' => '<p>H<sub>2</sub>O m<sup>2</sup></p>',
            'bulleted list' => '<ul><li>a</li><li>b</li></ul>',
            'numbered list' => '<ol><li>a</li><li>b</li></ol>',
            'nested list, as the browser indents it' => '<ul><li>a</li><ul><li>b</li></ul></ul>',
            'indent' => $indent . '<p>um dois tres</p></blockquote>',
            'indent twice' => $indent . $indent . '<p>um</p></blockquote></blockquote>',
            'quote' => '<blockquote>um dois tres</blockquote>',
            'code block' => "<pre>linha 1\n  linha 2</pre>",
            'align left' => '<p style="text-align: left;">um</p>',
            'align center' => '<h2 style="text-align: center;">um</h2>',
            'align right in a list' => '<ol><li style="text-align: right;">um</li></ol>',
            'align in a cell' => '<table><tbody><tr><td style="text-align: center;">um</td></tr></tbody></table>',
            'table' => '<table><tbody><tr><th>a</th><th>b</th></tr><tr><td><br></td><td>1</td></tr></tbody></table><p><br></p>',
            'horizontal line' => '<p>um</p><hr><p>dois</p>',
        ]);
    }

    /** What changes on purpose. */
    #[DataProvider('rewrittenFormatProvider')]
    public function testFormatsRewrittenOnPurpose(string $html, string $expected): void
    {
        $this->assertSame($expected, Security::cleanRichText($html, self::TASK_LIST));
        $this->assertSame($expected, Security::cleanRichText($expected, self::TASK_LIST));
    }

    public static function rewrittenFormatProvider(): array
    {
        $rel = ' rel="noopener noreferrer"';

        return [
            'task list: the boxes become inert, the marks stay' => [
                '<ul class="task-list"><li><input type="checkbox" contenteditable="false" checked=""> um</li>'
                . '<li><input type="checkbox" contenteditable="false"> dois</li></ul>',
                '<ul class="task-list"><li><input type="checkbox" disabled="" checked=""> um</li>'
                . '<li><input type="checkbox" disabled=""> dois</li></ul>',
            ],
            'a list made inside a paragraph is read as the browser reads it' => [
                '<p><ul><li>um</li></ul></p>', '<p></p><ul><li>um</li></ul>',
            ],
            'the id Chromium puts on a line' => ['<hr id="null">', '<hr>'],
            'font and size carried by a merge' => [
                '<h2>tit<span style="font-size: 14.5px; font-family: &quot;Geist Mono&quot;, monospace; color: red;">x</span></h2>',
                '<h2>tit<span style="color: red;">x</span></h2>',
            ],
            'http link' => ['<a href="http://a.example/?b=1&amp;c=2">x</a>', "<a href=\"http://a.example/?b=1&amp;c=2\"$rel>x</a>"],
            'mail link' => ['<a href="mailto:a@b.example">x</a>', "<a href=\"mailto:a@b.example\"$rel>x</a>"],
            'phone link' => ['<a href="tel:+551133334444">x</a>', "<a href=\"tel:+551133334444\"$rel>x</a>"],
            'an at sign after the host, a port and an IPv6 host' => [
                '<a href="https://a.example/@b?c=d@e">x</a><a href="http://a.example:8080">y</a><a href="http://[2001:db8::1]/#z">z</a>',
                "<a href=\"https://a.example/@b?c=d@e\"$rel>x</a><a href=\"http://a.example:8080\"$rel>y</a><a href=\"http://[2001:db8::1]/#z\"$rel>z</a>",
            ],
            'the rel and target it came with leave' => [
                '<a target="_blank" rel="opener" href="HTTPS://a.example">x</a>', "<a href=\"HTTPS://a.example\"$rel>x</a>",
            ],
            'merged cells keep a sane span only' => [
                '<table><tbody><tr><td colspan="2" rowspan="99999">x</td></tr></tbody></table>',
                '<table><tbody><tr><td colspan="2">x</td></tr></tbody></table>',
            ],
            'pasted indent' => ['<p class="MsoNormal" style="margin-left:36.0pt;mso-x:1">x</p>', '<p style="margin-left: 36.0pt;">x</p>'],
            'a quote and spaces in an address' => [
                '<a href=" https://a.example/?q=&quot;x&quot; ">x</a>', "<a href=\"https://a.example/?q=&quot;x&quot;\"$rel>x</a>",
            ],
            'alignment by attribute' => ['<div align="center" id="x">x</div>', '<div align="center">x</div>'],
        ];
    }

    // ------------------------------------------------------------------------------- what leaves

    #[DataProvider('removedMarkupProvider')]
    public function testWhatIsNotOnTheListLeavesAndItsTextStays(string $html, string $expected): void
    {
        $this->assertSame($expected, Security::cleanRichText($html, self::TASK_LIST));
    }

    public static function removedMarkupProvider(): array
    {
        return [
            'image' => ['<p>a<img src="https://a.example/x.png" alt="x">b</p>', '<p>ab</p>'],
            'pasted image' => ['a<img src="data:image/png;base64,AAAA">b', 'ab'],
            'script' => ['a<script>alert(1)</script>b', 'ab'],
            'style element' => ['a<style>p{color:red}</style>b', 'ab'],
            'svg with its text' => ['a<svg><title>t</title><text>x</text></svg>b', 'ab'],
            'mathml keeps its text' => ['a<math><mi>x</mi><mo>=</mo><mn>2</mn></math>b', 'ax=2b'],
            'iframe' => ['a<iframe src="https://a.example">x</iframe>b', 'ab'],
            'video' => ['a<video src="x"><source src="y">no video</video>b', 'ab'],
            'form keeps its text' => ['<form action="/x"><p>a</p><button>b</button><input name="c" value="d"></form>', '<p>a</p>b'],
            'an input that is not a checkbox' => ['a<input type="text"><input type="image" src="x"><input>b', 'ab'],
            'a checkbox loses every other attribute' => [
                '<input type="CHECKBOX" name="n" value="v" form="f" onclick="x()" autofocus>', '<input type="checkbox" disabled="">',
            ],
            'unknown element' => ['<section>a <x-y>b</x-y></section>', 'a b'],
            // Documented: libxml does not let the end tag of the iframe close the table inside it.
            'an unclosed table in a dropped element takes what follows' => ['a<iframe><table><tr><td>x</iframe>b', 'a'],
            'a closed one does not' => ['a<iframe><table><tr><td>x</td></tr></table></iframe>b', 'ab'],
            'comments' => ['a<!-- b --><!--[if IE]><b>c</b><![endif]-->d', 'ad'],
            'doctype and page' => ['<!DOCTYPE html><html><head><title>t</title></head><body class="x"><p>a</p></body></html>', '<p>a</p>'],
            'events, ids and data attributes' => ['<p onclick="x()" ONMOUSEOVER=x() id="a" name="b" data-x="1" title="t" contenteditable>a</p>', '<p>a</p>'],
            'attributes with a value they may not have' => [
                '<div align="middle"><font color="url(x)">a</font></div>', '<div><font>a</font></div>',
            ],
            'invalid UTF-8' => ["a\xffb<b>\xc3</b>", 'a?b<b>?</b>'],
            'classes not asked for' => ['<ul class="modal task-list x task-list"><li class="task-list">a</li></ul>', '<ul class="task-list"><li>a</li></ul>'],
        ];
    }

    #[DataProvider('refusedAddressProvider')]
    public function testALinkWithoutASafeAddressLeavesOnlyItsText(string $address): void
    {
        $this->assertSame('<b>x</b>', Security::cleanRichText('<a href="' . $address . '"><b>x</b></a>'));
    }

    public static function refusedAddressProvider(): array
    {
        return array_map(static fn (string $address): array => [$address], [
            'javascript:alert(1)', 'JaVaScRiPt:alert(1)', ' javascript:alert(1)', 'jav&#x09;ascript:alert(1)',
            'jav&#x0A;ascript:alert(1)', "java\0script:alert(1)", "\x01javascript:alert(1)", '&#106;avascript:alert(1)',
            'javascript&colon;alert(1)', 'javascript&#58;alert(1)', "\u{FEFF}javascript:alert(1)", "\u{200B}https://a.example",
            'vbscript:x', 'data:text/html,<script>alert(1)</script>', 'blob:https://a.example/1', 'file:///c:/x', 'ftp://a.example',
            "https://a.example/\u{2028}x", 'ht&#x0A;tps://a.example', 'view-source:https://a.example', 'intent://x#Intent;end',
            '/relativo', '//a.example/x', '#', '?a=1', 'a.example', ':https://a.example', '',
            // Read by a browser as an address inside the page's own site, or as another host.
            'https:/api/x', 'https:api/x', 'http:', 'https://', 'https:///a.example', 'https://?a', 'https://#a', 'https://:443/',
            'https:\\\\a.example', 'https:/\\a.example', 'https://a.example\\@b.example', 'https://a.example\\x', 'https://a.example/x\\y', "https://a\u{A0}b.example/",
            // A user in front of the host, made to look like one.
            'https://portal@mal.example/', 'https://portal.example:443@mal.example/', 'HTTP://a:b@mal.example', 'https://@mal.example',
        ]);
    }

    #[DataProvider('refusedStyleProvider')]
    public function testAStyleOutsideTheListOrWithAnotherValueLeaves(string $style): void
    {
        $this->assertSame('<p>x</p>', Security::cleanRichText('<p style="' . htmlspecialchars($style) . '">x</p>'), $style);
    }

    public static function refusedStyleProvider(): array
    {
        return array_map(static fn (string $style): array => [$style], [
            'position: fixed', 'position:absolute;top:0;left:0', 'z-index: 9999', 'width: 100vw; height: 100vh', 'display: none',
            'opacity: 0', 'transform: scale(99)', 'float: left', 'font-size: 900px', 'line-height: 0', 'content: "x"',
            'background: red', 'background: url(https://a.example/x)', 'background-image: url(x)', 'background-color: url(x)',
            'color: expression(alert(1))', 'color: var(--x)', 'color: env(x)', 'color: attr(x)', 'color: red !important',
            'color: r\65 d', 'c\6f lor: red', 'color/**/: red', 'color: /**/red', '/*x*/color: red', 'color: #12345', 'color: #ggg',
            'color: rgb(1,2,3', 'color: rgb(calc(1),2,3)', 'color: image(red)', "color: r\u{FEFF}ed", '--color: red', 'color', ':red', ';;',
            '-moz-binding: url(x)', 'behavior: url(x)', 'filter: progid:x', '@import url(x)', 'color: "red"', "color: 'red'",
            'color: transparent', 'background-color: TRANSPARENT', 'color: #fff0', 'color: #ffffff00', 'color: #ffffff0f',
            'color: rgba(0,0,0,0)', 'color: rgba(0, 0, 0, 0.0)', 'color: rgba(0,0,0,.05)', 'color: rgb(0 0 0 / 0%)', 'color: rgb(0 0 0 / 9%)',
            'color: hsla(0, 100%, 50%, 0)', 'color: rgb(1,2)', 'color: rgb(1,2,3,4,5)',
            'margin: -50px', 'margin-left: 401px', 'margin-left: 301pt', 'margin-left: 26em', 'margin-left: 50%', 'margin: 0 0 0 999px', 'margin-left: -10px', 'margin-left: 9999px', 'margin-left: calc(1px)', 'margin-left: 100vw', 'margin: 0 0 0 9999px',
            'margin: 900px', 'margin: 0 auto', 'padding: 40px', 'border: 1px solid red', 'text-align: -moz-center', 'font-weight: 950',
        ]);
    }

    public function testAGoodStyleSurvivesNextToABadOne(): void
    {
        $this->assertSame(
            '<p style="color: #c10015; text-align: center;">x</p>',
            Security::cleanRichText('<p style="position:fixed;COLOR : #C10015;background:url(\'a;b:c\');text-align:center;color:var(--x)">x</p>')
        );
        // The last valid value wins, as it does in CSS.
        $this->assertSame('<b style="color: blue;">x</b>', Security::cleanRichText('<b style="color:red;color:blue">x</b>'));
    }

    #[DataProvider('keptColorProvider')]
    public function testAColorThatShowsSurvives(string $color): void
    {
        $html = '<p style="color: ' . $color . ';">x</p>';

        $this->assertSame($html, Security::cleanRichText($html));
    }

    public static function keptColorProvider(): array
    {
        return array_map(static fn (string $color): array => [$color], [
            'red', '#fff', '#c10015', '#fff8', '#c1001580', 'rgb(193, 0, 21)', 'rgb(193 0 21)', 'rgba(0, 0, 0, 0.87)', 'rgba(0,0,0,.1)',
            'rgba(0, 0, 0, 1)', 'rgb(0 0 0 / 50%)', 'rgb(0 0 0 / 100%)', 'hsl(120, 100%, 50%)', 'hsla(120.5, 100%, 50%, 1.0)',
        ]);
    }

    /** Ten "indent" commands of a browser fit; the eleventh leaves, and its text stays. */
    public function testTheIndentsOfNestedElementsAddUpToALimit(): void
    {
        $indent = '<blockquote style="margin: 0 0 0 40px; border: none; padding: 0px;">';
        $noMargin = '<blockquote style="border: none; padding: 0px;">';
        $nested = static fn (string ...$open): string => implode('', $open) . 'x' . str_repeat('</blockquote>', count($open));
        $ten = array_fill(0, 10, $indent);

        $this->assertSame($nested(...$ten), Security::cleanRichText($nested(...$ten)));
        $this->assertSame($nested(...$ten, ...[$noMargin, $noMargin]), Security::cleanRichText($nested(...$ten, ...[$indent, $indent])));

        // Side by side they do not add up; units do.
        $row = str_repeat('<p style="margin-left: 400px;">x</p>', 3);
        $this->assertSame($row, Security::cleanRichText($row));
        $this->assertSame(
            '<div style="margin-left: 12.5em;"><div style="margin-left: 150pt;"><p>x</p></div></div>',
            Security::cleanRichText('<div style="margin-left:12.5em"><div style="margin-left:150pt"><p style="margin-left:1px">x</p></div></div>')
        );
    }

    /** The text reaches no trace, as with every other plaintext of the class. */
    public function testTheTextStaysOutOfTheTraces(): void
    {
        $previous = ini_set('zend.exception_ignore_args', '0');
        try {
            foreach ([[str_repeat('segredo ', 20), 100, 100], ['<b><b>segredo</b></b>', 100, 1], ['<p a="segredo', 100, 100]] as [$html, $bytes, $depth]) {
                try {
                    Security::cleanRichText($html, [], $bytes, $depth);
                    $this->fail('Accepted: ' . $html);
                } catch (\UnexpectedValueException $e) {
                    $frames = array_filter($e->getTrace(), static fn (array $frame): bool => ($frame['class'] ?? '') === Security::class);
                    $this->assertNotSame([], array_merge(...array_column($frames, 'args')), 'The trace carries arguments');
                    $this->assertStringNotContainsString('segredo', print_r($frames, true) . $e->getMessage());
                }
            }
        } finally {
            ini_set('zend.exception_ignore_args', $previous);
        }

        foreach (['parseHtmlBody' => 'data', 'richTextEscape' => 'text', 'richTextAttribute' => 'value', 'richTextStyle' => 'style'] as $method => $name) {
            foreach ((new \ReflectionMethod(Security::class, $method))->getParameters() as $parameter) {
                $this->assertCount((int) ($parameter->name === $name), $parameter->getAttributes(\SensitiveParameter::class), "$method($$parameter->name)");
            }
        }
    }

    // ------------------------------------------------------------------------------ hostile input

    /** The bypass battery of xssCleanRecursive(), and shapes made for this method. */
    #[DataProviderExternal(SecurityTest::class, 'xssBypassPayloadProvider')]
    #[DataProvider('hostileProvider')]
    public function testHostileInputComesOutInertAndStable(string $payload): void
    {
        // Every payload is cleaned but the two of the battery that end in the middle of a tag.
        $unfinished = in_array($payload, ['<img src="x" onerror="alert(1)"', '<img src=x onerror=alert(1)//'], true);
        $this->assertSame(!$unfinished, $this->assertInertAndStable($payload));
    }

    /**
     * What follows would be lost in silence. After 100 errors libxml 2.11 stops reporting any, and
     * 2.10 never reports the quote as fatal: the refusal cannot depend on what it reports.
     */
    #[DataProvider('swallowedTextProvider')]
    public function testATagNeverClosedIsRefusedNotCut(string $html): void
    {
        foreach (['', str_repeat('</q>', 200)] as $errors) {
            try {
                $this->fail('Accepted: ' . Security::cleanRichText($errors . $html, [], 100000, 1000));
            } catch (\UnexpectedValueException $e) {
                $this->assertStringContainsString('cannot be read whole', $e->getMessage());
            }
        }
    }

    public static function swallowedTextProvider(): array
    {
        return array_map(static fn (string $html): array => [$html], [
            '<p>a</p><a href="https://a.example>b</a> c', "<p>a</p><p title='b>c</p> d", '<p "onclick=alert(1) x=">x</p>',
            '<p>a</p><b', '<p>a</p', '<p>a</p><img src="x', '<!--rich-text-end--><p title="b>c', str_repeat('<b>', 300) . 'x',
        ]);
    }

    /** The mark that tells it is not taken for one of the text, nor left in it. */
    public function testATextThatEndsOutsideTheBodyIsReadWhole(): void
    {
        foreach (['a</body></html>', 'a</body>', '<html><body>a', 'a<!--rich-text-end-->', 'a<!-- b', 'a<script>b', 'a '] as $html) {
            $this->assertSame('a', trim(str_replace('<p></p>', '', Security::cleanRichText($html))), $html);
        }
    }

    public static function hostileProvider(): array
    {
        return array_map(static fn (string $payload): array => [$payload], [
            // Nesting that is read differently once an element in the middle leaves.
            '<p><section><p><section><p>x</section></section>',
            '<a href="https://a.example"><button><a href="https://b.example">x</a></button></a>',
            '<table><caption><table><tr><td><b><p></caption><a href="https://a.example"></table>x',
            '<form><div></form><form><p style="color:red"><form>x',
            '<b><b><b><p></b><i></b></p></i><table><b>x<tr><td></b>',
            '<select><option><p title="</select><img src=x onerror=alert(1)>">',
            '<math><annotation-xml encoding="text/html"><style><img src=x onerror=alert(1)></style></annotation-xml></math>',
            '<svg></p><style><a title="</style><img src=x onerror=alert(1)>">',
            '<form><math><mtext></form><form><mglyph><style></math><img src=x onerror=alert(1)>',
            '<textarea><p title="</textarea><img src=x onerror=alert(1)>">',
            '<title><a href="</title><img src=x onerror=alert(1)>">',
            '<noembed><p title="</noembed><script>alert(1)</script>">',
            // Broken attributes and comments.
            '<p style="color:red" style="position:fixed">x</p>', '<p/style=color:red/onclick=alert(1)>x</p>',
            '<p style=\'color:red"><img src=x onerror=alert(1)>\'>x</p>', '<p =onclick=alert(1)>x</p>',
            '<ul class="task-list&quot; onclick=&quot;alert(1)"><li>x</ul>', '<font color="red&quot;onclick=alert(1)">x</font>',
            '<!--><img src=x onerror=alert(1)>-->', '<!---!><script>alert(1)</script>-->', '<?php echo 1 ?><p>x</p>', '</p foo="<script>">x',
            // Entities that become markup if decoded twice.
            '&lt;img src=x onerror=alert(1)&gt;', '&amp;lt;script&amp;gt;alert(1)', '&#60;script&#62;alert(1)&#60;/script&#62;', '&#0;&#1;&#x1F;&#xD800;&#x110000;x',
            // Bytes.
            "<scr\0ipt>alert(1)</scr\0ipt>", "<p on\0click=alert(1)>x</p>", "\xff\xfe<p>\xc3\x28</p>\xe2\x82", "<\xc0script>x", "<p\x0bonclick=alert(1)>x</p>",
            "\u{202E}<b>x</b>\u{FFFF}", "a\x01\x02\x7fb",
        ]);
    }

    /** Random markup, always the same: 3000 texts, each checked by the HTML5 parser where there is one. */
    public function testRandomMarkupIsAlwaysInertAndStable(): void
    {
        $tags = [
            ...array_keys(self::MAY_BE_WRITTEN), 'section', 'button', 'form', 'svg', 'math', 'style', 'script', 'template',
            'textarea', 'select', 'iframe', 'img', 'body', 'noscript', 'mtext', 'foreignObject', 'table', 'td', 'p', 'a',
        ];
        $attributes = [
            '', '', ' style="color:red;position:fixed"', ' href="https://a.example"', ' href="javascript:x"', ' onclick=x',
            ' id=x class="task-list z"', ' type=checkbox checked', ' title="</p><script>"', '/', ' "', ' x=\'>',
        ];
        $texts = ['t', ' ', '&nbsp;', '&lt;script&gt;', '<', '&', '&#1;', '<!--', '-->', '<![CDATA[', ']]>', '"', "\0", "\xff", 'é'];

        mt_srand(20261223);
        $accepted = 0;
        for ($i = 0; $i < 3000; $i++) {
            $html = '';
            for ($j = mt_rand(1, 30); $j > 0; $j--) {
                $html .= match (mt_rand(0, 4)) {
                    0, 1 => '<' . $tags[mt_rand(0, count($tags) - 1)] . $attributes[mt_rand(0, count($attributes) - 1)] . '>',
                    2, 3 => '</' . $tags[mt_rand(0, count($tags) - 1)] . '>',
                    4 => $texts[mt_rand(0, count($texts) - 1)],
                };
            }
            $accepted += (int) $this->assertInertAndStable($html);
        }
        mt_srand();

        $this->assertGreaterThan(2000, $accepted, 'Most random texts must be cleaned, not refused');
    }

    /** The judge must be able to say no: markup that was not cleaned never passes it. */
    #[DataProvider('activeMarkupProvider')]
    public function testTheJudgeRejectsActiveMarkup(string $html): void
    {
        $this->assertNotSame([], self::findings($html));
    }

    public static function activeMarkupProvider(): array
    {
        return array_map(static fn (string $html): array => [$html], [
            '<script>x</script>', '<p onclick="x">a</p>', '<a href="javascript:x">a</a>', '<p style="position: fixed;">a</p>',
            '<img src="x">', '<input type="checkbox">', '<input type="text" disabled="">', '<svg></svg>', '<p id="x">a</p>',
            '<p style="color: var(--x);">a</p>', '<ul class="modal"></ul>', '<a href="https://a.example">a</a>',
        ]);
    }

    // ------------------------------------------------------------------------------------- limits

    public function testATextOverTheSizeLimitIsRefusedAndNeverCut(): void
    {
        $this->assertSame(str_repeat('a', 50), Security::cleanRichText(str_repeat('a', 50), [], 50));

        $this->expectException(\UnexpectedValueException::class);
        $this->expectExceptionMessage('The rich text has 51 bytes; the limit is 50');
        Security::cleanRichText(str_repeat('a', 51), [], 50);
    }

    /** What is returned always fits the limit, or the saved text could not be cleaned again. */
    public function testATextThatGrowsOverTheLimitWhenCleanedIsRefused(): void
    {
        $this->expectException(\UnexpectedValueException::class);
        $this->expectExceptionMessage('The rich text has 250 bytes; the limit is 100');
        Security::cleanRichText(str_repeat('&', 50), [], 100);
    }

    public function testTheDepthLimitCountsTheElementsOfTheText(): void
    {
        $nested = static fn (int $levels): string => str_repeat('<b>', $levels) . 'x' . str_repeat('</b>', $levels);

        $this->assertSame($nested(100), Security::cleanRichText($nested(100)));
        $this->assertSame($nested(3), Security::cleanRichText($nested(3), [], 1000, 3));

        foreach ([[101, 100], [4, 3], [5000, 100], [5000, 10000]] as [$levels, $limit]) {
            try {
                Security::cleanRichText($nested($levels), [], 100000, $limit);
                $this->fail("$levels levels were accepted with a limit of $limit");
            } catch (\UnexpectedValueException $e) {
                $this->assertStringContainsString('nested too deep', $e->getMessage());
            }
        }
    }

    /** Shapes that make a parser slow, at the size limit. A generous bound: it catches a square, not a slow machine. */
    #[DataProvider('heavyInputProvider')]
    public function testAHugeOrHostileTextIsAnsweredInTime(string $html): void
    {
        $start = hrtime(true);
        try {
            Security::cleanRichText($html);
        } catch (\UnexpectedValueException) {
            // A refusal is an answer too.
        }

        $this->assertLessThan(30.0, (hrtime(true) - $start) / 1e9);
    }

    public static function heavyInputProvider(): array
    {
        $fill = static fn (string $piece): string => str_repeat($piece, intdiv(99000, strlen($piece)));
        // Three letters each: the most names, all different, that fit the size limit.
        $letters = range('a', 'z');
        $names = [];
        foreach ($letters as $a) {
            foreach ($letters as $b) {
                foreach ([...$letters, ...range(0, 9)] as $c) {
                    $names[] = $a . $b . $c;
                }
            }
        }
        $attributes = implode(' ', $names);

        return [
            'formatted text' => [$fill('<p>texto <b>forte</b> e <font color="#008040">cor</font></p>')],
            'unclosed blocks' => [$fill('<div>')],
            'formatting reopened in every paragraph' => ['<p>' . implode('', array_map(static fn (int $i): string => "<b a$i>", range(1, 90))) . $fill('<p>x')],
            'one tag with 24336 attributes' => ["<p $attributes>x</p>"],
            'open comments' => [$fill('<!--')],
            'open tags' => [$fill('<')],
            'one long style' => ['<p style="' . $fill('color:red;') . '">x</p>'],
            'elements that leave, between ones that stay' => [$fill(str_repeat('<p><section>', 40) . str_repeat('</section></p>', 40))],
        ];
    }

    // ----------------------------------------------------------------------------------- the list

    public function testTheCallerNarrowsTheList(): void
    {
        $html = '<h1 style="color: red; text-align: center;">a</h1><a href="mailto:a@b.example">b</a><input type="checkbox"><b style="color: red;">c</b>';

        $this->assertSame('ab<b>c</b>', Security::cleanRichText($html, ['elements' => ['b' => []]]));
        $this->assertStringStartsWith('<h1 style="text-align: center;">a</h1>', Security::cleanRichText($html, ['styles' => ['text-align']]));
        $this->assertStringContainsString('</h1>b<input', Security::cleanRichText($html, ['schemes' => ['https']]));
        $this->assertSame('abc', Security::cleanRichText($html, ['elements' => []]));
    }

    /** @param array<string, mixed> $allowed */
    #[DataProvider('refusedListProvider')]
    public function testTheCallerCannotAskForWhatHasNoCheck(array $allowed, string $named): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('cleanRichText() cannot keep: ' . $named);
        Security::cleanRichText('', $allowed);
    }

    public static function refusedListProvider(): array
    {
        return [
            'script' => [['elements' => ['script' => []]], 'script'],
            'image' => [['elements' => ['img' => ['src']]], 'img'],
            'event' => [['elements' => ['p' => ['style', 'onclick']]], 'onclick'],
            'address where there is none' => [['elements' => ['b' => ['href']]], 'href'],
            'a list of names instead of a map' => [['elements' => ['p']], '0'],
            'property' => [['styles' => ['color', 'position']], 'position'],
            'scheme' => [['schemes' => ['https', 'javascript']], 'javascript'],
            'a misspelt key' => [['style' => ['color']], 'style'],
        ];
    }

    public function testEmptyTextAndTheErrorModeOfTheCaller(): void
    {
        $this->assertSame('', Security::cleanRichText(''));
        $this->assertSame('', Security::cleanRichText('<script>x</script>'));

        $previous = libxml_use_internal_errors(false);
        try {
            Security::cleanRichText('<p <<b>x');
            $this->assertFalse(libxml_use_internal_errors(false));
        } finally {
            libxml_use_internal_errors($previous);
        }
    }

    // ---------------------------------------------------------------------------------- the judge

    /** @return bool False when the text was refused, which is as safe */
    private function assertInertAndStable(string $payload): bool
    {
        try {
            $clean = Security::cleanRichText($payload, self::TASK_LIST);
        } catch (\UnexpectedValueException) {
            return false;
        }

        $context = 'input: ' . json_encode($payload, JSON_INVALID_UTF8_SUBSTITUTE) . "\noutput: $clean";
        $this->assertSame([], self::findings($clean), $context);
        $this->assertSame($clean, Security::cleanRichText($clean, self::TASK_LIST), $context);
        $this->assertTrue(mb_check_encoding($clean, 'UTF-8'), $context);
        $this->assertDoesNotMatchRegularExpression('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/', $clean, $context);

        return true;
    }

    /**
     * Everything in $html that cleanRichText() must never write, read by PHP's HTML5 parser (8.4+)
     * — not the parser the library uses, and the algorithm browsers run. By libxml before 8.4.
     *
     * @return string[]
     */
    private static function findings(string $html): array
    {
        $page = '<!DOCTYPE html><html><head><meta charset="utf-8"></head><body>' . $html . '</body></html>';
        if (class_exists(\Dom\HTMLDocument::class)) {
            $document = \Dom\HTMLDocument::createFromString($page, LIBXML_NOERROR);
        } else {
            $document = new \DOMDocument();
            @$document->loadHTML($page);
        }

        $findings = [];
        foreach ($document->getElementsByTagName('*') as $element) {
            $tag = strtolower($element->nodeName);
            if (in_array($tag, ['html', 'head', 'meta', 'body'], true)) {
                continue;
            }
            if (!isset(self::MAY_BE_WRITTEN[$tag])) {
                $findings[] = "<$tag>";
                continue;
            }
            foreach ($element->attributes as $attribute) {
                [$name, $value] = [strtolower($attribute->nodeName), $attribute->nodeValue];
                $safe = match ($name) {
                    'style' => !preg_match('/url|var|expression|position|import|[\\\\@"\'<>{}]|\/\*/i', $value),
                    'class' => $value === 'task-list',
                    'href' => preg_match('/^(https?|mailto|tel):/i', $value) === 1,
                    default => true,
                };
                if (!$safe || ($name !== 'style' && !in_array($name, self::MAY_BE_WRITTEN[$tag], true))) {
                    $findings[] = "<$tag $name=\"$value\">";
                }
            }
            if ($tag === 'a' && $element->getAttribute('rel') !== 'noopener noreferrer') {
                $findings[] = '<a> without rel';
            }
            if ($tag === 'input' && ($element->getAttribute('type') !== 'checkbox' || !$element->hasAttribute('disabled'))) {
                $findings[] = 'active <input>';
            }
        }

        return $findings;
    }
}
