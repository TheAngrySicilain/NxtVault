using System.Text;
using Vault.Import.Text;

namespace Vault.Import.Tests;

public class CsvParserTests
{
    [Fact]
    public void Handles_quotes_delimiters_and_newlines_inside_fields()
    {
        var rows = CsvParser.Parse("a,b,c\r\n\"x,1\",\"he said \"\"hi\"\"\",\"line1\nline2\"\n\nlast,,\n", ',');

        rows.Should().HaveCount(3);
        rows[1].Should().Equal("x,1", "he said \"hi\"", "line1\nline2");
        rows[2].Should().Equal("last", "", "");
    }

    [Fact]
    public void Formula_looking_values_are_kept_as_plain_text()
    {
        var rows = CsvParser.Parse("a\n\"=HYPERLINK(\"\"http://evil.example\"\",\"\"x\"\")\"\n", ',');
        rows[1][0].Should().Be("=HYPERLINK(\"http://evil.example\",\"x\")");
    }

    [Theory]
    [InlineData("a,b,c\n1,2,3", ',')]
    [InlineData("a\tb\tc\n1\t2\t3", '\t')]
    [InlineData("a;b;c\n1;2;3", ';')]
    [InlineData("\"a,x\";b;c", ';')]
    public void Detects_delimiter(string text, char expected)
    {
        CsvParser.DetectDelimiter(text).Should().Be(expected);
    }

    [Fact]
    public void Unclosed_quote_is_rejected()
    {
        var act = () => CsvParser.Parse("a,\"b\n1,2", ',');
        act.Should().Throw<ImportFormatException>();
    }

    [Fact]
    public void Too_many_columns_is_rejected()
    {
        var act = () => CsvParser.Parse(string.Join(',', Enumerable.Repeat("x", ImportLimits.MaxColumns + 1)), ',');
        act.Should().Throw<ImportFormatException>();
    }

    [Fact]
    public void Oversized_cell_is_rejected()
    {
        var act = () => CsvParser.Parse("a\n" + new string('x', ImportLimits.MaxCellChars + 1), ',');
        act.Should().Throw<ImportFormatException>().Which.Message.Should().NotContain("xxxx");
    }

    [Fact]
    public void Too_many_rows_is_rejected()
    {
        var text = new StringBuilder("a\n");
        for (var i = 0; i < ImportLimits.MaxRows + 2; i++)
        {
            text.Append("1\n");
        }

        var act = () => CsvParser.Parse(text.ToString(), ',');
        act.Should().Throw<ImportFormatException>();
    }

    [Fact]
    public void Oversized_file_stream_is_rejected_before_parsing()
    {
        using var stream = new MemoryStream(new byte[ImportLimits.MaxFileBytes + 1]);
        var act = () => TableReader.Read(stream, "big.csv");
        act.Should().Throw<ImportFormatException>();
    }
}

public class TextDecodingTests
{
    [Fact]
    public void Decodes_bom_variants_and_falls_back_to_latin1()
    {
        TextDecoding.Decode([0xEF, 0xBB, 0xBF, (byte)'h', (byte)'i']).Should().Be("hi");
        TextDecoding.Decode(Encoding.Unicode.GetPreamble().Concat(Encoding.Unicode.GetBytes("café")).ToArray()).Should().Be("café");
        TextDecoding.Decode(Encoding.BigEndianUnicode.GetPreamble().Concat(Encoding.BigEndianUnicode.GetBytes("x")).ToArray()).Should().Be("x");
        TextDecoding.Decode("café"u8).Should().Be("café");
        TextDecoding.Decode([(byte)'c', (byte)'a', (byte)'f', 0xE9]).Should().Be("café", "invalid UTF-8 falls back to Latin-1");
    }

    [Fact]
    public void Invalid_utf16_after_bom_is_rejected()
    {
        var act = () => TextDecoding.Decode([0xFF, 0xFE, 0x00, 0xD8]);
        act.Should().Throw<ImportFormatException>();
    }
}

public class KeyValueParserTests
{
    [Fact]
    public void Parses_blocks_with_continuations()
    {
        var table = KeyValueTextParser.Parse(Fixture.Text("keyvalue.txt"));

        table.Format.Should().Be(ImportFormat.KeyValueText);
        table.Headers.Should().Equal("Title", "URL", "Username", "Password", "Notes");
        table.Rows.Should().HaveCount(2);
        table.Rows[0][1].Should().Be("https://192.0.2.1");
        table.Rows[0][4].Should().Contain("Firmware updated monthly.");
        table.Rows[1][4].Should().BeEmpty();
    }

    [Fact]
    public void Detection_distinguishes_key_value_from_csv()
    {
        KeyValueTextParser.LooksLikeKeyValue(Fixture.Text("keyvalue.txt")).Should().BeTrue();
        KeyValueTextParser.LooksLikeKeyValue(Fixture.Text("chrome.csv")).Should().BeFalse();
    }

    [Fact]
    public void Text_before_any_key_is_rejected()
    {
        var act = () => KeyValueTextParser.Parse("just some text\nTitle: x");
        act.Should().Throw<ImportFormatException>();
    }
}

internal static class Fixture
{
    public static string PathOf(string name) => System.IO.Path.Combine(AppContext.BaseDirectory, "Fixtures", name);

    public static byte[] Bytes(string name) => File.ReadAllBytes(PathOf(name));

    public static string Text(string name) => File.ReadAllText(PathOf(name));
}
