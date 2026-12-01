using DocumentFormat.OpenXml;
using DocumentFormat.OpenXml.Packaging;
using DocumentFormat.OpenXml.Spreadsheet;
using Vault.Core;
using Vault.Core.Model;
using Vault.Import.Xlsx;

namespace Vault.Import.Tests;

public class BrowserImportTests
{
    [Theory]
    [InlineData("chrome.csv", BrowserProfile.Chromium, 3)]
    [InlineData("edge.csv", BrowserProfile.Chromium, 2)]
    [InlineData("firefox.csv", BrowserProfile.Firefox, 2)]
    [InlineData("safari.csv", BrowserProfile.Safari, 2)]
    public void Browser_exports_are_detected_and_mapped(string file, BrowserProfile profile, int count)
    {
        var table = TableReader.Read(Fixture.Bytes(file), file);
        ImportMapper.DetectProfile(table.Headers).Should().Be(profile);

        var candidates = ImportMapper.BuildCandidates(table, ImportMapper.AutoMap(table.Headers, ItemType.WebLogin), ItemType.WebLogin);

        candidates.Should().HaveCount(count);
        candidates.Should().AllSatisfy(c =>
        {
            var login = c.Payload.Should().BeOfType<WebLogin>().Subject;
            login.Urls.Should().ContainSingle();
            login.Username.Should().NotBeNullOrEmpty();
            login.Password.Should().StartWith(file == "chrome.csv" && c.SourceRow == 4 ? "=FAKE" : "Fake");
            login.Title.Should().NotBeNullOrEmpty();
        });
    }

    [Fact]
    public void Chrome_quotes_notes_and_formula_text_survive_exactly()
    {
        var table = TableReader.Read(Fixture.Bytes("chrome.csv"), "chrome.csv");
        var c = ImportMapper.BuildCandidates(table, ImportMapper.AutoMap(table.Headers, ItemType.WebLogin), ItemType.WebLogin);

        var bank = (WebLogin)c[1].Payload;
        bank.Title.Should().Be("Bank, Inc.");
        bank.Password.Should().Be("Fake \"quoted\" pw,2");
        bank.Notes.Should().Be("multi\nline note");
        ((WebLogin)c[2].Payload).Password.Should().Be("=FAKE+formula-looking-pw", "values are data, never formulas");
    }

    [Fact]
    public void Firefox_title_falls_back_to_site_and_safari_totp_is_extracted()
    {
        var ff = TableReader.Read(Fixture.Bytes("firefox.csv"), "firefox.csv");
        ImportMapper.BuildCandidates(ff, ImportMapper.AutoMap(ff.Headers, ItemType.WebLogin), ItemType.WebLogin)[0]
            .Payload.Title.Should().Be("example.net");

        var safari = TableReader.Read(Fixture.Bytes("safari.csv"), "safari.csv");
        var login = (WebLogin)ImportMapper.BuildCandidates(safari, ImportMapper.AutoMap(safari.Headers, ItemType.WebLogin), ItemType.WebLogin)[0].Payload;
        login.TotpSecret.Should().Be("JBSWY3DPEHPK3PXP");
        login.Notes.Should().Be("Work account");
    }

    [Fact]
    public void Tsv_servers_with_ips_and_warnings()
    {
        var table = TableReader.Read(Fixture.Bytes("servers.tsv"), "servers.tsv");
        table.Format.Should().Be(ImportFormat.Tsv);
        var mapping = ImportMapper.AutoMap(table.Headers, ItemType.ServerLogin);

        var c = ImportMapper.BuildCandidates(table, mapping, ItemType.ServerLogin);

        var prod = (ServerLogin)c[0].Payload;
        prod.Title.Should().Be("prod-db-01");
        prod.Hostname.Should().Be("db01.internal.example.test");
        prod.IpAddresses.Select(i => i.Value).Should().Equal("10.0.4.17", "2001:db8::5");
        prod.Port.Should().Be(22);
        prod.Environment.Should().Be("prod");

        var bad = (ServerLogin)c[2].Payload;
        bad.IpAddresses.Should().BeEmpty();
        bad.Port.Should().BeNull();
        c[2].Warnings.Should().HaveCount(3).And.OnlyContain(w => w.StartsWith("Row 4", StringComparison.Ordinal));
        c[2].Warnings.Should().NotContain(w => w.Contains("10.1", StringComparison.Ordinal), "warnings never echo cell values");
    }

    [Fact]
    public void Key_value_text_imports_as_web_logins()
    {
        var table = TableReader.Read(Fixture.Bytes("keyvalue.txt"), "keyvalue.txt");
        var c = ImportMapper.BuildCandidates(table, ImportMapper.AutoMap(table.Headers, ItemType.WebLogin), ItemType.WebLogin);

        c.Should().HaveCount(2);
        ((WebLogin)c[0].Payload).Password.Should().Be("Fake-Router-Pw-1");
    }
}

public class XlsxTests
{
    [Fact]
    public void Reads_values_without_evaluating_formulas()
    {
        var bytes = Workbook(
            ["Name", "URL", "Username", "Password"],
            ["Example", "https://xl.example.com", "frank", "Fake-Xlsx-Pw-1"],
            ["Formula", "https://f.example.com", "frank", FormulaCell("=1+1", "2")]);

        var table = TableReader.Read(bytes, "logins.xlsx");

        table.Format.Should().Be(ImportFormat.Xlsx);
        table.Headers.Should().Equal("Name", "URL", "Username", "Password");
        table.Rows[0].Should().Equal("Example", "https://xl.example.com", "frank", "Fake-Xlsx-Pw-1");
        table.Rows[1][3].Should().Be("2", "only the cached result is read; the formula is never run");
        XlsxReader.ListSheets(bytes).Should().Equal("Sheet1");
    }

    [Theory]
    [InlineData(new byte[] { 0x50, 0x4B, 0x03, 0x04, 0, 0, 0, 0 })]
    [InlineData(new byte[] { 1, 2, 3 })]
    public void Garbage_workbooks_are_rejected(byte[] bytes)
    {
        var act = () => TableReader.Read(bytes, "x.xlsx");
        act.Should().Throw<ImportFormatException>();
    }

    [Theory]
    [InlineData("A1", 0)]
    [InlineData("C12", 2)]
    [InlineData("Z9", 25)]
    [InlineData("AA1", 26)]
    [InlineData("", null)]
    [InlineData("1A", null)]
    [InlineData("ABCD1", null)]
    public void Column_references(string reference, int? expected)
    {
        XlsxReader.ColumnIndex(reference).Should().Be(expected);
    }

    private static object FormulaCell(string formula, string cached) => (formula, cached);

    internal static byte[] Workbook(params object[][] rows)
    {
        using var stream = new MemoryStream();
        using (var doc = SpreadsheetDocument.Create(stream, SpreadsheetDocumentType.Workbook))
        {
            var workbook = doc.AddWorkbookPart();
            workbook.Workbook = new Workbook();
            var sheetPart = workbook.AddNewPart<WorksheetPart>();
            var data = new SheetData();
            uint r = 1;
            foreach (var row in rows)
            {
                var xmlRow = new Row { RowIndex = r };
                var col = 0;
                foreach (var value in row)
                {
                    var reference = ((char)('A' + col)).ToString() + r;
                    xmlRow.Append(value switch
                    {
                        (string f, string cached) => new Cell { CellReference = reference, CellFormula = new CellFormula(f), CellValue = new CellValue(cached) },
                        _ => new Cell { CellReference = reference, DataType = CellValues.InlineString, InlineString = new InlineString(new DocumentFormat.OpenXml.Spreadsheet.Text((string)value)) },
                    });
                    col++;
                }

                data.Append(xmlRow);
                r++;
            }

            sheetPart.Worksheet = new Worksheet(data);
            workbook.Workbook.AppendChild(new Sheets(new Sheet { Id = workbook.GetIdOfPart(sheetPart), SheetId = 1, Name = "Sheet1" }));
        }

        return stream.ToArray();
    }
}

public class DuplicateAndMergeTests
{
    [Fact]
    public void Finds_existing_and_repeated_entries()
    {
        var existing = new[] { new VaultItem(Guid.NewGuid(), new WebLogin { Title = "x", Urls = ["https://www.Example.com/login"], Username = "Alice" }) };
        var candidates = new[]
        {
            new ImportCandidate(2, new WebLogin { Urls = ["example.com"], Username = "alice" }, []),
            new ImportCandidate(3, new WebLogin { Urls = ["https://other.example.com"], Username = "alice" }, []),
            new ImportCandidate(4, new WebLogin { Urls = ["https://other.example.com/x"], Username = "ALICE" }, []),
        };

        DuplicateDetector.FindExisting(candidates, existing).Should().Equal(existing[0].Id, null, null);
        DuplicateDetector.FindRepeatsWithinFile(candidates).Should().BeEquivalentTo([2]);
    }

    [Fact]
    public void Merge_prefers_imported_values_and_unions_lists()
    {
        var existing = new ServerLogin { Title = "db", Hostname = "db.example.test", IpAddresses = [IpEntry.Parse("10.0.4.17")], Password = "old", Notes = "a", Tags = ["x"] };
        var incoming = new ServerLogin { Title = "db", IpAddresses = [IpEntry.Parse("10.0.4.18")], Password = "new", Notes = "b", Tags = ["y"] };

        var merged = (ServerLogin)ImportMerge.Merge(existing, incoming);

        merged.Hostname.Should().Be("db.example.test");
        merged.Password.Should().Be("new");
        merged.IpAddresses.Select(i => i.Value).Should().Equal("10.0.4.17", "10.0.4.18");
        merged.Notes.Should().Be("a\n\nb");
        merged.Tags.Should().Equal("x", "y");
    }

    [Theory]
    [InlineData("https://www.Example.com/a", "example.com")]
    [InlineData("example.com", "example.com")]
    [InlineData("https://xn--bcher-kva.example/", "xn--bcher-kva.example")]
    [InlineData("not a url at all", null)]
    public void Site_normalization(string url, string? expected)
    {
        DuplicateDetector.SiteOf(url).Should().Be(expected);
    }
}

public class NxtVaultCsvTests
{
    [Fact]
    public void Export_and_reimport_round_trips_every_type()
    {
        VaultItem[] items =
        [
            new(Guid.NewGuid(), new WebLogin { Title = "w", Urls = ["https://a.example", "https://b.example"], Username = "u", Password = "=cmd|' /C calc'!A0", TotpSecret = "JBSWY3DPEHPK3PXP", Notes = "n\nn2", Tags = ["t1", "t2"] }),
            new(Guid.NewGuid(), new ServerLogin { Title = "s", Hostname = "h.example.test", IpAddresses = [IpEntry.Parse("10.0.4.17"), IpEntry.Parse("10.0.4.0/24")], Port = 2222, Protocol = ServerProtocol.Rdp, Username = "root", Password = "-starts-with-dash", Environment = "prod" }),
            new(Guid.NewGuid(), new SshKey { Title = "k", PrivateKey = "-----BEGIN OPENSSH PRIVATE KEY-----\nFAKE\n-----END OPENSSH PRIVATE KEY-----\n", Passphrase = "@at", KeyType = "ed25519", Fingerprint = "SHA256:x" }),
            new(Guid.NewGuid(), new ApiKey { Title = "a", Service = "svc", KeyId = "kid", Secret = "+plus", Scopes = ["read"], ExpiresAt = new DateTimeOffset(2027, 1, 2, 0, 0, 0, TimeSpan.Zero), AllowedIps = [IpEntry.Parse("203.0.113.0/24")] }),
            new(Guid.NewGuid(), new SecureNote { Title = "n", Body = "\"quoted\", comma" }),
            new(Guid.NewGuid(), new DatabaseCredential { Title = "d", Engine = "postgres", Host = "pg.example.test", Port = 5432, Database = "app", Username = "app", Password = "p", ConnectionString = "Host=pg;Password=p" }),
        ];

        var csv = NxtVaultCsv.Export(items);

        csv.Should().Contain("\"'=cmd").And.Contain("\"'-starts-with-dash").And.Contain("\"'@at").And.Contain("\"'+plus");
        var table = TableReader.Read(System.Text.Encoding.UTF8.GetBytes(csv), "export.csv");
        table.Format.Should().Be(ImportFormat.NxtVaultExport);
        var back = ImportMapper.BuildCandidates(table, new ColumnMapping(new Dictionary<string, int>()), ItemType.WebLogin);

        back.Select(c => c.Payload).Should().BeEquivalentTo(items.Select(i => i.Payload), o => o.RespectingRuntimeTypes().Excluding(p => p.Meta));
    }
}
