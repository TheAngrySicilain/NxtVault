using Vault.Import.Text;
using Vault.Import.Xlsx;

namespace Vault.Import;

/// <summary>Turns a file into an <see cref="ImportTable"/>, choosing the parser from extension and content.</summary>
public static class TableReader
{
    public static ImportTable Read(Stream stream, string fileName, string? sheetName = null)
    {
        var bytes = InputGuard.ReadAll(stream, ImportLimits.MaxFileBytes);
        return Read(bytes, fileName, sheetName);
    }

    public static ImportTable Read(byte[] bytes, string fileName, string? sheetName = null)
    {
        ArgumentNullException.ThrowIfNull(bytes);
        ArgumentNullException.ThrowIfNull(fileName);
        if (bytes.LongLength > ImportLimits.MaxFileBytes)
        {
            throw new ImportFormatException("The file is too large to import.");
        }

        var extension = Path.GetExtension(fileName).ToLowerInvariant();
        if (extension is ".xlsx" or ".xlsm" || IsZip(bytes))
        {
            return XlsxReader.Read(bytes, sheetName);
        }

        var text = TextDecoding.Decode(bytes);
        if (text.Length == 0)
        {
            throw new ImportFormatException("The file is empty.");
        }

        if (extension == ".txt" && KeyValueTextParser.LooksLikeKeyValue(text))
        {
            return KeyValueTextParser.Parse(text);
        }

        var delimiter = extension is ".tsv" or ".tab" ? '\t' : CsvParser.DetectDelimiter(text);
        var rows = CsvParser.Parse(text, delimiter);
        if (rows.Count == 0)
        {
            throw new ImportFormatException("The file is empty.");
        }

        var headers = rows[0].Select(h => h.Trim()).ToList();
        var format = headers.Count > 0 && headers[0] == NxtVaultCsv.TypeColumn
            ? ImportFormat.NxtVaultExport
            : delimiter == '\t' ? ImportFormat.Tsv : ImportFormat.Csv;
        return new ImportTable(format, headers, rows.Skip(1).Select(r => (IReadOnlyList<string>)r).ToList());
    }

    private static bool IsZip(byte[] bytes) => bytes.Length >= 4 && bytes[0] == 0x50 && bytes[1] == 0x4B && bytes[2] == 0x03 && bytes[3] == 0x04;
}
