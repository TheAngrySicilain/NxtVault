using DocumentFormat.OpenXml;
using DocumentFormat.OpenXml.Packaging;
using DocumentFormat.OpenXml.Spreadsheet;

namespace Vault.Import.Xlsx;

/// <summary>
/// Reads cell values from .xlsx/.xlsm with the Open XML SDK. Only stored values are read: formulas
/// are never evaluated (a formula cell yields its cached value, or nothing), macros and external
/// links are never touched. Parts are size-limited and read with a streaming reader.
/// </summary>
public static class XlsxReader
{
    private const int MaxSharedStrings = 1_000_000;
    private const int MaxSheets = 256;

    public static IReadOnlyList<string> ListSheets(byte[] bytes) => Guarded(() =>
    {
        using var stream = new MemoryStream(bytes, writable: false);
        using var document = Open(stream);
        var sheets = document.WorkbookPart?.Workbook?.Sheets?.Elements<Sheet>().Select(s => s.Name?.Value ?? "Sheet").ToList() ?? [];
        return sheets.Count <= MaxSheets ? sheets : throw new ImportFormatException("The workbook has too many sheets.");
    });

    public static ImportTable Read(byte[] bytes, string? sheetName = null) => Guarded(() =>
    {
        using var stream = new MemoryStream(bytes, writable: false);
        using var document = Open(stream);
        var workbook = document.WorkbookPart ?? throw new ImportFormatException("The workbook is empty.");
        var sheets = workbook.Workbook?.Sheets?.Elements<Sheet>().ToList() ?? [];
        var sheet = (sheetName is null ? sheets.FirstOrDefault() : sheets.FirstOrDefault(s => s.Name?.Value == sheetName))
            ?? throw new ImportFormatException("The worksheet was not found.");
        if (sheet.Id?.Value is not { } relId || workbook.GetPartById(relId) is not WorksheetPart worksheet)
        {
            throw new ImportFormatException("The worksheet is missing.");
        }

        var shared = ReadSharedStrings(workbook.SharedStringTablePart);
        var rows = new List<IReadOnlyList<string>>();
        using (var reader = OpenXmlReader.Create(worksheet))
        {
            while (reader.Read())
            {
                if (reader.ElementType == typeof(Row) && reader.IsStartElement)
                {
                    var row = (Row)reader.LoadCurrentElement()!;
                    var values = ReadRow(row, shared);
                    if (values.All(v => v.Length == 0))
                    {
                        continue;
                    }

                    if (rows.Count > ImportLimits.MaxRows)
                    {
                        throw new ImportFormatException($"The sheet has more than {ImportLimits.MaxRows} rows.");
                    }

                    rows.Add(values);
                }
            }
        }

        if (rows.Count == 0)
        {
            throw new ImportFormatException("The sheet is empty.");
        }

        var width = rows.Max(r => r.Count);
        var normalized = rows.Select(r => (IReadOnlyList<string>)[.. r, .. Enumerable.Repeat(string.Empty, width - r.Count)]).ToList();
        return new ImportTable(ImportFormat.Xlsx, normalized[0], normalized.Skip(1).ToList());
    });

    private static SpreadsheetDocument Open(Stream stream) =>
        SpreadsheetDocument.Open(stream, isEditable: false, new OpenSettings
        {
            AutoSave = false,
            MaxCharactersInPart = ImportLimits.MaxXlsxPartChars,
            MarkupCompatibilityProcessSettings = new MarkupCompatibilityProcessSettings(MarkupCompatibilityProcessMode.NoProcess, FileFormatVersions.Office2007),
        });

    private static List<string> ReadSharedStrings(SharedStringTablePart? part)
    {
        var strings = new List<string>();
        if (part is null)
        {
            return strings;
        }

        using var reader = OpenXmlReader.Create(part);
        while (reader.Read())
        {
            if (reader.ElementType == typeof(SharedStringItem) && reader.IsStartElement)
            {
                if (strings.Count >= MaxSharedStrings)
                {
                    throw new ImportFormatException("The workbook has too many strings.");
                }

                var item = (SharedStringItem)reader.LoadCurrentElement()!;
                strings.Add(Limit(item.InnerText));
            }
        }

        return strings;
    }

    private static List<string> ReadRow(Row row, List<string> shared)
    {
        var values = new List<string>();
        foreach (var cell in row.Elements<Cell>())
        {
            var column = ColumnIndex(cell.CellReference?.Value) ?? values.Count;
            if (column >= ImportLimits.MaxColumns)
            {
                throw new ImportFormatException($"A row has more than {ImportLimits.MaxColumns} columns.");
            }

            while (values.Count < column)
            {
                values.Add(string.Empty);
            }

            var text = CellText(cell, shared);
            if (column < values.Count)
            {
                values[column] = text;
            }
            else
            {
                values.Add(text);
            }
        }

        return values;
    }

    private static string CellText(Cell cell, List<string> shared)
    {
        var raw = cell.CellValue?.Text ?? string.Empty;
        var type = cell.DataType?.Value;
        if (type == CellValues.SharedString)
        {
            return int.TryParse(raw, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var index) && index >= 0 && index < shared.Count
                ? shared[index]
                : string.Empty;
        }

        if (type == CellValues.InlineString)
        {
            return Limit(cell.InlineString?.InnerText ?? string.Empty);
        }

        if (type == CellValues.Boolean)
        {
            return raw == "1" ? "TRUE" : "FALSE";
        }

        // Numbers, plain strings and formula results: the stored (cached) text only.
        return Limit(raw);
    }

    /// <summary>"C12" → 2.</summary>
    internal static int? ColumnIndex(string? reference)
    {
        if (string.IsNullOrEmpty(reference))
        {
            return null;
        }

        var index = 0;
        var letters = 0;
        foreach (var c in reference)
        {
            if (c is >= 'A' and <= 'Z')
            {
                index = checked((index * 26) + (c - 'A' + 1));
                if (++letters > 3)
                {
                    return null;
                }
            }
            else
            {
                break;
            }
        }

        return letters == 0 ? null : index - 1;
    }

    private static string Limit(string value) =>
        value.Length <= ImportLimits.MaxCellChars ? value : throw new ImportFormatException("A cell value is too long.");

    /// <summary>Any failure inside the third-party package parser becomes an ImportFormatException.</summary>
    private static T Guarded<T>(Func<T> action)
    {
        try
        {
            return action();
        }
        catch (ImportFormatException)
        {
            throw;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException and not StackOverflowException)
        {
            throw new ImportFormatException("The file is not a valid Excel workbook.", ex);
        }
    }
}
