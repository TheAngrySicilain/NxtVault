using System.Security.Cryptography;
using Vault.Import.Ssh;
using Vault.Import.Text;

namespace Vault.Import.Tests;

/// <summary>
/// In-process mutation fuzzing of every parser (fast, runs in CI). The contract: any input either
/// parses or throws <see cref="ImportFormatException"/>; nothing else escapes. Coverage-guided
/// fuzzing with SharpFuzz lives in tests/Vault.Fuzz.
/// </summary>
public class FuzzSmokeTests
{
    private const int Iterations = 1500;

    public static TheoryData<string> Targets() => ["table-csv", "table-txt", "keyvalue", "xlsx", "sshkey", "sshconfig"];

    [Theory]
    [MemberData(nameof(Targets))]
    public void Random_and_mutated_inputs_only_raise_import_errors(string target)
    {
        var seeds = Seeds(target);
        var rng = new Random(12345); // deterministic test data generation only, never security
        for (var i = 0; i < Iterations; i++)
        {
            var input = Mutate(seeds[i % seeds.Count], rng);
            try
            {
                Run(target, input);
            }
            catch (ImportFormatException)
            {
            }
            catch (Exception ex)
            {
                throw new InvalidOperationException($"{target} iteration {i} threw {ex.GetType().Name}; input hex: {Convert.ToHexString(input.AsSpan(0, Math.Min(256, input.Length)))}", ex);
            }
        }
    }

    internal static void Run(string target, byte[] input)
    {
        switch (target)
        {
            case "table-csv":
                TableReader.Read(input, "fuzz.csv");
                break;
            case "table-txt":
                TableReader.Read(input, "fuzz.txt");
                break;
            case "keyvalue":
                KeyValueTextParser.Parse(TextDecoding.Decode(input));
                break;
            case "xlsx":
                TableReader.Read(input, "fuzz.xlsx");
                break;
            case "sshkey":
                SshKeyParser.Parse(input, "fuzz");
                break;
            case "sshconfig":
                SshConfigParser.ToImport(SshConfigParser.Parse(input), new Dictionary<string, Guid>());
                break;
        }
    }

    private static List<byte[]> Seeds(string target) => target switch
    {
        "table-csv" => [Fixture.Bytes("chrome.csv"), Fixture.Bytes("firefox.csv"), Fixture.Bytes("safari.csv"), Fixture.Bytes("servers.tsv")],
        "table-txt" or "keyvalue" => [Fixture.Bytes("keyvalue.txt"), Fixture.Bytes("servers.tsv")],
        "xlsx" => [XlsxTests.Workbook(["Name", "Password"], ["a", "b"])],
        "sshkey" => [Fixture.Bytes("ssh/id_ed25519_fake"), Fixture.Bytes("ssh/id_ed25519_fake.pub"), Fixture.Bytes("ssh/fake_putty.ppk"), Fixture.Bytes("ssh/id_rsa_fake.pem")],
        _ => [Fixture.Bytes("ssh_config")],
    };

#pragma warning disable CA5394 // Random is used only to generate test inputs.
    private static byte[] Mutate(byte[] seed, Random rng)
    {
        var data = seed.ToList();
        var operations = rng.Next(1, 8);
        for (var op = 0; op < operations; op++)
        {
            switch (rng.Next(6))
            {
                case 0 when data.Count > 0:
                    data[rng.Next(data.Count)] = (byte)rng.Next(256);
                    break;
                case 1:
                    data.Insert(rng.Next(data.Count + 1), (byte)rng.Next(256));
                    break;
                case 2 when data.Count > 0:
                    var at = rng.Next(data.Count);
                    data.RemoveRange(at, Math.Min(rng.Next(1, 64), data.Count - at));
                    break;
                case 3 when data.Count > 0:
                    var start = rng.Next(data.Count);
                    var length = Math.Min(rng.Next(1, 128), data.Count - start);
                    data.InsertRange(rng.Next(data.Count), data.GetRange(start, length));
                    break;
                case 4:
                    data.InsertRange(rng.Next(data.Count + 1), "\"\n,\t:=\r\0\xFF"u8.ToArray().Select(b => b).Take(rng.Next(1, 9)));
                    break;
                default:
                    if (rng.Next(20) == 0)
                    {
                        data = [.. RandomNumberGenerator.GetBytes(rng.Next(0, 512))];
                    }

                    break;
            }
        }

        return [.. data];
    }
#pragma warning restore CA5394
}
