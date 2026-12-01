using System.Diagnostics;
using SharpFuzz;
using Vault.Import;
using Vault.Import.Ssh;
using Vault.Import.Text;

namespace Vault.Fuzz;

/// <summary>
/// Fuzz entry point. Contract under test: every parser either succeeds or throws
/// <see cref="ImportFormatException"/>. Any other exception, hang or crash is a bug.
/// <code>
///   Vault.Fuzz &lt;target&gt;                         libFuzzer mode (instrumented, see docs/FUZZING.md)
///   Vault.Fuzz &lt;target&gt; --smoke &lt;seconds&gt; &lt;corpus-dir&gt;   uninstrumented mutation loop
/// </code>
/// </summary>
internal static class Program
{
    private static readonly string[] s_targets = ["csv", "txt", "keyvalue", "xlsx", "sshkey", "sshconfig", "ipcframe", "origin"];

    private static int Main(string[] args)
    {
        if (args.Length == 0 || !s_targets.Contains(args[0]))
        {
            Console.Error.WriteLine("Usage: Vault.Fuzz <" + string.Join('|', s_targets) + "> [--smoke <seconds> <corpus-dir>]");
            return 2;
        }

        var target = args[0];
        if (args.Length >= 4 && args[1] == "--smoke")
        {
            return Smoke(target, TimeSpan.FromSeconds(int.Parse(args[2], System.Globalization.CultureInfo.InvariantCulture)), args[3]);
        }

        Fuzzer.LibFuzzer.Run(span => Run(target, span.ToArray()));
        return 0;
    }

    internal static void Run(string target, byte[] input)
    {
        try
        {
            switch (target)
            {
                case "csv":
                    TableReader.Read(input, "fuzz.csv");
                    break;
                case "txt":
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
                case "ipcframe":
                    // Pre-session frame handling must never throw: it answers or closes.
                    new Vault.Ipc.IpcConnection(new OneFrame(input), new NoVault(), new NoPairings(), new NoApprover(), new Vault.Ipc.PairingGate(TimeProvider.System))
                        .RunAsync(CancellationToken.None).GetAwaiter().GetResult();
                    break;
                case "origin":
                    var text = System.Text.Encoding.UTF8.GetString(input);
                    if (Vault.Ipc.OriginPolicy.ParseOrigin(text) is { } host)
                    {
                        Vault.Ipc.OriginPolicy.Matches([text, "https://" + host], host);
                    }

                    Vault.Ipc.OriginPolicy.Matches([text], "example.com");
                    Vault.Ipc.PublicSuffixList.Default.GetRegistrableDomain(text);
                    break;
            }
        }
        catch (ImportFormatException)
        {
            // Expected for invalid input.
        }
    }

    private sealed class OneFrame(byte[] frame) : Vault.Ipc.IFrameTransport
    {
        private bool _sent;

        public Task<byte[]?> ReceiveAsync(CancellationToken cancellationToken)
        {
            var result = _sent || frame.Length == 0 ? null : frame;
            _sent = true;
            return Task.FromResult(result);
        }

        public Task SendAsync(byte[] payload, CancellationToken cancellationToken) => Task.CompletedTask;
    }

    private sealed class NoVault : Vault.Ipc.IIpcVaultBackend
    {
        public Task<bool> IsLockedAsync() => Task.FromResult(true);

        public Task<IReadOnlyList<Vault.Core.Model.VaultItem>> WebLoginsAsync() => Task.FromResult<IReadOnlyList<Vault.Core.Model.VaultItem>>([]);

        public Task<Vault.Core.Model.VaultItem?> GetItemAsync(Guid id) => Task.FromResult<Vault.Core.Model.VaultItem?>(null);

        public Task<Guid> SaveWebLoginAsync(Vault.Core.Model.WebLogin login) => Task.FromResult(Guid.Empty);

        public Task<string> GeneratePasswordAsync(int length) => Task.FromResult(string.Empty);
    }

    private sealed class NoPairings : Vault.Ipc.IPairingStore
    {
        public Vault.Core.Crypto.SecretBuffer? Load(ReadOnlySpan<byte> pairingId) => null;

        public void Save(ReadOnlySpan<byte> pairingId, Vault.Core.Crypto.SecretBuffer pairingKey)
        {
        }

        public void Delete(ReadOnlySpan<byte> pairingId)
        {
        }

        public IReadOnlyList<Vault.Ipc.PairingInfo> List() => [];
    }

    private sealed class NoApprover : Vault.Ipc.IPairingApprover
    {
        public Task<bool> ApproveAsync(string code, CancellationToken cancellationToken) => Task.FromResult(false);
    }

    private static int Smoke(string target, TimeSpan duration, string corpusDir)
    {
        var seeds = Directory.Exists(corpusDir)
            ? Directory.EnumerateFiles(corpusDir, "*", SearchOption.AllDirectories).Select(File.ReadAllBytes).ToList()
            : [];
        if (seeds.Count == 0)
        {
            seeds.Add([]);
        }

        var rng = new Random();
        var stopwatch = Stopwatch.StartNew();
        long executions = 0;
        while (stopwatch.Elapsed < duration)
        {
            var input = Mutate(seeds[rng.Next(seeds.Count)], rng);
            var started = stopwatch.Elapsed;
            try
            {
                Run(target, input);
            }
            catch (Exception ex)
            {
                var crash = Path.Combine(AppContext.BaseDirectory, $"crash-{target}-{executions}.bin");
                File.WriteAllBytes(crash, input);
                Console.Error.WriteLine($"CRASH {target}: {ex.GetType().FullName} after {executions} executions; input saved to {crash}");
                return 1;
            }

            if (stopwatch.Elapsed - started > TimeSpan.FromSeconds(5))
            {
                var slow = Path.Combine(AppContext.BaseDirectory, $"slow-{target}-{executions}.bin");
                File.WriteAllBytes(slow, input);
                Console.Error.WriteLine($"SLOW {target}: one input took over 5 s; saved to {slow}");
                return 1;
            }

            executions++;
        }

        Console.WriteLine($"{target}: {executions} executions in {duration.TotalSeconds:0} s, no crashes.");
        return 0;
    }

    // Truncating casts are intentional here; the repo builds with checked arithmetic.
    private static byte[] Mutate(byte[] seed, Random rng) => unchecked(MutateCore(seed, rng));

    private static byte[] MutateCore(byte[] seed, Random rng)
    {
        var data = new List<byte>(seed);
        for (var op = rng.Next(1, 16); op > 0; op--)
        {
            switch (rng.Next(7))
            {
                case 0 when data.Count > 0:
                    data[rng.Next(data.Count)] ^= (byte)(1 << rng.Next(8));
                    break;
                case 1:
                    data.Insert(rng.Next(data.Count + 1), (byte)rng.Next(256));
                    break;
                case 2 when data.Count > 0:
                    var at = rng.Next(data.Count);
                    data.RemoveRange(at, Math.Min(rng.Next(1, 128), data.Count - at));
                    break;
                case 3 when data.Count > 0:
                    var start = rng.Next(data.Count);
                    var length = Math.Min(rng.Next(1, 256), data.Count - start);
                    data.InsertRange(rng.Next(data.Count), data.GetRange(start, length));
                    break;
                case 4:
                    byte[] tokens = [(byte)'"', (byte)',', (byte)'\n', (byte)'\r', (byte)'\t', (byte)':', (byte)'=', 0, 0xFF, 0xFE, 0xEF, 0xBB, 0xBF];
                    data.Insert(rng.Next(data.Count + 1), tokens[rng.Next(tokens.Length)]);
                    break;
                case 5 when data.Count >= 4:
                    var pos = rng.Next(data.Count - 3);
                    var value = rng.Next(4) switch { 0 => 0u, 1 => uint.MaxValue, 2 => 0x7FFFFFFFu, _ => (uint)rng.Next() };
                    data[pos] = unchecked((byte)(value >> 24));
                    data[pos + 1] = unchecked((byte)(value >> 16));
                    data[pos + 2] = unchecked((byte)(value >> 8));
                    data[pos + 3] = unchecked((byte)value);
                    break;
                default:
                    if (data.Count > 0)
                    {
                        data[rng.Next(data.Count)] = (byte)rng.Next(256);
                    }

                    break;
            }
        }

        return [.. data];
    }
}
