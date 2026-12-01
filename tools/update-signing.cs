#:project ../src/Vault.Core/Vault.Core.csproj
#:property PublishAot=false
// Release tooling for the opt-in update check (CRYPTO_SPEC §15). Never shipped.
//
//   dotnet run tools/update-signing.cs -- keygen
//       Prints a new Ed25519 key pair. Put the PRIVATE key only in the CI secret
//       NXTVAULT_UPDATE_SIGNING_KEY; put the PUBLIC key in the repository variable
//       NXTVAULT_UPDATE_PUBLIC_KEY (it is compiled into the app).
//
//   dotnet run tools/update-signing.cs -- manifest <version> <download-url> <file-to-hash> <out.json>
//       Writes the manifest JSON (sha256 of the MSI/EXE) and, if NXTVAULT_UPDATE_SIGNING_KEY is set,
//       <out.json>.sig (Base64 Ed25519 signature) next to it.
using System.Security.Cryptography;
using System.Text;
using NSec.Cryptography;
using Vault.Core.Updates;

if (args.Length >= 1 && args[0] == "keygen")
{
    var parameters = new KeyCreationParameters { ExportPolicy = KeyExportPolicies.AllowPlaintextExport };
    using var key = Key.Create(SignatureAlgorithm.Ed25519, in parameters);
    Console.WriteLine("PRIVATE (CI secret NXTVAULT_UPDATE_SIGNING_KEY, never commit): " + Convert.ToBase64String(key.Export(KeyBlobFormat.RawPrivateKey)));
    Console.WriteLine("PUBLIC  (repo variable NXTVAULT_UPDATE_PUBLIC_KEY):            " + Convert.ToBase64String(key.PublicKey.Export(KeyBlobFormat.RawPublicKey)));
    return 0;
}

if (args.Length == 5 && args[0] == "manifest")
{
    var (version, url, file, output) = (args[1], args[2], args[3], args[4]);
    if (!Version.TryParse(version, out _) || !url.StartsWith("https://", StringComparison.Ordinal))
    {
        Console.Error.WriteLine("version must be like 1.2.3 and url must be https://");
        return 2;
    }

    var sha = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(file))).ToLowerInvariant();
    var json = $$"""{"product":"NxtVault","version":"{{version}}","url":"{{url}}","sha256":"{{sha}}","published":"{{DateTimeOffset.UtcNow:yyyy-MM-ddTHH:mm:ssZ}}"}""";
    var bytes = Encoding.UTF8.GetBytes(json);
    File.WriteAllBytes(output, bytes);

    var secret = Environment.GetEnvironmentVariable("NXTVAULT_UPDATE_SIGNING_KEY");
    if (string.IsNullOrEmpty(secret))
    {
        Console.WriteLine($"Wrote {output} (unsigned: NXTVAULT_UPDATE_SIGNING_KEY not set).");
        return 0;
    }

    var privateKey = Convert.FromBase64String(secret);
    try
    {
        File.WriteAllText(output + ".sig", Convert.ToBase64String(UpdateVerifier.Sign(bytes, privateKey)));
    }
    finally
    {
        CryptographicOperations.ZeroMemory(privateKey);
    }

    Console.WriteLine($"Wrote {output} and {output}.sig");
    return 0;
}

Console.Error.WriteLine("usage: keygen | manifest <version> <https-url> <file> <out.json>");
return 2;
