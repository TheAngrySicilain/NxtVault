namespace Vault.Fuzz;

internal static class Program
{
    // Harnesses are added in Phase 4 (SharpFuzz). Until then there is nothing to fuzz.
    private static int Main()
    {
        Console.Error.WriteLine("No fuzz targets yet (Phase 4).");
        return 2;
    }
}
