namespace Vault.NativeHost;

internal static class Program
{
    // stdout is the native-messaging channel to the browser: never write diagnostics to it.
    // Not implemented until Phase 5; exit non-zero so the browser sees a clean disconnect.
    private static int Main() => 1;
}
