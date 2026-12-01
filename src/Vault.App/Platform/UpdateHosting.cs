using System.Net;
using System.Reflection;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Vault.Presentation.Services;
using Vault.Presentation.ViewModels;

namespace Vault.App.Platform;

/// <summary>
/// Wires the opt-in update check (PLAN.md Phase 7). The feed URL and Ed25519 public key come from
/// build properties (<c>NxtVaultUpdateManifestUrl</c>, <c>NxtVaultUpdatePublicKey</c>) set by the
/// release workflow; development builds have neither, so checks are unavailable.
/// </summary>
internal static class UpdateHosting
{
    // One client for the app's lifetime (never disposed on purpose).
    private static readonly HttpClient s_client = CreateClient();

    public static void Configure(VaultSessionService session)
    {
        var assembly = typeof(UpdateHosting).Assembly;
        session.AppVersion = assembly.GetName().Version ?? new Version(0, 0, 0);
        session.Updates = new UpdateChecker(s_client, ReadFeed(assembly));
    }

    /// <summary>Startup check, only if the user turned it on. Shows a dialog only when a signed newer version exists.</summary>
    public static async Task CheckAtStartupAsync(VaultSessionService session, Window window)
    {
        if (session.Updates is null || !session.Settings.CheckForUpdates)
        {
            return;
        }

        var result = await session.Updates.CheckAsync(session.AppVersion, enabled: true, CancellationToken.None).ConfigureAwait(true);
        if (result.Outcome != UpdateCheckOutcome.UpdateAvailable || window.Content?.XamlRoot is null)
        {
            return;
        }

        var dialog = new ContentDialog
        {
            XamlRoot = window.Content.XamlRoot,
            Title = "An update is available",
            Content = new TextBlock { Text = SettingsViewModel.DescribeUpdate(result), TextWrapping = TextWrapping.Wrap, IsTextSelectionEnabled = true },
            CloseButtonText = "OK",
        };
        try
        {
            await dialog.ShowAsync();
        }
        catch (InvalidOperationException)
        {
            // Another dialog is open; the result is also available under Settings › Check now.
        }
    }

    private static HttpClient CreateClient()
    {
        SocketsHttpHandler? handler = new()
        {
            UseCookies = false,
            // GitHub release downloads redirect to a CDN. Safe: trust comes from the Ed25519 signature,
            // and HttpClient never follows an https → http downgrade.
            AllowAutoRedirect = true,
            MaxAutomaticRedirections = 3,
            AutomaticDecompression = DecompressionMethods.None,
            ConnectTimeout = TimeSpan.FromSeconds(10),
        };
        try
        {
            var client = new HttpClient(handler, disposeHandler: true) { Timeout = TimeSpan.FromSeconds(15) };
            handler = null; // owned by the client
            client.DefaultRequestHeaders.UserAgent.ParseAdd("NxtVault-UpdateCheck/1");
            return client;
        }
        finally
        {
            handler?.Dispose();
        }
    }

    private static UpdateFeed ReadFeed(Assembly assembly)
    {
        string? Meta(string key) => assembly.GetCustomAttributes<AssemblyMetadataAttribute>().FirstOrDefault(a => a.Key == key)?.Value;
        var url = Meta("NxtVaultUpdateManifestUrl");
        var key = Meta("NxtVaultUpdatePublicKey");
        if (string.IsNullOrWhiteSpace(url) || string.IsNullOrWhiteSpace(key) || !Uri.TryCreate(url, UriKind.Absolute, out var uri))
        {
            return UpdateFeed.None;
        }

        try
        {
            return new UpdateFeed(uri, Convert.FromBase64String(key));
        }
        catch (FormatException)
        {
            return UpdateFeed.None;
        }
    }
}
