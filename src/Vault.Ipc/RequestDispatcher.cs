using System.Security.Cryptography;
using System.Text.Json;
using Vault.Core.Crypto;
using Vault.Core.Model;

namespace Vault.Ipc;

/// <summary>
/// Handles decrypted requests (IPC_PROTOCOL §6) for one session. Enforces the origin rules on every
/// lookup and fill, never returns secrets from <c>logins</c>, and hands out per-session opaque
/// references instead of item ids.
/// </summary>
public sealed class RequestDispatcher(IIpcVaultBackend backend)
{
    public const int MaxLogins = 50;
    public const int MaxPasswordLength = 1024;
    private const int MaxRefs = 1000;

    private readonly Dictionary<string, Guid> _refs = new(StringComparer.Ordinal);

    public async Task<SecretBuffer> HandleAsync(SecretBuffer request)
    {
        ArgumentNullException.ThrowIfNull(request);
        var copy = request.ReadOnlySpan.ToArray();
        long id = 0;
        try
        {
            using var doc = Json.Parse(copy);
            var root = doc.RootElement;
            id = root.TryGetProperty("id", out var idElement) && idElement.TryGetInt64(out var n) ? n : 0;
            var type = Json.RequiredString(root, "type", 32);
            return type switch
            {
                "status" => await StatusAsync(id).ConfigureAwait(false),
                "logins" => await LoginsAsync(id, root).ConfigureAwait(false),
                "fill" => await FillAsync(id, root).ConfigureAwait(false),
                "save" => await SaveAsync(id, root).ConfigureAwait(false),
                "generate" => await GenerateAsync(id, root).ConfigureAwait(false),
                _ => Error(id, "bad_request"),
            };
        }
        catch (IpcProtocolException)
        {
            return Error(id, "bad_request");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(copy);
        }
    }

    private async Task<SecretBuffer> StatusAsync(long id)
    {
        var locked = await backend.IsLockedAsync().ConfigureAwait(false);
        return Ok(id, w => w.WriteBoolean("locked", locked));
    }

    private async Task<SecretBuffer> LoginsAsync(long id, JsonElement root)
    {
        if (OriginPolicy.ParseOrigin(Json.String(root, "origin", 300)) is not { } host)
        {
            return Error(id, "origin_not_allowed");
        }

        if (await backend.IsLockedAsync().ConfigureAwait(false))
        {
            return Error(id, "locked");
        }

        var matches = (await backend.WebLoginsAsync().ConfigureAwait(false))
            .Where(i => i.Payload is WebLogin w && OriginPolicy.Matches(w.Urls, host))
            .Take(MaxLogins)
            .ToList();

        return Ok(id, w =>
        {
            w.WriteStartArray("logins");
            foreach (var item in matches)
            {
                var login = (WebLogin)item.Payload;
                w.WriteStartObject();
                w.WriteString("ref", RefFor(item.Id));
                w.WriteString("title", login.Title);
                w.WriteString("username", login.Username ?? string.Empty);
                w.WriteEndObject();
            }

            w.WriteEndArray();
        });
    }

    private async Task<SecretBuffer> FillAsync(long id, JsonElement root)
    {
        if (OriginPolicy.ParseOrigin(Json.String(root, "origin", 300)) is not { } host)
        {
            return Error(id, "origin_not_allowed");
        }

        if (await backend.IsLockedAsync().ConfigureAwait(false))
        {
            return Error(id, "locked");
        }

        var reference = Json.RequiredString(root, "ref", 64);
        if (!_refs.TryGetValue(reference, out var itemId) || await backend.GetItemAsync(itemId).ConfigureAwait(false) is not { Payload: WebLogin login })
        {
            return Error(id, "not_found");
        }

        // Re-check at fill time: the item may have been edited since the lookup.
        if (login.Meta.DeletedAt is not null || !OriginPolicy.Matches(login.Urls, host))
        {
            return Error(id, "origin_not_allowed");
        }

        return Ok(id, w =>
        {
            w.WriteString("username", login.Username ?? string.Empty);
            w.WriteString("password", login.Password ?? string.Empty);
            if (!string.IsNullOrEmpty(login.TotpSecret))
            {
                w.WriteString("totp", login.TotpSecret);
            }
        });
    }

    private async Task<SecretBuffer> SaveAsync(long id, JsonElement root)
    {
        var origin = Json.String(root, "origin", 300);
        if (OriginPolicy.ParseOrigin(origin) is not { } host)
        {
            return Error(id, "origin_not_allowed");
        }

        if (await backend.IsLockedAsync().ConfigureAwait(false))
        {
            return Error(id, "locked");
        }

        var username = Json.String(root, "username") ?? string.Empty;
        var password = Json.RequiredString(root, "password", MaxPasswordLength);
        var title = Json.String(root, "title", 200);
        var newId = await backend.SaveWebLoginAsync(new WebLogin
        {
            Title = string.IsNullOrWhiteSpace(title) ? host : title.Trim(),
            Urls = [origin!],
            Username = username,
            Password = password,
        }).ConfigureAwait(false);
        return Ok(id, w => w.WriteString("ref", RefFor(newId)));
    }

    private async Task<SecretBuffer> GenerateAsync(long id, JsonElement root)
    {
        var length = Json.Int(root, "length") ?? 24;
        if (length is < 12 or > 128)
        {
            return Error(id, "bad_request");
        }

        var password = await backend.GeneratePasswordAsync(length).ConfigureAwait(false);
        return Ok(id, w => w.WriteString("password", password));
    }

    private string RefFor(Guid itemId)
    {
        foreach (var (key, value) in _refs)
        {
            if (value == itemId)
            {
                return key;
            }
        }

        if (_refs.Count >= MaxRefs)
        {
            _refs.Clear();
        }

        var reference = Convert.ToBase64String(RandomNumberGenerator.GetBytes(12)).Replace('+', '-').Replace('/', '_');
        _refs[reference] = itemId;
        return reference;
    }

    private static SecretBuffer Ok(long id, Action<Utf8JsonWriter> body) => Json.Write(w =>
    {
        w.WriteNumber("id", id);
        w.WriteBoolean("ok", true);
        body(w);
    });

    private static SecretBuffer Error(long id, string code) => Json.Write(w =>
    {
        w.WriteNumber("id", id);
        w.WriteBoolean("ok", false);
        w.WriteString("error", code);
    });
}
