using System.Net;
using Vault.Core.Model;

namespace Vault.Core.Search;

/// <summary>One search result: an item, and whether it matched directly or through a linked host.</summary>
public sealed record SearchHit(Guid ItemId, Guid? ViaHostId);

/// <summary>An IP/range that appears on more than one host or item.</summary>
public sealed record DuplicateAddress(string Value, IReadOnlyList<Guid> HostIds, IReadOnlyList<Guid> ItemIds);

/// <summary>
/// In-memory search over decrypted items and hosts (PLAN.md §2.2, §3.2). Built after unlock and
/// cleared on lock; it never touches disk. Free text matches titles, URLs, usernames, hostnames
/// and labels (never secret fields). A query that parses as an IP finds exact matches and ranges
/// containing it; a CIDR query finds everything inside that range.
/// </summary>
public sealed class VaultIndex : IDisposable
{
    private readonly Dictionary<Guid, VaultItem> _items = [];
    private readonly Dictionary<Guid, Host> _hosts = [];
    private readonly Dictionary<Guid, HashSet<Guid>> _hostsByItem = [];
    private readonly Lock _gate = new();

    public int ItemCount
    {
        get
        {
            lock (_gate)
            {
                return _items.Count;
            }
        }
    }

    public void Upsert(VaultItem item)
    {
        ArgumentNullException.ThrowIfNull(item);
        lock (_gate)
        {
            _items[item.Id] = item;
        }
    }

    public void RemoveItem(Guid itemId)
    {
        lock (_gate)
        {
            _items.Remove(itemId);
            _hostsByItem.Remove(itemId);
        }
    }

    public void Upsert(Host host)
    {
        ArgumentNullException.ThrowIfNull(host);
        lock (_gate)
        {
            _hosts[host.Id] = host;
        }
    }

    public void RemoveHost(Guid hostId)
    {
        lock (_gate)
        {
            _hosts.Remove(hostId);
            foreach (var set in _hostsByItem.Values)
            {
                set.Remove(hostId);
            }
        }
    }

    public void Link(Guid itemId, Guid hostId)
    {
        lock (_gate)
        {
            if (!_hostsByItem.TryGetValue(itemId, out var set))
            {
                _hostsByItem[itemId] = set = [];
            }

            set.Add(hostId);
        }
    }

    public void Unlink(Guid itemId, Guid hostId)
    {
        lock (_gate)
        {
            if (_hostsByItem.TryGetValue(itemId, out var set))
            {
                set.Remove(hostId);
            }
        }
    }

    public IReadOnlyList<Guid> HostsForItem(Guid itemId)
    {
        lock (_gate)
        {
            return _hostsByItem.TryGetValue(itemId, out var set) ? [.. set] : [];
        }
    }

    public IReadOnlyList<Guid> ItemsForHost(Guid hostId)
    {
        lock (_gate)
        {
            return [.. _hostsByItem.Where(kv => kv.Value.Contains(hostId)).Select(kv => kv.Key)];
        }
    }

    /// <summary>
    /// Free text, single IP, or CIDR. Deleted items are excluded unless <paramref name="includeDeleted"/>.
    /// </summary>
    public IReadOnlyList<SearchHit> Search(string query, bool includeDeleted = false)
    {
        ArgumentNullException.ThrowIfNull(query);
        query = query.Trim();
        if (query.Length == 0)
        {
            return [];
        }

        if (IpEntry.TryParse(query, out var ip))
        {
            return ip.IsRange ? FindInNetwork(ip.Network!.Value, includeDeleted) : FindByAddress(ip.Address!, includeDeleted);
        }

        lock (_gate)
        {
            var hits = new List<SearchHit>();
            var matchingHosts = _hosts.Values
                .Where(h => Contains(h.Label, query) || Contains(h.Hostname, query) || Contains(h.Environment, query))
                .Select(h => h.Id)
                .ToHashSet();

            foreach (var item in VisibleItems(includeDeleted))
            {
                if (item.Payload.GetSearchableText().Any(t => Contains(t, query)) || item.Payload.Tags.Any(t => Contains(t, query)))
                {
                    hits.Add(new SearchHit(item.Id, null));
                    continue;
                }

                var viaHost = LinkedHosts(item.Id).FirstOrDefault(matchingHosts.Contains);
                if (viaHost != Guid.Empty)
                {
                    hits.Add(new SearchHit(item.Id, viaHost));
                }
            }

            return hits;
        }
    }

    /// <summary>Items whose own addresses, or whose linked hosts' addresses, equal or contain <paramref name="address"/>.</summary>
    public IReadOnlyList<SearchHit> FindByAddress(IPAddress address, bool includeDeleted = false)
    {
        ArgumentNullException.ThrowIfNull(address);
        return Find(entry => entry.Matches(address), includeDeleted);
    }

    /// <summary>Items with any address (direct or via a host) inside <paramref name="network"/>.</summary>
    public IReadOnlyList<SearchHit> FindInNetwork(IPNetwork network, bool includeDeleted = false) =>
        Find(entry => entry.IsWithin(network), includeDeleted);

    /// <summary>Hosts with any address equal to or inside the query.</summary>
    public IReadOnlyList<Guid> FindHosts(string query)
    {
        if (!IpEntry.TryParse(query, out var ip))
        {
            return [];
        }

        lock (_gate)
        {
            return [.. _hosts.Values
                .Where(h => h.Addresses.Any(a => ip.IsRange ? a.IsWithin(ip.Network!.Value) : a.Matches(ip.Address!)))
                .Select(h => h.Id)];
        }
    }

    /// <summary>The same normalized address on more than one host/item (duplicate-IP warning).</summary>
    public IReadOnlyList<DuplicateAddress> FindDuplicateAddresses()
    {
        lock (_gate)
        {
            var hostsByValue = _hosts.Values
                .SelectMany(h => h.Addresses.Select(a => (a.Value, h.Id)))
                .GroupBy(x => x.Value, StringComparer.Ordinal)
                .ToDictionary(g => g.Key, g => g.Select(x => x.Id).Distinct().ToList(), StringComparer.Ordinal);
            var itemsByValue = VisibleItems(includeDeleted: false)
                .SelectMany(i => i.Payload.GetDirectAddresses().Select(a => (a.Value, i.Id)))
                .GroupBy(x => x.Value, StringComparer.Ordinal)
                .ToDictionary(g => g.Key, g => g.Select(x => x.Id).Distinct().ToList(), StringComparer.Ordinal);

            return [.. hostsByValue.Keys.Union(itemsByValue.Keys, StringComparer.Ordinal)
                .Select(v => new DuplicateAddress(
                    v,
                    hostsByValue.GetValueOrDefault(v) ?? [],
                    itemsByValue.GetValueOrDefault(v) ?? []))
                .Where(d => d.HostIds.Count + d.ItemIds.Count > 1)
                .OrderBy(d => d.Value, StringComparer.Ordinal)];
        }
    }

    /// <summary>Drops every decrypted value. Called on lock.</summary>
    public void Clear()
    {
        lock (_gate)
        {
            _items.Clear();
            _hosts.Clear();
            _hostsByItem.Clear();
        }
    }

    public void Dispose() => Clear();

    private List<SearchHit> Find(Func<IpEntry, bool> predicate, bool includeDeleted)
    {
        lock (_gate)
        {
            var hits = new List<SearchHit>();
            foreach (var item in VisibleItems(includeDeleted))
            {
                if (item.Payload.GetDirectAddresses().Any(predicate))
                {
                    hits.Add(new SearchHit(item.Id, null));
                    continue;
                }

                foreach (var hostId in LinkedHosts(item.Id))
                {
                    if (_hosts.TryGetValue(hostId, out var host) && host.Addresses.Any(predicate))
                    {
                        hits.Add(new SearchHit(item.Id, hostId));
                        break;
                    }
                }
            }

            return hits;
        }
    }

    private IEnumerable<VaultItem> VisibleItems(bool includeDeleted) =>
        _items.Values.Where(i => includeDeleted || i.Payload.Meta.DeletedAt is null);

    private HashSet<Guid> LinkedHosts(Guid itemId) =>
        _hostsByItem.TryGetValue(itemId, out var set) ? set : [];

    private static bool Contains(string? haystack, string needle) =>
        haystack is not null && haystack.Contains(needle, StringComparison.OrdinalIgnoreCase);
}
