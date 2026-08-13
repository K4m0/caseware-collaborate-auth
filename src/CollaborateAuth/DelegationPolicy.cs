using StackExchange.Redis;

namespace CollaborateAuth;

/// <summary>
/// Answers "is this client allowed to act on behalf of this user, with this scope?"
/// This is the fast-path policy-decision-point (PDP) described in PLAN.md: the
/// permissions/delegation source of truth lives in Collaborate's own DB, and this
/// store is the cache-first read path that avoids a DB round-trip per exchange.
/// A DB-side change (granting/revoking delegation) is expected to publish an
/// invalidation/update here so revocation lands in seconds, not on token expiry.
/// </summary>
public interface IDelegationPolicyStore
{
    Task<DelegationGrant?> FindGrantAsync(string clientId, string targetUserId, CancellationToken ct = default);
}

public sealed record DelegationGrant(string ClientId, string TargetUserId, string[] AllowedScopes);

/// <summary>
/// Redis/Valkey-backed implementation. Keys are seeded on startup to simulate rows
/// that would normally arrive via a DB change-event (outbox/CDC) rather than being
/// read through the database on every request.
/// </summary>
public sealed class RedisDelegationPolicyStore(IConnectionMultiplexer redis) : IDelegationPolicyStore
{
    private static string Key(string clientId, string targetUserId) => $"delegation:{clientId}:{targetUserId}";

    public async Task<DelegationGrant?> FindGrantAsync(string clientId, string targetUserId, CancellationToken ct = default)
    {
        var db = redis.GetDatabase();
        var value = await db.StringGetAsync(Key(clientId, targetUserId));
        if (value.IsNullOrEmpty)
        {
            return null;
        }

        var scopes = value.ToString().Split(' ', StringSplitOptions.RemoveEmptyEntries);
        return new DelegationGrant(clientId, targetUserId, scopes);
    }

    public static async Task SeedDemoDataAsync(IConnectionMultiplexer redis)
    {
        var db = redis.GetDatabase();
        // client "firm-integrations-app" is allowed to act for user "user-42",
        // but only within the "engagement:read" scope.
        await db.StringSetAsync(Key("firm-integrations-app", "user-42"), "engagement:read");
        // internal service "notification-service" may act for "user-7" to post comments.
        await db.StringSetAsync(Key("notification-service", "user-7"), "comments:write engagement:read");
    }
}

/// <summary>In-memory fake for unit tests — no live Redis dependency required to test business logic.</summary>
public sealed class InMemoryDelegationPolicyStore : IDelegationPolicyStore
{
    private readonly Dictionary<string, DelegationGrant> _grants = new();

    public void Seed(string clientId, string targetUserId, params string[] allowedScopes) =>
        _grants[$"{clientId}:{targetUserId}"] = new DelegationGrant(clientId, targetUserId, allowedScopes);

    public void Revoke(string clientId, string targetUserId) => _grants.Remove($"{clientId}:{targetUserId}");

    public Task<DelegationGrant?> FindGrantAsync(string clientId, string targetUserId, CancellationToken ct = default) =>
        Task.FromResult(_grants.GetValueOrDefault($"{clientId}:{targetUserId}"));
}
