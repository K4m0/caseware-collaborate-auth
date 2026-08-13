using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.IdentityModel.Tokens;
using StackExchange.Redis;
using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Text.Json;
using Testcontainers.Redis;

namespace CollaborateAuth.Tests;

/// <summary>
/// Integration tests: the real HTTP endpoint against a real Redis instance
/// (via Testcontainers), covering the wiring the unit tests cannot — endpoint
/// routing, status-code mapping, the JSON contract, and RedisDelegationPolicyStore.
/// </summary>
public sealed class TokenExchangeEndpointTests : IAsyncLifetime
{
    private RedisContainer _redis = null!;
    private WebApplicationFactory<Program> _factory = null!;
    private HttpClient _client = null!;

    public async Task InitializeAsync()
    {
        _redis = new RedisBuilder("valkey/valkey:9.1").Build();
        await _redis.StartAsync();

        _factory = new WebApplicationFactory<Program>().WithWebHostBuilder(builder =>
        {
            builder.UseSetting("ConnectionStrings:Redis", _redis.GetConnectionString());
            builder.UseEnvironment("Development"); // seeds the demo delegation grants
        });
        _client = _factory.CreateClient();
    }

    public async Task DisposeAsync()
    {
        _client.Dispose();
        await _factory.DisposeAsync();
        await _redis.DisposeAsync();
    }

    private static string CallerToken(string clientId, string scope)
    {
        var now = DateTime.UtcNow;
        var token = new JwtSecurityToken(
            issuer: SigningKeys.Issuer,
            audience: SigningKeys.CallerAudience,
            claims: [new Claim(JwtRegisteredClaimNames.Sub, clientId), new Claim("scope", scope)],
            notBefore: now.AddMinutes(-1),
            expires: now.AddMinutes(30),
            signingCredentials: new SigningCredentials(SigningKeys.CallerTokenKey, SecurityAlgorithms.HmacSha256));

        return new JwtSecurityTokenHandler().WriteToken(token);
    }

    private Task<HttpResponseMessage> ExchangeAsync(string? subjectToken, string targetUserId, string? scope) =>
        _client.PostAsJsonAsync("/oauth2/token/exchange", new
        {
            subjectToken,
            targetUserId,
            scope,
        });

    [Fact]
    public async Task Exchange_succeeds_and_returns_the_oauth_response_contract()
    {
        var response = await ExchangeAsync(
            CallerToken("firm-integrations-app", "engagement:read"), "user-42", "engagement:read");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var body = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("urn:ietf:params:oauth:token-type:access_token", body.GetProperty("issued_token_type").GetString());
        Assert.Equal("Bearer", body.GetProperty("token_type").GetString());
        Assert.Equal(300, body.GetProperty("expires_in").GetInt32());
        Assert.Equal("engagement:read", body.GetProperty("scope").GetString());

        var issued = new JwtSecurityTokenHandler().ReadJwtToken(body.GetProperty("access_token").GetString());
        Assert.Equal("user-42", issued.Subject);
        Assert.Contains("firm-integrations-app", issued.Claims.Single(c => c.Type == "act").Value);
    }

    [Fact]
    public async Task Exchange_reads_the_delegation_grant_from_redis()
    {
        // Grant written directly to Redis, not through any application seam —
        // proves RedisDelegationPolicyStore reads what the store contract promises.
        var mux = await ConnectionMultiplexer.ConnectAsync(_redis.GetConnectionString());
        await mux.GetDatabase().StringSetAsync("delegation:acceptance-client:user-detached", "docs:read");

        var response = await ExchangeAsync(
            CallerToken("acceptance-client", "docs:read"), "user-detached", "docs:read");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task Revoking_the_grant_in_redis_rejects_the_next_exchange_immediately()
    {
        var callerToken = CallerToken("firm-integrations-app", "engagement:read");

        var before = await ExchangeAsync(callerToken, "user-42", "engagement:read");
        Assert.Equal(HttpStatusCode.OK, before.StatusCode);

        var mux = await ConnectionMultiplexer.ConnectAsync(_redis.GetConnectionString());
        await mux.GetDatabase().KeyDeleteAsync("delegation:firm-integrations-app:user-42");

        var after = await ExchangeAsync(callerToken, "user-42", "engagement:read");
        Assert.Equal(HttpStatusCode.Forbidden, after.StatusCode);
    }

    [Fact]
    public async Task Missing_grant_maps_to_403_with_oauth_error_body()
    {
        var response = await ExchangeAsync(
            CallerToken("firm-integrations-app", "engagement:read"), "user-999", "engagement:read");

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("access_denied", body.GetProperty("error").GetString());
    }

    [Fact]
    public async Task Scope_outside_the_grant_maps_to_400()
    {
        var response = await ExchangeAsync(
            CallerToken("firm-integrations-app", "engagement:read financials:write"), "user-42", "financials:write");

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("invalid_scope", body.GetProperty("error").GetString());
    }

    [Fact]
    public async Task Invalid_caller_token_maps_to_401()
    {
        var response = await ExchangeAsync("not-a-jwt", "user-42", "engagement:read");

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("invalid_request", body.GetProperty("error").GetString());
    }
}
