using CollaborateAuth;
using Microsoft.IdentityModel.Tokens;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;

namespace CollaborateAuth.Tests;

public class TokenExchangeServiceTests
{
    private const string ClientId = "firm-integrations-app";
    private const string TargetUserId = "user-42";

    private static TokenExchangeService BuildService(out InMemoryDelegationPolicyStore store, params string[] delegatedScopes)
    {
        store = new InMemoryDelegationPolicyStore();
        store.Seed(ClientId, TargetUserId, delegatedScopes);
        return new TokenExchangeService(store);
    }

    private static string CallerToken(string scope, string clientId = ClientId, TimeSpan? lifetime = null, string? audience = null)
    {
        var now = DateTime.UtcNow;
        var expires = now.Add(lifetime ?? TimeSpan.FromMinutes(30));
        var notBefore = expires < now ? expires.AddMinutes(-1) : now.AddMinutes(-1);
        var token = new JwtSecurityToken(
            issuer: SigningKeys.Issuer,
            audience: audience ?? SigningKeys.CallerAudience,
            claims: [new Claim(JwtRegisteredClaimNames.Sub, clientId), new Claim("scope", scope)],
            notBefore: notBefore,
            expires: expires,
            signingCredentials: new SigningCredentials(SigningKeys.CallerTokenKey, SecurityAlgorithms.HmacSha256));

        return new JwtSecurityTokenHandler().WriteToken(token);
    }

    [Fact]
    public async Task Issues_token_whose_subject_is_the_target_user_not_the_caller()
    {
        var service = BuildService(out _, "engagement:read");
        var request = new TokenExchangeRequest(CallerToken("engagement:read"), TargetUserId, "engagement:read", null);

        var result = await service.ExchangeAsync(request);

        Assert.True(result.Succeeded);
        var issued = new JwtSecurityTokenHandler().ReadJwtToken(result.AccessToken);
        Assert.Equal(TargetUserId, issued.Subject);
    }

    [Fact]
    public async Task Records_the_calling_client_in_the_act_claim_for_audit()
    {
        var service = BuildService(out _, "engagement:read");
        var request = new TokenExchangeRequest(CallerToken("engagement:read"), TargetUserId, "engagement:read", null);

        var result = await service.ExchangeAsync(request);

        var issued = new JwtSecurityTokenHandler().ReadJwtToken(result.AccessToken);
        var act = issued.Claims.Single(c => c.Type == "act").Value;
        Assert.Contains(ClientId, act);
    }

    [Fact]
    public async Task Issued_token_is_scoped_to_downstream_audience_and_expires_quickly()
    {
        var service = BuildService(out _, "engagement:read");
        var request = new TokenExchangeRequest(CallerToken("engagement:read"), TargetUserId, "engagement:read", null);

        var result = await service.ExchangeAsync(request);

        var issued = new JwtSecurityTokenHandler().ReadJwtToken(result.AccessToken);
        Assert.Contains(SigningKeys.DownstreamAudience, issued.Audiences);
        Assert.True(issued.ValidTo - DateTime.UtcNow <= TimeSpan.FromMinutes(5));
    }

    [Fact]
    public async Task Defaults_to_the_delegated_scopes_when_none_requested()
    {
        var service = BuildService(out _, "engagement:read", "comments:write");
        var request = new TokenExchangeRequest(CallerToken("engagement:read comments:write"), TargetUserId, null, null);

        var result = await service.ExchangeAsync(request);

        Assert.True(result.Succeeded);
        Assert.Equal("engagement:read comments:write", result.Scope);
    }

    [Fact]
    public async Task Rejects_scope_outside_the_delegation_grant()
    {
        var service = BuildService(out _, "engagement:read");
        var request = new TokenExchangeRequest(CallerToken("engagement:read financials:write"), TargetUserId, "financials:write", null);

        var result = await service.ExchangeAsync(request);

        Assert.False(result.Succeeded);
        Assert.Equal("invalid_scope", result.Error);
    }

    [Fact]
    public async Task Rejects_scope_the_caller_does_not_itself_hold()
    {
        // The delegation allows it, but the caller's own token never carried the scope —
        // privilege must only ever narrow across an exchange.
        var service = BuildService(out _, "engagement:read", "comments:write");
        var request = new TokenExchangeRequest(CallerToken("engagement:read"), TargetUserId, "comments:write", null);

        var result = await service.ExchangeAsync(request);

        Assert.False(result.Succeeded);
        Assert.Equal("invalid_scope", result.Error);
    }

    [Fact]
    public async Task Rejects_when_no_delegation_grant_exists()
    {
        var service = BuildService(out _, "engagement:read");
        var request = new TokenExchangeRequest(CallerToken("engagement:read"), "user-999", "engagement:read", null);

        var result = await service.ExchangeAsync(request);

        Assert.False(result.Succeeded);
        Assert.Equal("access_denied", result.Error);
    }

    [Fact]
    public async Task Rejects_after_the_grant_is_revoked_even_though_caller_token_stays_valid()
    {
        var service = BuildService(out var store, "engagement:read");
        var callerToken = CallerToken("engagement:read");
        Assert.True((await service.ExchangeAsync(new TokenExchangeRequest(callerToken, TargetUserId, "engagement:read", null))).Succeeded);

        store.Revoke(ClientId, TargetUserId);

        var afterRevocation = await service.ExchangeAsync(new TokenExchangeRequest(callerToken, TargetUserId, "engagement:read", null));

        Assert.False(afterRevocation.Succeeded);
        Assert.Equal("access_denied", afterRevocation.Error);
    }

    [Fact]
    public async Task Rejects_an_expired_caller_token()
    {
        var service = BuildService(out _, "engagement:read");
        var expired = CallerToken("engagement:read", lifetime: TimeSpan.FromMinutes(-5));
        var request = new TokenExchangeRequest(expired, TargetUserId, "engagement:read", null);

        var result = await service.ExchangeAsync(request);

        Assert.False(result.Succeeded);
        Assert.Equal("invalid_request", result.Error);
    }

    [Fact]
    public async Task Rejects_a_caller_token_issued_for_another_audience()
    {
        var service = BuildService(out _, "engagement:read");
        var wrongAudience = CallerToken("engagement:read", audience: "some-other-api");
        var request = new TokenExchangeRequest(wrongAudience, TargetUserId, "engagement:read", null);

        var result = await service.ExchangeAsync(request);

        Assert.False(result.Succeeded);
        Assert.Equal("invalid_request", result.Error);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("not-a-jwt")]
    public async Task Rejects_a_missing_or_malformed_caller_token(string? subjectToken)
    {
        var service = BuildService(out _, "engagement:read");
        var request = new TokenExchangeRequest(subjectToken, TargetUserId, "engagement:read", null);

        var result = await service.ExchangeAsync(request);

        Assert.False(result.Succeeded);
        Assert.Equal("invalid_request", result.Error);
    }

    [Fact]
    public async Task Rejects_an_unsupported_requested_token_type()
    {
        var service = BuildService(out _, "engagement:read");
        var request = new TokenExchangeRequest(CallerToken("engagement:read"), TargetUserId, "engagement:read", "urn:ietf:params:oauth:token-type:saml2");

        var result = await service.ExchangeAsync(request);

        Assert.False(result.Succeeded);
        Assert.Equal("unsupported_token_type", result.Error);
    }
}
