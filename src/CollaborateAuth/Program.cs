using CollaborateAuth;
using Microsoft.IdentityModel.Tokens;
using StackExchange.Redis;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddOpenApi();

var redisConnectionString = builder.Configuration.GetConnectionString("Redis") ?? "localhost:6379";
builder.Services.AddSingleton<IConnectionMultiplexer>(_ => ConnectionMultiplexer.Connect(redisConnectionString));
builder.Services.AddSingleton<IDelegationPolicyStore, RedisDelegationPolicyStore>();
builder.Services.AddSingleton<TokenExchangeService>();

var app = builder.Build();

if (app.Environment.IsDevelopment())
{
    app.MapOpenApi();
    await RedisDelegationPolicyStore.SeedDemoDataAsync(app.Services.GetRequiredService<IConnectionMultiplexer>());
}

// RFC 8693 token exchange: swap a caller's token for one scoped to a specific user.
app.MapPost("/oauth2/token/exchange", async (TokenExchangeHttpRequest body, TokenExchangeService exchange, CancellationToken ct) =>
{
    var result = await exchange.ExchangeAsync(
        new TokenExchangeRequest(body.SubjectToken, body.TargetUserId, body.Scope, body.RequestedTokenType),
        ct);

    if (!result.Succeeded)
    {
        var status = result.Error switch
        {
            "access_denied" => StatusCodes.Status403Forbidden,
            "invalid_request" => StatusCodes.Status401Unauthorized,
            _ => StatusCodes.Status400BadRequest,
        };

        return Results.Json(new { error = result.Error, error_description = result.ErrorDescription }, statusCode: status);
    }

    return Results.Ok(new
    {
        access_token = result.AccessToken,
        issued_token_type = TokenExchangeService.TokenTypeAccessToken,
        token_type = "Bearer",
        expires_in = 300,
        scope = result.Scope,
    });
});

// Development-only: mints a caller token so the exchange endpoint can be exercised
// locally without a real identity provider. Never expose this outside Development.
if (app.Environment.IsDevelopment())
{
    app.MapPost("/dev/caller-token", (DevCallerTokenRequest body) =>
    {
        var now = DateTime.UtcNow;
        var token = new JwtSecurityToken(
            issuer: SigningKeys.Issuer,
            audience: SigningKeys.CallerAudience,
            claims:
            [
                new Claim(JwtRegisteredClaimNames.Sub, body.ClientId),
                new Claim("scope", body.Scope),
            ],
            notBefore: now,
            expires: now.AddMinutes(30),
            signingCredentials: new SigningCredentials(SigningKeys.CallerTokenKey, SecurityAlgorithms.HmacSha256));

        return Results.Ok(new { access_token = new JwtSecurityTokenHandler().WriteToken(token) });
    });
}

app.Run();

internal sealed record TokenExchangeHttpRequest(string? SubjectToken, string TargetUserId, string? Scope, string? RequestedTokenType);

internal sealed record DevCallerTokenRequest(string ClientId, string Scope);

public partial class Program;
