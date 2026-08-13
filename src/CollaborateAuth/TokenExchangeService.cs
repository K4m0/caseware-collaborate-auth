using Microsoft.IdentityModel.Tokens;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;

namespace CollaborateAuth;

/// <summary>
/// RFC 8693 OAuth 2.0 Token Exchange, narrowed to Collaborate's on-behalf-of case.
/// Takes a caller's token (a client system, or an internal Collaborate service) plus a
/// target user, and mints a new token that is scoped down to what that user is allowed
/// to do — while recording the original caller in the <c>act</c> claim so the downstream
/// call stays attributable for audit.
///
/// Confused deputy is prevented by two rules enforced here:
///   1. The exchanged token's subject is the target USER, never the calling client, so a
///      downstream service can never mistake the client's own privilege for the user's.
///   2. The requested scope must be a subset of BOTH the caller's own scopes and the
///      delegation grant for that specific (client, user) pair — privilege can only ever
///      narrow across an exchange, never widen.
/// </summary>
public sealed class TokenExchangeService(IDelegationPolicyStore policyStore)
{
    public const string TokenTypeAccessToken = "urn:ietf:params:oauth:token-type:access_token";

    public async Task<TokenExchangeResult> ExchangeAsync(TokenExchangeRequest request, CancellationToken ct = default)
    {
        if (request.RequestedTokenType is not null && request.RequestedTokenType != TokenTypeAccessToken)
        {
            return TokenExchangeResult.Failure("unsupported_token_type", "Only access tokens can be issued.");
        }

        var callerPrincipal = ValidateCallerToken(request.SubjectToken);
        if (callerPrincipal is null)
        {
            return TokenExchangeResult.Failure("invalid_request", "Subject token is missing, expired, or not valid.");
        }

        var callerId = callerPrincipal.FindFirst(JwtRegisteredClaimNames.Sub)?.Value;
        if (string.IsNullOrWhiteSpace(callerId))
        {
            return TokenExchangeResult.Failure("invalid_request", "Subject token has no subject claim.");
        }

        var grant = await policyStore.FindGrantAsync(callerId, request.TargetUserId, ct);
        if (grant is null)
        {
            // Also covers revocation: the grant is removed from the cache when the
            // delegation is revoked, so the next exchange fails within seconds even
            // though the caller's own token is still cryptographically valid.
            return TokenExchangeResult.Failure("access_denied", "Caller is not permitted to act for this user.");
        }

        var callerScopes = ReadScopes(callerPrincipal);
        var requestedScopes = request.Scope?.Split(' ', StringSplitOptions.RemoveEmptyEntries) ?? grant.AllowedScopes;

        var notDelegated = requestedScopes.Except(grant.AllowedScopes, StringComparer.Ordinal).ToArray();
        if (notDelegated.Length > 0)
        {
            return TokenExchangeResult.Failure("invalid_scope", $"Scope not covered by delegation grant: {string.Join(' ', notDelegated)}");
        }

        var notHeldByCaller = requestedScopes.Except(callerScopes, StringComparer.Ordinal).ToArray();
        if (notHeldByCaller.Length > 0)
        {
            return TokenExchangeResult.Failure("invalid_scope", $"Scope exceeds the caller's own token: {string.Join(' ', notHeldByCaller)}");
        }

        var token = IssueDelegatedToken(request.TargetUserId, callerId, requestedScopes);
        return TokenExchangeResult.Success(token, string.Join(' ', requestedScopes));
    }

    private static ClaimsPrincipal? ValidateCallerToken(string? subjectToken)
    {
        if (string.IsNullOrWhiteSpace(subjectToken))
        {
            return null;
        }

        var parameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = SigningKeys.Issuer,
            ValidateAudience = true,
            ValidAudience = SigningKeys.CallerAudience,
            ValidateIssuerSigningKey = true,
            IssuerSigningKey = SigningKeys.CallerTokenKey,
            ValidateLifetime = true,
            ClockSkew = TimeSpan.Zero,
        };

        // Keep the JWT's own claim names ("sub", "scope") instead of the handler's default
        // remapping to the legacy ClaimTypes.* URIs, so claims are read as the spec names them.
        var handler = new JwtSecurityTokenHandler { MapInboundClaims = false };

        try
        {
            return handler.ValidateToken(subjectToken, parameters, out _);
        }
        catch (SecurityTokenException)
        {
            return null;
        }
        catch (ArgumentException)
        {
            return null;
        }
    }

    private static string IssueDelegatedToken(string targetUserId, string callerId, string[] scopes)
    {
        var handler = new JwtSecurityTokenHandler();
        var now = DateTime.UtcNow;

        var token = new JwtSecurityToken(
            issuer: SigningKeys.Issuer,
            audience: SigningKeys.DownstreamAudience,
            claims:
            [
                new Claim(JwtRegisteredClaimNames.Sub, targetUserId),
                new Claim(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString("N")),
                new Claim("scope", string.Join(' ', scopes)),
                // RFC 8693 §4.1: records who is acting on the subject's behalf, so the
                // downstream service and the audit log both see the real actor.
                new Claim("act", $$"""{"sub":"{{callerId}}"}""", JsonClaimValueTypes.Json),
            ],
            notBefore: now,
            // Deliberately short-lived: the exchanged token is for one downstream hop,
            // so it should expire long before the caller's own session does.
            expires: now.AddMinutes(5),
            signingCredentials: new SigningCredentials(SigningKeys.ExchangedTokenKey, SecurityAlgorithms.HmacSha256));

        return handler.WriteToken(token);
    }

    private static string[] ReadScopes(ClaimsPrincipal principal) =>
        principal.FindFirst("scope")?.Value.Split(' ', StringSplitOptions.RemoveEmptyEntries) ?? [];
}

public sealed record TokenExchangeRequest(string? SubjectToken, string TargetUserId, string? Scope, string? RequestedTokenType);

public sealed record TokenExchangeResult(bool Succeeded, string? AccessToken, string? Scope, string? Error, string? ErrorDescription)
{
    public static TokenExchangeResult Success(string accessToken, string scope) => new(true, accessToken, scope, null, null);

    public static TokenExchangeResult Failure(string error, string description) => new(false, null, null, error, description);
}
