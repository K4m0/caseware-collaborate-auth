using Microsoft.IdentityModel.Tokens;
using System.Text;

namespace CollaborateAuth;

/// <summary>
/// Symmetric keys standing in for real key material during local development/testing.
/// In production these are asymmetric keys owned by the central IdP (caller-token
/// verification) and by Collaborate's own token service (exchanged-token signing) —
/// see PLAN.md for the production recommendation (AWS Cognito / KMS-backed signing).
/// </summary>
public static class SigningKeys
{
    // Stands in for the central IdP's public signing key, used to validate tokens
    // presented by callers (clients/services requesting an exchange).
    public static SymmetricSecurityKey CallerTokenKey { get; } =
        new(Encoding.UTF8.GetBytes("dev-only-caller-signing-key-not-for-prod-0001"));

    // Stands in for Collaborate's own signing key, used to mint the narrower,
    // downstream-scoped tokens issued by the exchange endpoint.
    public static SymmetricSecurityKey ExchangedTokenKey { get; } =
        new(Encoding.UTF8.GetBytes("dev-only-exchanged-signing-key-not-for-prod-0002"));

    public const string Issuer = "https://collaborate.local/auth";
    public const string CallerAudience = "collaborate-api";
    public const string DownstreamAudience = "collaborate-downstream";
}
