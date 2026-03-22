namespace ECommerce.API.Shared.Interface;

/// <summary>
/// Password hashing contract.
///
/// Abstracted so the infrastructure implementation can use Argon2id today
/// and a future implementation can add algorithm version detection for
/// transparent migration — without touching any service logic.
/// </summary>
public interface IPasswordHasher
{
    string Hash(string plaintext);

    /// <summary>
    /// Returns (isValid, needsRehash).
    /// needsRehash = true when the stored hash used older parameters —
    /// caller should re-hash and persist on successful login.
    /// </summary>
    (bool IsValid, bool NeedsRehash) Verify(string plaintext, string storedHash);
}

/// <summary>
/// JWT access token operations.
///
/// Redis extension point:
/// - When a logout blacklist is needed, add:
///     Task BlacklistAsync(string jti, TimeSpan ttl, CancellationToken ct);
///     Task<bool> IsBlacklistedAsync(string jti, CancellationToken ct);
/// - The infrastructure can implement these with IConnectionMultiplexer (StackExchange)
///   or the Upstash REST client without any change to the application layer.
/// </summary>
public interface ITokenService
{
    /// <summary>Returns the signed JWT string and its unique JTI claim.</summary>
    (string Token, string Jti) GenerateAccessToken(TokenClaims claims);

    /// <summary>
    /// Validates the token's signature and expiry only.
    /// Does NOT check the blacklist — that is a caller concern via IBlacklistService
    /// once Redis is available.
    /// </summary>
    TokenClaims? ValidateAccessToken(string token);

    string GenerateRawRefreshToken();
    string HashToken(string rawToken);
}

/// <summary>
/// Typed claims bag — decouples the JWT library internals from the application layer.
/// </summary>
public record TokenClaims(
    Guid   UserId,
    string Email,
    string Role,
    string Jti
);

/// <summary>
/// Redis extension point — blacklist for short-lived access tokens on logout.
///
/// Current (no-Redis) state: do nothing — access tokens expire naturally.
/// This is an acceptable trade-off for 15-minute access tokens.
///
/// When Redis is available: implement with SET jti "" EX {remainingTtl} NX.
/// Register the Redis implementation in DI and the behaviour changes without
/// any modification to IAuthService or AuthController.
/// </summary>
public interface ITokenBlacklistService
{
    Task BlacklistAsync(string jti, TimeSpan remainingTtl, CancellationToken ct = default);
    Task<bool> IsBlacklistedAsync(string jti, CancellationToken ct = default);
}

/// <summary>
/// Captures HTTP request context for audit and anomaly detection.
/// Populated by middleware before reaching the service layer.
/// </summary>
public record RequestContext(
    string? IpAddress,
    string? UserAgent
);
