namespace ECommerce.API.Shared.Config;

public sealed class AuthOptions
{
    public const string SectionName = "Auth";

    // --- Access Token --------------------------------------------------------
    public string JwtSecret { get; init; } = string.Empty;
    public string JwtIssuer { get; init; } = string.Empty;
    public string JwtAudience { get; init; } = string.Empty;
    public int JwtTtlMinutes { get; init; } = 15;

    // --- Refresh Token -------------------------------------------------------
    public int    RefreshTokenTtlDays { get; init; } = 14;
    public string RefreshTokenCookieName { get; init; } = "__Host-rt";

    // --- Brute-force protection ----------------------------------------------
    public int MaxFailedLoginAttempts { get; init; } = 5;
    public int LockoutDurationMinutes { get; init; } = 15;

    // --- Cleanup job ---------------------------------------------------------
    /// <summary>
    /// Expired / revoked tokens are kept for this duration after expiry
    /// to allow audit correlation before physical deletion.
    /// </summary>
    public int TokenRetentionDays { get; init; } = 7;
}
