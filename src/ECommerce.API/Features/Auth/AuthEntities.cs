using ECommerce.API.Shared.Models;

namespace ECommerce.API.Features.Auth;

/// <summary>
/// Core identity entity.
///
/// Design notes:
/// - PasswordHash stores the full Argon2id encoded string (includes algorithm, params, salt, hash).
///   This makes algorithm migration transparent — on next login, detect old format and re-hash.
/// - FailedLoginAttempts + LockoutEndUtc implement exponential-backoff lockout without Redis.
///   When Redis is added, these fields remain as the durable source of truth; Redis becomes
///   the fast read path that avoids DB round-trips.
/// </summary>
public sealed class User : AuditableEntity
{
    public string Email               { get; set; } = string.Empty;
    public string UserName            { get; set; } = string.Empty;
    public string FullName            { get; set; } = string.Empty;
    public string PasswordHash        { get; set; } = string.Empty;
    public Guid?  RoleId              { get; set; }
    public RecordStatus Status        { get; set; } = RecordStatus.Active;
 
    // Brute-force protection — persisted so lockouts survive restarts.
    public int       FailedLoginAttempts { get; set; } = 0;
    public DateTime? LockoutEndUtc       { get; set; }
 
    // Navigation
    public UserRole?                 Role          { get; set; }
    public ICollection<RefreshToken> RefreshTokens { get; set; } = [];
    public ICollection<AuthAuditLog> AuditLogs     { get; set; } = [];
 
    // ── Domain behaviour ────────────────────────────────────────────────────
 
    public bool IsLockedOut()
        => LockoutEndUtc.HasValue && LockoutEndUtc.Value > DateTime.UtcNow;
 
    public bool IsActive() => Status == RecordStatus.Active;
 
    /// <summary>
    /// Records a failed attempt and locks the account when the threshold is reached.
    /// Thresholds and durations should be injected from AuthOptions in the service layer;
    /// the entity exposes the mutation, not the policy.
    /// </summary>
    public void RecordFailedLogin(int maxAttempts, TimeSpan lockoutDuration)
    {
        FailedLoginAttempts++;
        if (FailedLoginAttempts >= maxAttempts)
        {
            LockoutEndUtc = DateTime.UtcNow.Add(lockoutDuration);
        }
    }
 
    public void ResetFailedLogins()
    {
        FailedLoginAttempts = 0;
        LockoutEndUtc = null;
    }
}
 
/// <summary>
/// Role assigned to a user. Kept deliberately simple — extend to a permissions table
/// when RBAC granularity is needed without changing the auth flow.
/// </summary>
public sealed class UserRole : AuditableEntity
{
    public string      RoleName        { get; set; } = string.Empty;
    public string      RoleDescription { get; set; } = string.Empty;
    public RecordStatus Status         { get; set; } = RecordStatus.Active;
 
    public ICollection<User> Users { get; set; } = [];
}
 
/// <summary>
/// Refresh token with family-based reuse detection.
///
/// Token Family Pattern:
/// - Every login creates a new FamilyId (Guid).
/// - Each rotation issues a new RefreshToken row within the same FamilyId.
/// - ReplacedByTokenId links the chain: T1 → T2 → T3.
/// - If a token that already has a ReplacedByTokenId is presented (i.e. it was
///   previously rotated), all tokens in the family are immediately revoked.
///   This detects replay attacks where a stolen token is used after rotation.
///
/// Token column stores SHA-256(rawToken) — the raw token only ever exists in
/// transit. If the DB is compromised, stored hashes cannot be replayed.
///
/// ExpiresAtUtc, CreatedAtUtc: always UTC. Never store local time in the DB.
/// </summary>
public sealed class RefreshToken : EntityBase
{
    /// <summary>SHA-256 hex digest of the raw token sent to the client.</summary>
    public string   TokenHash       { get; set; } = string.Empty;
 
    /// <summary>Groups all rotations for a single login session.</summary>
    public Guid     FamilyId        { get; set; }
 
    public DateTime ExpiresAtUtc    { get; set; }
    public DateTime CreatedAtUtc    { get; set; } = DateTime.UtcNow;
 
    /// <summary>Set when this token is rotated. A non-null value means "already used".</summary>
    public Guid?    ReplacedByTokenId { get; set; }
 
    /// <summary>Explicitly revoked (logout, suspicious activity, admin action).</summary>
    public bool     IsRevoked       { get; set; } = false;
 
    /// <summary>Optional: IP that created this token. Helps with anomaly detection.</summary>
    public string?  CreatedByIp     { get; set; }
 
    // Navigation
    public Guid     UserId          { get; set; }
    public User     User            { get; set; } = null!;
 
    // ── Domain behaviour ────────────────────────────────────────────────────
 
    public bool IsExpired()  => DateTime.UtcNow >= ExpiresAtUtc;
    public bool IsConsumed() => ReplacedByTokenId.HasValue;
    public bool IsActive()   => !IsRevoked && !IsExpired() && !IsConsumed();
 
    /// <summary>
    /// Returns true if this token has already been rotated (consumed).
    /// Presenting a consumed token is the reuse-detection signal.
    /// </summary>
    public bool WasAlreadyRotated() => ReplacedByTokenId.HasValue;
}

/// <summary>
/// Immutable append-only audit log for authentication events.
///
/// Design notes:
/// - Never updated, only inserted. The table is a ledger.
/// - UserId is nullable: failed logins for unknown emails still get logged.
/// - Metadata is a free-form JSON column for event-specific context (device,
///   geo, reason text, etc.) without requiring schema changes per event type.
/// - Consider partitioning this table by month in PostgreSQL when volume grows
///   (ALTER TABLE ... PARTITION BY RANGE (OccurredAtUtc)).
/// </summary>
public sealed class AuthAuditLog : EntityBase
{
    public AuthEventType EventType    { get; set; }
    public Guid?         UserId       { get; set; }
    public string?       IpAddress    { get; set; }
    public string?       UserAgent    { get; set; }
    public string?       Metadata     { get; set; } // JSON
    public DateTime      OccurredAtUtc { get; set; } = DateTime.UtcNow;
 
    // Navigation (optional — nullable UserId means no FK enforcement)
    public User? User { get; set; }
}

public enum AuthEventType : short
{
    // Login
    LoginSuccess               = 100,
    LoginFailedBadCredentials  = 101,
    LoginFailedAccountLocked   = 102,
    LoginFailedAccountInactive = 103,

    // Token lifecycle
    TokenRefreshSuccess        = 200,
    TokenRefreshFailed         = 201,
    TokenReuseDetected         = 202, // ← triggers full family revocation
    TokenRevoked               = 203,

    // Session
    LogoutSuccess              = 300,
    AllSessionsRevoked         = 301,

    // Account
    PasswordChanged            = 400,
    AccountLocked              = 402,
    AccountUnlocked            = 403,
}
