using ECommerce.API.Features.Auth;

namespace ECommerce.API.Shared.Interface;

/// <summary>
/// Unit of Work — wraps the EF Core DbContext transaction boundary.
/// Services coordinate cross-repository operations through this interface,
/// ensuring atomicity without leaking DbContext into the application layer.
/// </summary>
public interface IUnitOfWork : IAsyncDisposable
{
    IUserRepository Users { get; }
    IRefreshTokenRepository RefreshTokens { get; }
    IAuditLogRepository AuditLogs { get; }

    Task<int> SaveChangesAsync(CancellationToken ct = default);
    Task BeginTransactionAsync(CancellationToken ct = default);
    Task CommitTransactionAsync(CancellationToken ct = default);
    Task RollbackTransactionAsync(CancellationToken ct = default);
}

/// <summary>
/// All user operations
/// </summary>
public interface IUserRepository
{
    Task AddAsync(User user, CancellationToken ct = default);
    void Update(User user);
    Task<User?> FindByIdAsync(Guid id, CancellationToken ct = default);
    Task<User?> FindByEmailAsync(string normalizedEmail, CancellationToken ct = default);
    Task<bool>  ExistsByEmailAsync(string normalizedEmail, CancellationToken ct = default);
}

/// <summary>
/// All token operations are scoped to families to support reuse detection.
/// </summary>
public interface IRefreshTokenRepository
{
    Task<RefreshToken?> FindByTokenHashAsync(string tokenHash, CancellationToken ct = default);
 
    /// <summary>
    /// Returns all non-revoked tokens belonging to a family, ordered by creation time.
    /// Used to revoke the entire family on reuse detection.
    /// </summary>
    Task<IReadOnlyList<RefreshToken>> GetActiveFamilyTokensAsync(
        Guid familyId, CancellationToken ct = default);
 
    Task AddAsync(RefreshToken token, CancellationToken ct = default);
    void Update(RefreshToken token);
 
    /// <summary>
    /// Bulk revocation — used when revoking all sessions for a user.
    /// Returns number of tokens revoked.
    /// </summary>
    Task<int> RevokeAllForUserAsync(Guid userId, CancellationToken ct = default);
 
    // ── Cleanup (called by background job) ──────────────────────────────────
 
    /// <summary>
    /// Deletes tokens that are expired OR revoked AND older than retentionAge.
    /// retentionAge keeps recent revoked tokens around for audit correlation.
    /// Returns deleted count.
    /// </summary>
    Task<int> PurgeExpiredAsync(TimeSpan retentionAge, CancellationToken ct = default);
}
 
/// <summary>
/// Append-only. No update or delete operations — this is a ledger.
/// </summary>
public interface IAuditLogRepository
{
    Task AddAsync(AuthAuditLog log, CancellationToken ct = default);
 
    /// <summary>
    /// Returns recent events for a user, newest first.
    /// Supports account activity dashboards and security review.
    /// </summary>
    Task<IReadOnlyList<AuthAuditLog>> GetRecentForUserAsync(
        Guid userId, int limit, CancellationToken ct = default);
}