using ECommerce.API.Shared.Data;
using ECommerce.API.Shared.Interface;
using Microsoft.EntityFrameworkCore;

namespace ECommerce.API.Features.Auth;

internal sealed class UserRepository : IUserRepository
{
    private readonly AppDbContext _db;
    public UserRepository(AppDbContext db) => _db = db;

    public async Task AddAsync(User user, CancellationToken ct) =>
        await _db.Users.AddAsync(user, ct);

    public void Update(User user) => _db.Users.Update(user);

    public Task<User?> FindByIdAsync(Guid id, CancellationToken ct) =>
        _db.Users
            .Include(x => x.Role)
            .FirstOrDefaultAsync(x => x.Id == id, ct);

    public Task<User?> FindByEmailAsync(string normalizedEmail, CancellationToken ct) =>
        _db.Users
            .Include(u => u.Role)
            .FirstOrDefaultAsync(u => u.Email == normalizedEmail, ct);
 
    public Task<bool> ExistsByEmailAsync(string normalizedEmail, CancellationToken ct) =>
        _db.Users.AnyAsync(u => u.Email == normalizedEmail, ct);
}

internal sealed class RefreshTokenRepository : IRefreshTokenRepository
{
    private readonly AppDbContext _db;
    public RefreshTokenRepository(AppDbContext db) => _db = db;
 
    public Task<RefreshToken?> FindByTokenHashAsync(string tokenHash, CancellationToken ct) =>
        _db.RefreshTokens.FirstOrDefaultAsync(t => t.TokenHash == tokenHash, ct);
 
    public Task<IReadOnlyList<RefreshToken>> GetActiveFamilyTokensAsync(
        Guid familyId, CancellationToken ct) =>
        _db.RefreshTokens
            .Where(t => t.FamilyId == familyId && !t.IsRevoked)
            .ToListAsync(ct)
            .ContinueWith<IReadOnlyList<RefreshToken>>(t => t.Result, ct);
 
    public async Task AddAsync(RefreshToken token, CancellationToken ct) =>
        await _db.RefreshTokens.AddAsync(token, ct);
 
    public void Update(RefreshToken token) => _db.RefreshTokens.Update(token);
 
    public async Task<int> RevokeAllForUserAsync(Guid userId, CancellationToken ct) =>
        await _db.RefreshTokens
            .Where(t => t.UserId == userId && !t.IsRevoked)
            .ExecuteUpdateAsync(s => s.SetProperty(t => t.IsRevoked, true), ct);
 
    /// <summary>
    /// Batch delete using ExecuteDeleteAsync — avoids loading entities into memory.
    /// Runs as a single DELETE WHERE statement on PostgreSQL.
    /// retentionCutoff: tokens must have expired before this time to be eligible.
    /// </summary>
    public async Task<int> PurgeExpiredAsync(TimeSpan retentionAge, CancellationToken ct)
    {
        var cutoff = DateTime.UtcNow.Subtract(retentionAge);
        return await _db.RefreshTokens
            .Where(t => (t.ExpiresAtUtc < cutoff) || (t.IsRevoked && t.CreatedAtUtc < cutoff))
            .ExecuteDeleteAsync(ct);
    }
}
 
internal sealed class AuditLogRepository : IAuditLogRepository
{
    private readonly AppDbContext _db;
    public AuditLogRepository(AppDbContext db) => _db = db;
 
    public async Task AddAsync(AuthAuditLog log, CancellationToken ct) =>
        await _db.AuthAuditLogs.AddAsync(log, ct);
 
    public async Task<IReadOnlyList<AuthAuditLog>> GetRecentForUserAsync(
        Guid userId, int limit, CancellationToken ct) =>
        await _db.AuthAuditLogs
            .Where(l => l.UserId == userId)
            .OrderByDescending(l => l.OccurredAtUtc)
            .Take(limit)
            .ToListAsync(ct);
}