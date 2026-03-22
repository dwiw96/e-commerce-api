using ECommerce.API.Features.Auth;
using ECommerce.API.Shared.Interface;
using Microsoft.EntityFrameworkCore.Storage;

namespace ECommerce.API.Shared.Data;

internal sealed class UnitOfWork : IUnitOfWork
{
    private readonly AppDbContext _db;
    private IDbContextTransaction? _transaction;

    private IUserRepository?         _users;
    private IRefreshTokenRepository? _refreshTokens;
    private IAuditLogRepository?     _auditLogs;

    public UnitOfWork(AppDbContext db) => _db = db;

    // Lazy init — only allocate repositories that are actually used per request
    public IUserRepository         Users         => _users         ??= new UserRepository(_db);
    public IRefreshTokenRepository RefreshTokens => _refreshTokens ??= new RefreshTokenRepository(_db);
    public IAuditLogRepository     AuditLogs     => _auditLogs     ??= new AuditLogRepository(_db);

    public Task<int> SaveChangesAsync(CancellationToken ct = default) =>
        _db.SaveChangesAsync(ct);

    public async Task BeginTransactionAsync(CancellationToken ct = default) =>
        _transaction = await _db.Database.BeginTransactionAsync(ct);

    public async Task CommitTransactionAsync(CancellationToken ct = default)
    {
        await _db.SaveChangesAsync(ct);
        if (_transaction is not null)
        {
            await _transaction.CommitAsync(ct);
            await _transaction.DisposeAsync();
            _transaction = null;
        }
    }

    public async Task RollbackTransactionAsync(CancellationToken ct = default)
    {
        if (_transaction is not null)
        {
            await _transaction.RollbackAsync(ct);
            await _transaction.DisposeAsync();
            _transaction = null;
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (_transaction is not null)
            await _transaction.DisposeAsync();
        await _db.DisposeAsync();
    }
}