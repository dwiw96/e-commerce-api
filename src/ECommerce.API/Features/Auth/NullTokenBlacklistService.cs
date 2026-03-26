using ECommerce.API.Shared.Interface;

namespace ECommerce.API.Features.Auth;

public sealed class NullTokenBlacklistService : ITokenBlacklistService
{
    public Task BlacklistAsync(string jti, TimeSpan remainingTtl, CancellationToken ct = default)
        => Task.CompletedTask;

    public Task<bool> IsBlacklistedAsync(string jti, CancellationToken ct = default)
        => Task.FromResult(false);
}