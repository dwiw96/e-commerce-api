using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using ECommerce.API.Shared.Config;
using ECommerce.API.Shared.Interface;
using ECommerce.API.Shared.Models;
using ECommerce.API.Shared.Results;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;

namespace ECommerce.API.Features.Auth;

/// <summary>
/// Full authentication lifecycle.
///
/// Responsibilities:
///   - Credential validation and account state checking
///   - Token issuance, rotation, and revocation
///   - Reuse detection and family-wide revocation
///   - Audit logging for all outcomes
///   - Password re-hash on algorithm upgrade
/// </summary>
public sealed class AuthService
{
    private readonly IUnitOfWork _uow;
    private readonly ITokenService _tokenService;
    private readonly IPasswordHasher _passwordHasher;
    private readonly ITokenBlacklistService _blacklist;
    private readonly AuthOptions _options;
    private readonly ILogger<AuthService>   _logger;

    public AuthService(
        IUnitOfWork uow,
        ITokenService tokenService,
        IPasswordHasher passwordHasher,
        ITokenBlacklistService blacklist,
        IOptions<AuthOptions> options,
        ILogger<AuthService> logger
    )
    {
        _uow = uow;
        _tokenService = tokenService;
        _passwordHasher = passwordHasher;
        _blacklist = blacklist;
        _options = options.Value;
        _logger = logger;
    }


    // --- Register ----------------------------------------------------------
    public async Task<Result<AuthResponse>> RegisterAsync(
        RegisterRequest request,
        RequestContext ctx,
        CancellationToken ct = default
    )
    {
        var normalizedEmail = request.Email.Trim().ToLowerInvariant();

        if (await _uow.Users.ExistsByEmailAsync(normalizedEmail, ct))
            return Result<AuthResponse>.Failure(
                "An account with this email already exists",
                ErrorCodes.EmailAlreadyExists
            );

        await _uow.BeginTransactionAsync(ct);
        try
        {
            var user = new User
            {
                Email = normalizedEmail,
                UserName = request.Username.Trim(),
                FullName = request.Fullname.Trim(),
                PasswordHash = _passwordHasher.Hash(request.Password),
                Status = RecordStatus.Active,
                CreatedAt = DateTime.UtcNow,
            };

            await _uow.Users.AddAsync(user, ct);

            await _uow.SaveChangesAsync(ct);

            var (accessToken, jti) = _tokenService.GenerateAccessToken(BuildClaims(user));
            var (refreshToken, raw) = await CreateRefreshTokenAsync(user.Id, familyId: Guid.CreateVersion7(), ctx, ct);

            await LogAuditAsync(AuthEventType.LoginSuccess, user.Id, ctx, metadata: new { action = "register" }, ct: ct);

            await _uow.CommitTransactionAsync(ct);

            return Result<AuthResponse>.Success(BuildAuthResponse(user, accessToken, jti, raw, refreshToken));
        } catch
        {
            await _uow.RollbackTransactionAsync(ct);
            throw;
        }
    }


    // --- Login -------------------------------------------------------------
    public async Task<Result<AuthResponse>> LoginAsync(
        LoginRequest request,
        RequestContext ctx,
        CancellationToken ct = default
    )
    {
        var normalizedEmail = request.Email.Trim().ToLowerInvariant();

        var user = await _uow.Users.FindByEmailAsync(normalizedEmail, ct);
        // Don't check if user is null or not here to avoid timing attack

        // --- Verify credentials --------------------------------------------
        var storedHash = user?.PasswordHash ?? PasswordHasher.DummyHash;
        var (isValid, needsRehash) = _passwordHasher.Verify(request.Password, storedHash);

        if (user is null || !isValid)
        {
            if (user is not null)
            {
                user.RecordFailedLogin(
                    _options.MaxFailedLoginAttempts,
                    TimeSpan.FromMinutes(_options.LockoutDurationMinutes));
                _uow.Users.Update(user);

                if (user.IsLockedOut())
                    await LogAuditAsync(AuthEventType.AccountLocked, user.Id, ctx, ct: ct);
            }

            await LogAuditAsync(AuthEventType.LoginFailedBadCredentials, user?.Id, ctx, ct: ct);
            _logger.LogWarning("Failed login for email {Email} from {Ip}", 
                Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(normalizedEmail)))[..12], 
                ctx.IpAddress);

            await _uow.SaveChangesAsync(ct);

            // Deliberate: same message for "not found" and "wrong password"
            return Result<AuthResponse>.Failure("Invalid credentials.", ErrorCodes.InvalidCredentials);
        }


        // --- Check account state --------------------------------------------
        if (user.IsLockedOut())
        {
            await LogAuditAsync(AuthEventType.LoginFailedAccountLocked, user.Id, ctx, ct: ct);
            await _uow.SaveChangesAsync(ct);

            return Result<AuthResponse>.Failure(
                $"Account locked until {user.LockoutEndUtc:u}",
                ErrorCodes.AccountLocked
            );
        }

        if (!user.IsActive())
        {
            await LogAuditAsync(AuthEventType.LoginFailedAccountInactive, user.Id, ctx, ct: ct);
            await _uow.SaveChangesAsync(ct);

            return Result<AuthResponse>.Failure("Account is not active", ErrorCodes.AccountInactive);
        }


        // --- Issue tokens ---------------------------------------------------
        await _uow.BeginTransactionAsync(ct);
        try
        {
            user.ResetFailedLogins();

            if (needsRehash)
            {
                user.PasswordHash = _passwordHasher.Hash(request.Password);
                _logger.LogInformation("Password rehashed for user {UserId}", user.Id);
            }

            _uow.Users.Update(user);

            var (accessToken, jti) = _tokenService.GenerateAccessToken(BuildClaims(user));
            var (refreshToken, raw) = await CreateRefreshTokenAsync(user.Id, familyId: Guid.CreateVersion7(), ctx, ct);

            await LogAuditAsync(AuthEventType.LoginSuccess, user.Id, ctx, ct: ct);
            await _uow.CommitTransactionAsync(ct);

            return Result<AuthResponse>.Success(BuildAuthResponse(user, accessToken, jti, raw, refreshToken));
        } catch
        {
            await _uow.RollbackTransactionAsync(ct);
            throw;
        }
    }


    // --- Logout -------------------------------------------------------------

    /// <summary>
    /// Revokes the presented refresh token and blacklists the access token JTI.
    ///
    /// Redis extension point:
    ///   _blacklist.BlacklistAsync() is a no-op (NullBlacklistService) until Redis is wired up.
    ///   When Redis is available, the access token JTI is stored in a SET with TTL = remaining token lifetime.
    ///   Auth middleware will check IsBlacklistedAsync before accepting the token.
    /// </summary>
    public async Task<Result<bool>> LogoutAsync(
        string rawRefreshToken,
        string accessTokenJti,
        TimeSpan accessTokenRemainingTtl,
        RequestContext ctx,
        CancellationToken ct = default
    )
    {
        var tokenHash = _tokenService.HashToken(rawRefreshToken);
        var stored = await _uow.RefreshTokens.FindByTokenHashAsync(tokenHash, ct);

        if (stored is not null && !stored.IsRevoked)
        {
            stored.IsRevoked = true;
            _uow.RefreshTokens.Update(stored);
        }

        // Redis ext. point — no-op without Redis; fails-open so logout always succeeds
        await _blacklist.BlacklistAsync(accessTokenJti, accessTokenRemainingTtl, ct);

        await LogAuditAsync(AuthEventType.LogoutSuccess, stored?.UserId, ctx, ct: ct);
        await _uow.SaveChangesAsync(ct);

        return Result<bool>.Success(true);
    }


    // --- Refresh ------------------------------------------------------------

    /// <summary>
    /// Rotates refresh token withing its family
    /// 
    /// Reuse detection flow:
    ///   1. Hash the raw token from the client.
    ///   2. Find it in the DB.
    ///   3. If it was already rotated (ReplacedByTokenId != null) → REUSE DETECTED.
    ///      Revoke the entire family and audit. Return error.
    ///   4. If valid, revoke old token, issue new token in same family.
    /// </summary>
    public async Task<Result<AuthResponse>> RefreshAsync(
        string rawRefreshToken,
        RequestContext ctx,
        CancellationToken ct = default
    )
    {
        var HashedToken = _tokenService.HashToken(rawRefreshToken);
        var storedToken = await _uow.RefreshTokens.FindByTokenHashAsync(HashedToken, ct);

        if (storedToken is null || storedToken.IsExpired() || storedToken.IsRevoked)
        {
            await LogAuditAsync(AuthEventType.TokenRefreshFailed, storedToken?.UserId, ctx, ct: ct);
            await _uow.SaveChangesAsync(ct);

            return Result<AuthResponse>.Failure("Invalid or expired token", ErrorCodes.TokenInvalid);
        }

        // --- Reuse detection
        if (storedToken.WasAlreadyRotated())
        {
            _logger.LogCritical(
                "Refresh token reuse detected! FamilyId={FamilyId} UserId={UserId} Ip={Ip}",
                storedToken.FamilyId, storedToken.UserId, ctx.IpAddress
            );

            // Revoke entire family
            await _uow.BeginTransactionAsync(ct);
            try
            {
                var familyTokens = await _uow.RefreshTokens.GetActiveFamilyTokensAsync(storedToken.FamilyId, ct);

                foreach (var t in familyTokens)
                {
                    t.IsRevoked = true;
                    _uow.RefreshTokens.Update(t);
                }

                await LogAuditAsync(
                    AuthEventType.TokenReuseDetected,
                    storedToken.UserId,
                    ctx,
                    metadata: new { storedToken.FamilyId, tokenId = storedToken.Id},
                    ct: ct
                );

                await _uow.CommitTransactionAsync(ct);
            } catch
            {
                await _uow.RollbackTransactionAsync(ct);
            }

            return Result<AuthResponse>.Failure(
                "Session invalidated due to suspicious activity. Please log in again",
                ErrorCodes.TokenFamilyRevoked);
        }

        // --- Rotate
        var user =  await _uow.Users.FindByIdAsync(storedToken.UserId, ct);
        if (user is null || !user.IsActive())
            return Result<AuthResponse>.Failure("Account unavailable", ErrorCodes.AccountInactive);
        
        await _uow.BeginTransactionAsync(ct);
        try
        {
            var (newToken, raw) = await CreateRefreshTokenAsync(user.Id, storedToken.FamilyId, ctx, ct);

            // Mark as rotated
            storedToken.ReplacedByTokenId = newToken.Id;
            _uow.RefreshTokens.Update(storedToken);

            var (accessToken, jti) = _tokenService.GenerateAccessToken(BuildClaims(user));

            await LogAuditAsync(AuthEventType.TokenRefreshSuccess, user.Id, ctx, ct: ct);
            await _uow.CommitTransactionAsync(ct);

            return Result<AuthResponse>.Success(BuildAuthResponse(user, accessToken, jti, raw, newToken));
        } catch
        {
            await _uow.RollbackTransactionAsync(ct);
            throw;
        }
    }


    // --- Log ----------------------------------------------------------------

    private async Task LogAuditAsync(
        AuthEventType  eventType,
        Guid?          userId,
        RequestContext ctx,
        object?        metadata = null,
        CancellationToken ct    = default)
    {
        var log = new AuthAuditLog
        {
            EventType    = eventType,
            UserId       = userId,
            IpAddress    = ctx.IpAddress,
            UserAgent    = ctx.UserAgent,
            OccurredAtUtc = DateTime.UtcNow,
            Metadata     = metadata is not null
                ? JsonSerializer.Serialize(metadata)
                : null,
        };
        await _uow.AuditLogs.AddAsync(log, ct);
    }


    // --- Helpers ------------------------------------------------------------

    private static TokenClaims BuildClaims(User user) =>
        new(user.Id, user.Email, user.Role?.RoleName ?? "User", Guid.CreateVersion7().ToString());
    
    private async Task<(RefreshToken Token, string RawToken)> CreateRefreshTokenAsync(
        Guid           userId,
        Guid           familyId,
        RequestContext ctx,
        CancellationToken ct)
    {
        var raw  = _tokenService.GenerateRawRefreshToken();
        var hash = _tokenService.HashToken(raw);

        var token = new RefreshToken
        {
            TokenHash    = hash,
            FamilyId     = familyId,
            UserId       = userId,
            CreatedAtUtc = DateTime.UtcNow,
            ExpiresAtUtc = DateTime.UtcNow.AddDays(_options.RefreshTokenTtlDays),
            CreatedByIp  = ctx.IpAddress,
        };

        await _uow.RefreshTokens.AddAsync(token, ct);
        return (token, raw);
    }

    private AuthResponse BuildAuthResponse(
        User   user,
        string accessToken,
        string jti,
        string rawRefreshToken,
        RefreshToken storedToken) =>
        new(
            AccessToken:             accessToken,
            AccessTokenExpiresAtUtc: DateTime.UtcNow.AddMinutes(_options.JwtTtlMinutes),
            RefreshToken:            rawRefreshToken,
            RefreshTokenExpiresAtUtc: storedToken.ExpiresAtUtc,
            User: new UserSummary(
                user.Id, user.Email, user.UserName, user.FullName,
                user.Role?.RoleName ?? "User")
        );
}