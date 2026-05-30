using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using ECommerce.API.Shared.Config;
using ECommerce.API.Shared.Interface;
using ECommerce.API.Shared.Results;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.Extensions.Options;

namespace ECommerce.API.Features.Auth;

[ApiController]
[Route("api/auth")]
[Produces("application/json")]
public sealed class AuthController : ControllerBase
{
    private readonly AuthService _authService;
    private readonly ITokenService _tokenService;
    private readonly AuthOptions _options;

    public AuthController(
        AuthService authService,
        ITokenService tokenService,
        IOptions<AuthOptions> options
    )
    {
        _authService = authService;
        _tokenService = tokenService;
        _options = options.Value;
    }


    // --- POST /api/auth/register ------------------------------------------------------------------

    /// <summary>
    /// Register a new user account and issue token.
    /// Auto login after register.
    /// </summary>
    [HttpPost("register")]
    [EnableRateLimiting("login")]
    [ProducesResponseType(typeof(LoginResponse), StatusCodes.Status201Created)]
    [ProducesResponseType(typeof(ValidationProblemDetails), StatusCodes.Status400BadRequest)]
    public async Task<IActionResult> Register(
        [FromBody] RegisterRequest request,
        CancellationToken ct
    )
    {
        var result = await _authService.RegisterAsync(request, GetRequestContext(), ct);
        if (!result.IsSuccess)
            return MapError(result.ErrorCode!, result.Error!);
        
        var auth = result.Value!;
        SetRefreshTokenCookie(auth.RefreshToken, auth.AccessTokenExpiresAtUtc);

        return StatusCode(StatusCodes.Status201Created, new LoginResponse(
            AccessToken:             auth.AccessToken,
            AccessTokenExpiresAtUtc: auth.AccessTokenExpiresAtUtc,
            User:                    auth.User
        ));
    }


    // --- POST /api/auth/login ---------------------------------------------------------------------
    
    /// <summary>
    /// Authenticates a user and issues access + refresh tokens.
    /// Returns access token in the body; sets refresh token as HttpOnly cookie.
    /// </summary>
    [HttpPost("login")]
    [EnableRateLimiting("login")]
    [ProducesResponseType(typeof(LoginResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status401Unauthorized)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status423Locked)]
    public async Task<IActionResult> Login(
        [FromBody] LoginRequest request,
        CancellationToken ct
    )
    {
        var result = await _authService.LoginAsync(request, GetRequestContext(), ct);
        if (!result.IsSuccess)
            return MapError(result.ErrorCode!, result.Error!);

        var auth = result.Value!;
        SetRefreshTokenCookie(auth.RefreshToken, auth.RefreshTokenExpiresAtUtc);

        return Ok(new LoginResponse(
            AccessToken: auth.AccessToken,
            AccessTokenExpiresAtUtc: auth.AccessTokenExpiresAtUtc,
            User: auth.User
        ));
    }


    // --- POST /api/auth/refresh -------------------------------------------------------------------
    /// <summary>
    /// Rotates the refresh token and issues a new access token.
    /// Reads the raw refresh token exclusively from the HttpOnly cookie —
    /// never from the request body (prevents CSRF token theft via XSS).
    /// </summary>
    [HttpPost("refresh")]
    [ProducesResponseType(typeof(RefreshResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status401Unauthorized)]
    public async Task<IActionResult> Refresh(CancellationToken ct)
    {
        var rawToken = Request.Cookies[_options.RefreshTokenCookieName];
        if (string.IsNullOrWhiteSpace(rawToken))
            return Unauthorized(BuildProblem("Missing refresh token.", ErrorCodes.TokenInvalid));

        var result = await _authService.RefreshAsync(rawToken, GetRequestContext(), ct);
        if (!result.IsSuccess)
        {
            // On reuse detection, also clear the compromised cookie
            if (result.ErrorCode == ErrorCodes.TokenFamilyRevoked)
                DeleteRefreshTokenCookie();

            return MapError(result.ErrorCode!, result.Error!);
        }

        var auth = result.Value!;
        SetRefreshTokenCookie(auth.RefreshToken, auth.RefreshTokenExpiresAtUtc);

        return Ok(new RefreshResponse(
            AccessToken:             auth.AccessToken,
            AccessTokenExpiresAtUtc: auth.AccessTokenExpiresAtUtc));
    }

    
    /// <summary>
    /// Revokes the current refresh token family and blacklists the access token JTI.
    /// Blacklisting is a no-op until Redis is wired — tokens expire naturally (15 min).
    /// Always returns 204 regardless of token state to prevent oracle attacks.
    /// </summary>
    [HttpPost("logout")]
    [Authorize]
    [ProducesResponseType(StatusCodes.Status204NoContent)]
    public async Task<IActionResult> Logout(CancellationToken ct)
    {
        var rawToken = Request.Cookies[_options.RefreshTokenCookieName];
        var jti      = User.FindFirstValue(JwtRegisteredClaimNames.Jti) ?? string.Empty;

        var expClaim = User.FindFirstValue(JwtRegisteredClaimNames.Exp);
        var remaining = expClaim is not null
            ? DateTimeOffset.FromUnixTimeSeconds(long.Parse(expClaim)) - DateTimeOffset.UtcNow
            : TimeSpan.FromMinutes(15);

        // Best-effort — never fail a logout attempt
        if (!string.IsNullOrWhiteSpace(rawToken))
            await _authService.LogoutAsync(rawToken, jti, remaining, GetRequestContext(), ct);

        DeleteRefreshTokenCookie();
        return NoContent();
    }


    // --- POST /api/auth/Refresh --------------------------------------------------------------------


    // ── Helpers ───────────────────────────────────────────────────────────────

    private RequestContext GetRequestContext()
    {
        // X-Forwarded-For is set by reverse proxies (Nginx, Cloudflare).
        // Only trust it when running behind a known proxy — in production,
        // set KnownProxies in ForwardedHeadersOptions during startup.
        var ip = HttpContext.Connection.RemoteIpAddress?.ToString()
                 ?? Request.Headers["X-Forwarded-For"].FirstOrDefault()?.Split(',')[0].Trim();

        return new RequestContext(
            IpAddress: ip,
            UserAgent: Request.Headers.UserAgent.ToString().Truncate(512));
    }

    private IActionResult MapError(string code, string message) => code switch
    {
        ErrorCodes.InvalidCredentials  => Unauthorized(BuildProblem(message, code)),
        ErrorCodes.AccountLocked       => StatusCode(423, BuildProblem(message, code)),
        ErrorCodes.AccountInactive     => StatusCode(403, BuildProblem(message, code)),
        ErrorCodes.TokenFamilyRevoked  => Unauthorized(BuildProblem(message, code)),
        ErrorCodes.TokenInvalid        => Unauthorized(BuildProblem(message, code)),
        ErrorCodes.TokenExpired        => Unauthorized(BuildProblem(message, code)),
        ErrorCodes.EmailAlreadyExists  => Conflict(BuildProblem(message, code)),
        ErrorCodes.ValidationError     => BadRequest(BuildProblem(message, code)),
        _                              => BadRequest(BuildProblem(message, code)),
    };

    private static object BuildProblem(string detail, string code) => new
    {
        type   = $"https://api.e-commerce-api.com/errors/{code.ToLowerInvariant().Replace('_', '-')}",
        title  = code,
        detail,
    };

    private void SetRefreshTokenCookie(string rawToken, DateTime expiresUtc)
    {
        Response.Cookies.Append(_options.RefreshTokenCookieName, rawToken, new CookieOptions
        {
            HttpOnly  = true,
            Secure    = true,
            SameSite  = SameSiteMode.Strict,
            Expires   = new DateTimeOffset(expiresUtc, TimeSpan.Zero),

            // Scope cookie to auth endpoints only — the browser won't send it
            // to /api/products, /api/orders, etc. Reduces attack surface.
            Path      = "/api/auth",

            // __Host- prefix enforces: Secure, no Domain attribute, Path=/.
            // We use a configurable name so tests can use non-__Host- names locally
            // (HTTPS is required for __Host- prefix validation).
        });
    }

    private void DeleteRefreshTokenCookie() =>
        Response.Cookies.Delete(_options.RefreshTokenCookieName, new CookieOptions
        {
            HttpOnly = true,
            Secure   = true,
            SameSite = SameSiteMode.Strict,
            Path     = "/api/auth",
        });
}

public static class StringExtensions
{
    /// <summary>
    /// Truncates a string to maxLength characters. Used to cap User-Agent header
    /// length before storing in the audit log — prevents DB column overflow.
    /// </summary>
    public static string Truncate(this string? value, int maxLength) =>
        string.IsNullOrEmpty(value) || value.Length <= maxLength
            ? value ?? string.Empty
            : value[..maxLength];
}