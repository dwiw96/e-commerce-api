using ECommerce.API.Shared.Config;
using ECommerce.API.Shared.Interface;
using ECommerce.API.Shared.Results;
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