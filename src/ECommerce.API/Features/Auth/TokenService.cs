using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using ECommerce.API.Shared.Config;
using ECommerce.API.Shared.Interface;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;

namespace ECommerce.API.Features.Auth;

/// <summary>
/// JWT access token generation and validation, plus refresh token raw/hash utilities.
///
/// Algorithm: HS256 (symmetric) — appropriate for a single-service monolith.
/// Migrate to RS256 if you add microservices that need to validate tokens
/// without access to the signing secret.
///
/// JTI (JWT ID): a per-token unique identifier stored in the payload.
/// Required for blacklisting on logout once Redis is available.
/// Currently returned by GenerateAccessToken so the caller can pass it to
/// ITokenBlacklistService — the blacklist is a no-op until Redis is wired.
/// </summary>
public sealed class TokenService : ITokenService
{
    private readonly AuthOptions         _options;
    private readonly JwtSecurityTokenHandler _handler = new();
    private readonly TokenValidationParameters _validationParams;

    public TokenService(IOptions<AuthOptions> options)
    {
        _options = options.Value;
        _validationParams = new TokenValidationParameters
        {
            ValidateIssuer           = true,
            ValidateAudience         = true,
            ValidateLifetime         = true,
            ValidateIssuerSigningKey = true,
            ValidIssuer              = _options.JwtIssuer,
            ValidAudience            = _options.JwtAudience,
            IssuerSigningKey         = GetSigningKey(),
            ClockSkew                = TimeSpan.FromSeconds(30), // Tight: 30s to account for clock drift only
        };
    }

    public (string Token, string Jti) GenerateAccessToken(TokenClaims claims)
    {
        var jti = Guid.CreateVersion7().ToString();
        var now = DateTime.UtcNow;

        var descriptor = new SecurityTokenDescriptor
        {
            Subject = new ClaimsIdentity(
            [
                new Claim(JwtRegisteredClaimNames.Sub, claims.UserId.ToString()),
                new Claim(JwtRegisteredClaimNames.Email, claims.Email),
                new Claim(ClaimTypes.Role, claims.Role),
                new Claim(JwtRegisteredClaimNames.Jti, jti),
                new Claim(JwtRegisteredClaimNames.Iat,
                    EpochTime.GetIntDate(now).ToString(), ClaimValueTypes.Integer64),
            ]),
            Expires            = now.AddMinutes(_options.JwtTtlMinutes),
            Issuer             = _options.JwtIssuer,
            Audience           = _options.JwtAudience,
            SigningCredentials = new SigningCredentials(GetSigningKey(), SecurityAlgorithms.HmacSha256),
        };

        var token = _handler.CreateToken(descriptor);
        return (_handler.WriteToken(token), jti);
    }

    public TokenClaims? ValidateAccessToken(string token)
    {
        try
        {
            var principal = _handler.ValidateToken(token, _validationParams, out _);
            var userId    = principal.FindFirstValue(JwtRegisteredClaimNames.Sub);
            var email     = principal.FindFirstValue(JwtRegisteredClaimNames.Email);
            var role      = principal.FindFirstValue(ClaimTypes.Role);
            var jti       = principal.FindFirstValue(JwtRegisteredClaimNames.Jti);

            if (userId is null || email is null || role is null || jti is null)
                return null;

            return new TokenClaims(Guid.Parse(userId), email, role, jti);
        }
        catch
        {
            return null;
        }
    }

    /// <summary>
    /// Generates a cryptographically random 64-byte raw refresh token encoded as Base64Url.
    /// Base64Url avoids URL-encoding issues when token is passed as a query param or cookie value.
    /// </summary>
    public string GenerateRawRefreshToken()
    {
        var bytes = RandomNumberGenerator.GetBytes(64);
        return Base64UrlEncoder.Encode(bytes);
    }

    /// <summary>
    /// SHA-256 hex digest of the raw token.
    /// Only the hash is stored in the DB — raw token exists only in transit.
    /// </summary>
    public string HashToken(string rawToken)
    {
        var bytes = SHA256.HashData(Encoding.UTF8.GetBytes(rawToken));
        return Convert.ToHexStringLower(bytes);
    }

    private SymmetricSecurityKey GetSigningKey() =>
        new(Encoding.UTF8.GetBytes(_options.JwtSecret));
}