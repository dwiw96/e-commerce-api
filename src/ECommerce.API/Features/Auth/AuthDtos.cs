namespace ECommerce.API.Features.Auth;

// --- Requrest Dtos ------------------------------------------------------------------
public sealed record RegisterRequest(
    string Email,
    string Username,
    string Fullname,
    string Password
);

public sealed record LoginRequest(
    string Email,
    string Password
);

public sealed record LoginResponse(
    string      AccessToken,
    DateTime    AccessTokenExpiresAtUtc,
    UserSummary User
);

public sealed record RefreshTokenRequest(
    string RefreshToken  // Raw token from HttpOnly cookie or body
);

public sealed record RefreshResponse(
    string   AccessToken,
    DateTime AccessTokenExpiresAtUtc);


// --- Response Dtos ------------------------------------------------------------------

/// <summary>
/// Returned on successful login or token refresh.
/// AccessToken goes in the response body; RefreshToken is set as HttpOnly cookie
/// by the controller — it is included here so the controller layer has it.
/// Expiry values let clients schedule proactive refresh.
/// </summary>
public sealed record AuthResponse(
    string   AccessToken,
    DateTime AccessTokenExpiresAtUtc,
    string   RefreshToken,
    DateTime RefreshTokenExpiresAtUtc,
    UserSummary User
);

public sealed record UserSummary(
    Guid   Id,
    string Email,
    string UserName,
    string FullName,
    string Role
);
