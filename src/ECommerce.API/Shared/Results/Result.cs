namespace ECommerce.API.Shared.Results;

/// <summary>
/// Discriminated union result — avoids exception-driven control flow for
/// expected failure cases (bad credentials, locked account, etc.).
///
/// Exception-driven flow has two problems in auth:
///   1. Exceptions are expensive (stack unwind); auth failures are high-frequency.
///   2. Catch-all exception middleware must distinguish "expected" from "unexpected"
///      failures to set the right HTTP status — leaky abstraction.
///
/// Trade-off: slightly more verbose call sites, but failure paths are explicit
/// and type-safe. Pair with a global exception filter for *unexpected* errors.
/// </summary>
public sealed class Result<T>
{
    public T?     Value   { get; }
    public string? Error  { get; }
    public string? ErrorCode { get; }
    public bool   IsSuccess { get; }

    private Result(T value) { Value = value; IsSuccess = true; }
    private Result(string error, string? code = null) { Error = error; ErrorCode = code; IsSuccess = false; }

    public static Result<T> Success(T value) => new(value);
    public static Result<T> Failure(string error, string? code = null) => new(error, code);

    public static implicit operator Result<T>(T value) => Success(value);
}

/// <summary>Well-known error codes — consumed by the API layer to map to HTTP status codes.</summary>
public static class ErrorCodes
{
    public const string InvalidCredentials    = "AUTH_INVALID_CREDENTIALS";
    public const string AccountLocked         = "AUTH_ACCOUNT_LOCKED";
    public const string AccountInactive       = "AUTH_ACCOUNT_INACTIVE";
    public const string TokenExpired          = "AUTH_TOKEN_EXPIRED";
    public const string TokenInvalid          = "AUTH_TOKEN_INVALID";
    public const string TokenFamilyRevoked    = "AUTH_TOKEN_FAMILY_REVOKED";
    public const string EmailAlreadyExists    = "REG_EMAIL_EXISTS";
    public const string ValidationError       = "VALIDATION_ERROR";
}
