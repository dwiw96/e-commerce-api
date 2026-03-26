using FluentValidation;

namespace ECommerce.API.Features.Auth;

/// <summary>
/// Input validation runs before the request reaches AuthService.
/// FluentValidation registered via AddValidatorsFromAssembly + automatic pipeline behavior.
///
/// Rules deliberately avoid giving attackers information:
///   - Password rules check length/complexity at registration only.
///   - Login validation is minimal — detailed feedback aids enumeration.
///
/// Trade-off: separate validators per DTO keeps each class single-responsibility
/// and independently testable. Some teams prefer a single AuthValidator class;
/// the per-DTO approach scales better as the surface area grows.
/// </summary>
public sealed class LoginRequestValidator : AbstractValidator<LoginRequest>
{
    public LoginRequestValidator()
    {
        RuleFor(x => x.Email)
            .NotEmpty()
            .MaximumLength(255)
            .EmailAddress()
            .WithMessage("A valid email address is required.");

        RuleFor(x => x.Password)
            .NotEmpty()
            .MaximumLength(128) // Prevent DoS via long password strings fed into Argon2
            .WithMessage("Password is required.");
    }
}

public sealed class RegisterRequestValidator : AbstractValidator<RegisterRequest>
{
    // Common breached/weak passwords — in production, integrate with HaveIBeenPwned API
    private static readonly HashSet<string> CommonPasswords =
    [
        "password", "12345678", "password1", "qwerty123", "letmein1"
    ];

    public RegisterRequestValidator()
    {
        RuleFor(x => x.Email)
            .NotEmpty()
            .MaximumLength(255)
            .EmailAddress();

        RuleFor(x => x.Username)
            .NotEmpty()
            .MinimumLength(3)
            .MaximumLength(100)
            .Matches(@"^[a-zA-Z0-9_\-\.]+$")
            .WithMessage("Username may only contain letters, numbers, underscores, hyphens, and dots.");

        RuleFor(x => x.Fullname)
            .NotEmpty()
            .MaximumLength(255);

        RuleFor(x => x.Password)
            .NotEmpty()
            .MinimumLength(12)
            .MaximumLength(128)
            .Matches(@"[A-Z]").WithMessage("Password must contain at least one uppercase letter.")
            .Matches(@"[a-z]").WithMessage("Password must contain at least one lowercase letter.")
            .Matches(@"\d").WithMessage("Password must contain at least one digit.")
            .Matches(@"[^a-zA-Z0-9]").WithMessage("Password must contain at least one special character.")
            .Must(p => !CommonPasswords.Contains(p.ToLowerInvariant()))
            .WithMessage("This password is too common. Please choose a stronger password.");
    }
}

public sealed class RefreshTokenRequestValidator : AbstractValidator<RefreshTokenRequest>
{
    public RefreshTokenRequestValidator()
    {
        RuleFor(x => x.RefreshToken)
            .NotEmpty()
            .MaximumLength(512); // Base64Url of 64 bytes = ~86 chars; 512 gives headroom
    }
}