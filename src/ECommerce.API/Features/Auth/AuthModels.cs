using ECommerce.API.Shared.Models;

namespace ECommerce.API.Features.Auth;

public class User
{
    public Guid Id { get; set; } = Guid.CreateVersion7();
    public string Email { get; set; } = string.Empty;
    public string UserName { get; set; } = string.Empty;
    public string FullName { get; set; } = string.Empty;
    public string PasswordHash { get; set; } = string.Empty;
    public Guid? RoleId { get; set; }
    public RecordStatus Status { get; set; } = RecordStatus.Active;
    public long CreatedBy { get; set; }
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow.AddHours(7);
    public long? ModifiedBy { get; set; }
    public DateTime? ModifiedAt { get; set; }

    // References to:
    public UserRole? Role { get; set; }

    // Referenced by:
    public ICollection<RefreshToken> RefreshTokens { get; set; } = [];
}

public class UserRole
{
    public Guid Id { get; set; }  = Guid.CreateVersion7();
    public string RoleName { get; set; } = string.Empty;
    public string RoleDescription { get; set; } = string.Empty;
    public RecordStatus Status { get; set; } = RecordStatus.Active;
    public long CreatedBy { get; set; }
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow.AddHours(7);
    public long? ModifiedBy { get; set; }
    public DateTime? ModifiedAt { get; set; }

    // Referenced by:
    public ICollection<User> users { get; set; } = [];
}

public class RefreshToken
{
    public Guid Id { get; set; }  = Guid.CreateVersion7();
    public string Token { get; set; } = string.Empty;
    public DateTime ExpiresAt { get; set; }
    public DateTime CreatedAt { get; set; }
    public bool IsRevoked { get; set; } = false;
    public Guid UserId { get; set; }

    // References to:
    public User User { get; set; } = null!;
}
