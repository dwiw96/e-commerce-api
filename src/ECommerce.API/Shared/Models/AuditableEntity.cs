namespace ECommerce.API.Shared.Models;

public abstract class EntityBase
{
    public Guid Id { get; protected set; } = Guid.CreateVersion7();
}

public abstract class AuditableEntity : EntityBase, IAuditableEntity
{
    public Guid?     CreatedBy  { get; set; }
    public DateTime  CreatedAt  { get; set; } = DateTime.UtcNow;
    public Guid?     ModifiedBy { get; set; }
    public DateTime? ModifiedAt { get; set; }
}