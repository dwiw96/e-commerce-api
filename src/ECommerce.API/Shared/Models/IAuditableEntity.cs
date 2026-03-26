namespace ECommerce.API.Shared.Models;

public interface IHasCreatedAt
{
    DateTime CreatedAt { get; set; }
}

public interface IHasModifiedAt
{
    DateTime? ModifiedAt { get; set; }
}

public interface IAuditableEntity: IHasCreatedAt, IHasModifiedAt { }
