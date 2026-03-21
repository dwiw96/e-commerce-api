using ECommerce.API.Features.Auth;
using ECommerce.API.Shared.Models;
using Microsoft.EntityFrameworkCore;

namespace ECommerce.API.Shared.Data;

public class AppDbContext : DbContext
{
    public AppDbContext(DbContextOptions<AppDbContext> options) : base(options) { }
    public DbSet<User> Users => Set<User>();
    public DbSet<UserRole> UserRoles => Set<UserRole>();
    public DbSet<RefreshToken> RefreshTokens => Set<RefreshToken>();
    public DbSet<AuthAuditLog> AuthAuditLogs => Set<AuthAuditLog>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);

        // ----- User config
        modelBuilder.Entity<User>(entity =>
        {
            entity.HasKey(x => x.Id);
            entity.HasIndex(x => x.Email).IsUnique();
            entity.Property(x => x.Email).IsRequired().HasMaxLength(255);
            entity.Property(x => x.UserName).IsUnicode();
            entity.Property(x => x.UserName).IsRequired().HasMaxLength(255);
            entity.Property(x => x.FullName).IsRequired().HasMaxLength(255);
            entity.Property(x => x.PasswordHash).IsRequired();
            entity.Property(x => x.Status).IsRequired();

            entity.Property(x => x.CreatedAt).HasDefaultValueSql("now()");
            entity.Property(x => x.Status)
                .HasDefaultValue(RecordStatus.Active)
                .HasSentinel(RecordStatus.Unknown);

            // User -> Role : one to many
            entity
                .HasOne(x => x.Role)
                .WithMany(x => x.Users)
                .HasForeignKey(x => x.RoleId)
                .OnDelete(DeleteBehavior.Restrict);
        });

        // ----- UserRole config
        modelBuilder.Entity<UserRole>(entity =>
        {
            entity.HasKey(x => x.Id);

            entity.Property(x => x.CreatedAt).HasDefaultValueSql("now()");
            entity.Property(x => x.Status)
                .HasDefaultValue(RecordStatus.Active)
                .HasSentinel(RecordStatus.Unknown);
        });

        // ----- Refresh token config
        modelBuilder.Entity<RefreshToken>(entity =>
        {
            entity.HasKey(x => x.Id);
            entity.Property(x => x.TokenHash).IsRequired();

            // User -> Refresh Token : one to many
            entity
                .HasOne(x => x.User)
                .WithMany(x => x.RefreshTokens)
                .HasForeignKey(x => x.UserId)
                .OnDelete(DeleteBehavior.Cascade);
        });

        // ----- Auth audit log config
        modelBuilder.Entity<AuthAuditLog>(entity =>
        {
            entity.HasKey(x => x.Id);
            entity.Property(x => x.EventType).IsRequired();

            // Nullable FK — failed logins for unknown emails still get logged
            entity
                .HasOne(x => x.User)
                .WithMany(x => x.AuditLogs)
                .HasForeignKey(x => x.UserId)
                .IsRequired(false)
                .OnDelete(DeleteBehavior.SetNull);
        });
    }

    public override Task<int> SaveChangesAsync(CancellationToken cancellationToken = default)
    {
        var entries = ChangeTracker.Entries()
            .Where(e => e.State == EntityState.Added || e.State == EntityState.Modified);

        foreach (var entry in entries)
        {
            if (entry.State == EntityState.Added)
            {
                if (entry.Property("CreatedAt") != null)
                    entry.Property("CreatedAt").CurrentValue = DateTime.UtcNow;
            }
            
            if (entry.State == EntityState.Modified)
            {
                if (entry.Property("ModifiedAt") != null)
                    entry.Property("ModifiedAt").CurrentValue = DateTime.UtcNow;
            }
        }

        return base.SaveChangesAsync(cancellationToken);
    }
}