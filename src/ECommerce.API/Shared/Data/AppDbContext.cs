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

            entity.Property(x => x.CreatedBy).HasDefaultValue(0L);
            entity.Property(x => x.CreatedAt).HasDefaultValueSql("now()");
            entity.Property(x => x.Status)
                .HasDefaultValue(RecordStatus.Active)
                .HasSentinel(RecordStatus.Unknown);

            // User -> Role : one to many
            entity
                .HasOne(x => x.Role)
                .WithMany(x => x.users)
                .HasForeignKey(x => x.RoleId)
                .OnDelete(DeleteBehavior.Restrict);
        });

        // ----- Refresh token config
        modelBuilder.Entity<UserRole>(entity =>
        {
            entity.HasKey(x => x.Id);
            
            entity.Property(x => x.CreatedBy).HasDefaultValue(0L);
            entity.Property(x => x.CreatedAt).HasDefaultValueSql("now()");
            entity.Property(x => x.Status)
                .HasDefaultValue(RecordStatus.Active)
                .HasSentinel(RecordStatus.Unknown);
        });

        // ----- Refresh token config
        modelBuilder.Entity<RefreshToken>(entity =>
        {
            entity.HasKey(x => x.Id);
            entity.Property(x => x.Token).IsRequired();

            // User -> Refresh Token : one to many
            entity
                .HasOne(x => x.User)
                .WithMany(x => x.RefreshTokens)
                .HasForeignKey(x => x.UserId)
                .OnDelete(DeleteBehavior.Cascade);
        });
    }
}