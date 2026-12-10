using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;

namespace Longan.Server.Data;

public sealed class ApplicationDbContext(DbContextOptions<ApplicationDbContext> options)
    : IdentityDbContext<IdentityUser>(options)
{
    public DbSet<LonganDocument> LonganDocuments => Set<LonganDocument>();
    public DbSet<AuditEvent> AuditEvents => Set<AuditEvent>();

    protected override void OnModelCreating(ModelBuilder builder)
    {
        base.OnModelCreating(builder);

        builder.Entity<LonganDocument>(entity =>
        {
            entity.ToTable("LonganDocuments");
            entity.HasKey(x => x.Id);
            entity.Property(x => x.Payload).IsRequired();
            entity.Property(x => x.UpdatedBy).HasMaxLength(256);
            entity.Property(x => x.Version).IsConcurrencyToken();
        });

        builder.Entity<AuditEvent>(entity =>
        {
            entity.ToTable("AuditEvents");
            entity.HasKey(x => x.Id);
            entity.Property(x => x.UserName).HasMaxLength(256).IsRequired();
            entity.Property(x => x.Action).HasMaxLength(80).IsRequired();
            entity.Property(x => x.IpAddress).HasMaxLength(64);
            entity.HasIndex(x => x.CreatedAtUtc);
        });
    }
}

public sealed class LonganDocument
{
    public int Id { get; set; } = 1;
    public string Payload { get; set; } = "{}";
    public long Version { get; set; }
    public DateTime UpdatedAtUtc { get; set; }
    public string UpdatedBy { get; set; } = "system";
}

public sealed class AuditEvent
{
    public long Id { get; set; }
    public DateTime CreatedAtUtc { get; set; }
    public string UserName { get; set; } = "";
    public string Action { get; set; } = "";
    public long? DataVersion { get; set; }
    public string? IpAddress { get; set; }
    public string? Details { get; set; }
}
