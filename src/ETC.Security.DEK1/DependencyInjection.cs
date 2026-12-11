using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace ETC.Security.DEK1;

public static class DependencyInjection
{
    public static IServiceCollection AddDek1(this IServiceCollection services, IConfiguration configuration)
    {
        services.AddOptions<Dek1Options>().Bind(configuration.GetSection(Dek1Options.SectionName))
            .Validate(o => o.ExpireMinutes > 0, "DEK1:ExpireMinutes must be greater than zero.")
            .Validate(o => o.ClockSkewSeconds >= 0 && o.ClockSkewSeconds <= 300, "DEK1:ClockSkewSeconds must be between 0 and 300.")
            .Validate(o => o.MaxBodyBytes > 0, "DEK1:MaxBodyBytes must be greater than zero.")
            .ValidateOnStart();
        services.AddOptions<VaultOptions>().Bind(configuration.GetSection(VaultOptions.SectionName))
            .Validate(o => Uri.TryCreate(o.Address, UriKind.Absolute, out var uri) && (uri.Scheme == Uri.UriSchemeHttp || uri.Scheme == Uri.UriSchemeHttps),
                "Vault:Address must be an absolute HTTP URI.")
            .Validate(o => !string.IsNullOrWhiteSpace(o.Token), "Vault:Token is required.")
            .Validate(o => !string.IsNullOrWhiteSpace(o.MountPath) && !string.IsNullOrWhiteSpace(o.SecretPath),
                "Vault mount and secret paths are required.")
            .ValidateOnStart();
        services.AddSingleton<Dek1SecretStore>();
        services.AddSingleton<IDek1SecretStore>(sp => sp.GetRequiredService<Dek1SecretStore>());
        services.AddSingleton<IDek1SignatureService, Dek1SignatureService>();
        services.AddHostedService<VaultSecretLoader>();
        return services;
    }
}
