extern alias AzureIdentity;
using Azure.Core;
using Azure.Security.KeyVault.Certificates;
using Azure.Security.KeyVault.Keys;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace ETC.Authen.KeyVault;

public static class DependencyInjection
{
    public static IServiceCollection AddAzureKeyVaultSigning(this IServiceCollection services, IConfiguration configuration)
    {
        services.AddOptions<VaultOptions>().Bind(configuration.GetSection(VaultOptions.SectionName))
            .Validate(o => Uri.TryCreate(o.Address, UriKind.Absolute, out var uri) && (uri.Scheme == Uri.UriSchemeHttps  || uri.Scheme == Uri.UriSchemeHttp) ,
                "AzureKeyVault:VaultUri must be an absolute HTTPS URI.")
            .ValidateOnStart();
        services.AddSingleton<TokenCredential>(_ => new AzureIdentity::Azure.Identity.DefaultAzureCredential());
        services.AddSingleton(sp =>
        {
            var options = sp.GetRequiredService<IOptions<VaultOptions>>().Value;
            return new KeyClient(new Uri(options.Address), sp.GetRequiredService<TokenCredential>());
        });
        services.AddSingleton(sp =>
        {
            var options = sp.GetRequiredService<IOptions<VaultOptions>>().Value;
            return new CertificateClient(new Uri(options.Address), sp.GetRequiredService<TokenCredential>());
        });
        return services;
    }
}
