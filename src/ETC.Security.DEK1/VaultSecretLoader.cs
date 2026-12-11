using System.Globalization;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using VaultSharp;
using VaultSharp.V1.AuthMethods.Token;
using VaultSharp.V1.Commons;

namespace ETC.Security.DEK1;

internal sealed class VaultSecretLoader(
    IOptions<VaultOptions> options,
    Dek1SecretStore store,
    ILogger<VaultSecretLoader> logger) : IHostedService
{
    public async Task StartAsync(CancellationToken cancellationToken)
    {
        try
        {
            cancellationToken.ThrowIfCancellationRequested();
            var settings = options.Value;
            var authMethod = new TokenAuthMethodInfo(settings.Token);
            var clientSettings = new VaultClientSettings(settings.Address, authMethod)
            {
                VaultServiceTimeout = TimeSpan.FromSeconds(10),
                ContinueAsyncTasksOnCapturedContext = false
            };
            var vaultClient = new VaultClient(clientSettings);
            Secret<SecretData> secretResponse = await vaultClient.V1.Secrets.KeyValue.V2.ReadSecretAsync(
                path: settings.SecretPath.Trim('/'),
                mountPoint: settings.MountPath.Trim('/'));
            cancellationToken.ThrowIfCancellationRequested();

            var data = secretResponse.Data.Data;
            if (!data.TryGetValue("SecretKey", out var secretValue) || secretValue is null ||
                !data.TryGetValue("Algorithm", out var algorithmValue) || algorithmValue is null)
                throw new InvalidOperationException("Vault DEK1 configuration is missing required values.");

            var secret = Convert.ToString(secretValue, CultureInfo.InvariantCulture);
            var algorithm = Convert.ToString(algorithmValue, CultureInfo.InvariantCulture);
            if (string.IsNullOrWhiteSpace(secret) || !string.Equals(algorithm, "HMAC-SHA256", StringComparison.Ordinal))
                throw new InvalidOperationException("Vault DEK1 configuration is invalid or uses an unsupported algorithm.");

            store.Initialize(secret);
            logger.LogInformation("DEK1 secret loaded from Vault.");
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            logger.LogCritical("DEK1 initialization from Vault failed; application startup is aborted.");
            throw new InvalidOperationException("DEK1 initialization from Vault failed.", exception);
        }
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}
