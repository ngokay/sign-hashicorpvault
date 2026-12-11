namespace ETC.Authen.KeyVault;

public sealed class VaultOptions
{
    public const string SectionName = "Vault";
    public string Address { get; set; } = string.Empty;
    public string Token { get; set; } = string.Empty;
    public string MountPath { get; set; } = "secret";
    public string SecretPath { get; set; } = "dek1/config";
}