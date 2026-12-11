namespace ETC.Security.DEK1;

public sealed class Dek1Options
{
    public const string SectionName = "DEK1";
    public int ExpireMinutes { get; set; } = 5;
    public int ClockSkewSeconds { get; set; } = 30;
    public int MaxBodyBytes { get; set; } = 2 * 1024 * 1024;
}

public sealed class VaultOptions
{
    public const string SectionName = "Vault";
    public string Address { get; set; } = string.Empty;
    public string Token { get; set; } = string.Empty;
    public string MountPath { get; set; } = "secret";
    public string SecretPath { get; set; } = "dek1/config";
}
