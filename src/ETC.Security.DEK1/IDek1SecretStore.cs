namespace ETC.Security.DEK1;

public interface IDek1SecretStore
{
    bool IsInitialized { get; }
    byte[] ComputeHmac(ReadOnlySpan<byte> message);
}
