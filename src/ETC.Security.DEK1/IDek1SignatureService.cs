namespace ETC.Security.DEK1;

public interface IDek1SignatureService
{
    string Sign(string message);
    bool Verify(string message, string signature);
}
