using ETC.Security.DEK1;
using Microsoft.AspNetCore.Mvc;

namespace ETC.Authen.Api.Controllers;

[ApiController]
[Route("api/v1")]
public sealed class SigningController(
    IDek1SignatureService signatures,
    Dek1SecretStore secretStore) : ControllerBase
{
    [HttpPost("sign")]
    [ProducesResponseType(typeof(string), StatusCodes.Status200OK)]
    public IActionResult Sign()
    {
        return Ok(signatures.Sign(secretStore.GetSecretValue()));
    }

    [HttpPost("verify")]
    [ProducesResponseType(typeof(bool), StatusCodes.Status200OK)]
    public IActionResult Verify([FromBody] string signature)
    {
        return Ok(signatures.Verify(secretStore.GetSecretValue(), signature));
    }
}
