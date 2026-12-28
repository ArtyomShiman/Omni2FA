using Microsoft.AspNetCore.Mvc;
using Omni2FA.AspNetCore.Filters;

namespace Omni2FA.Tests.Support;

[RequireTwoFactor]
[Route("controller")]
public class ProtectedController : ControllerBase {
    [HttpPost("plain")]
    public IActionResult Plain() => Ok();

    [HttpPost("forced")]
    [RequireTwoFactor(Force = true)]
    public IActionResult Forced() => Ok();
}
