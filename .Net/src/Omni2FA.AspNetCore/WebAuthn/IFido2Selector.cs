using Fido2NetLib;

namespace Omni2FA.AspNetCore.WebAuthn;

public interface IFido2Selector {
    IFido2 ForCurrentRequest();
}
