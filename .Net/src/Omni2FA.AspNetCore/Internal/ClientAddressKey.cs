using System.Net;
using System.Net.Sockets;

namespace Omni2FA.AspNetCore.Internal;

internal static class ClientAddressKey {
    private const int NetworkBytes = 8;

    /// <summary>IPv6 is keyed by /64: one client controls the whole subnet.</summary>
    public static string For(IPAddress? address) {
        if (address is null) {
            return "unknown";
        }
        if (address.IsIPv4MappedToIPv6) {
            return address.MapToIPv4().ToString();
        }
        if (address.AddressFamily != AddressFamily.InterNetworkV6) {
            return address.ToString();
        }
        var bytes = address.GetAddressBytes();
        Array.Clear(bytes, NetworkBytes, bytes.Length - NetworkBytes);
        return $"{new IPAddress(bytes)}/64";
    }
}
