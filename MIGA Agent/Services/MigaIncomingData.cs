using System.IO;

namespace MIGA_Agent.Services;

internal sealed record MigaIncomingData(UserPackage? Package, AdminGrantInvitation? AdminInvitation)
{
    internal static string Normalize(string payload) => payload.TrimStart('\uFEFF').Trim();

    internal static MigaIncomingData Decode(string payload)
    {
        string text = Normalize(payload);
        if (AdminGrantInvitation.HasPrefix(text))
            return new(null, AdminGrantInvitation.Parse(text));
        return new(UserPackageCodec.Decode(UserPackageCodec.Utf8.GetBytes(text)), null);
    }

    internal static string ValidateQr(string payload)
    {
        string text = Normalize(payload);
        if (AdminGrantInvitation.HasPrefix(text))
            AdminGrantInvitation.Parse(text);
        else if (text.StartsWith("miga2:", StringComparison.Ordinal))
            Models.ProtocolV2Invitation.Parse(text);
        else
            throw new InvalidDataException("QR-код не содержит VPN- или административное приглашение MIGA.");
        return text;
    }
}
