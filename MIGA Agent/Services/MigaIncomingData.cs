using System.IO;

namespace MIGA_Agent.Services;

internal static class MigaIncomingData
{
    internal static string Normalize(string payload) => payload.TrimStart('\uFEFF').Trim();

    internal static UserPackage Decode(string payload) =>
        UserPackageCodec.Decode(UserPackageCodec.Utf8.GetBytes(Normalize(payload)));

    internal static SharedServer DecodeInvitation(string payload) =>
        Decode(payload).Servers is [{ Invitation: not null } source] ? source :
            throw new InvalidDataException("Выберите файл с одним приглашением MIGA.");

    internal static string ValidateQr(string payload)
    {
        string text = Normalize(payload);
        if (text.StartsWith("miga2:", StringComparison.Ordinal))
            Models.ProtocolV2Invitation.Parse(text);
        else
            throw new InvalidDataException("QR-код не содержит VPN-приглашение MIGA.");
        return text;
    }
}
