using System.IO;
using System.Text.Json;

namespace MIGA_Agent.Services;

public sealed partial class ProtocolV2ProfileService
{
    internal async Task UpdateControlPortsAsync(string profileId, JsonElement update)
    {
        if (profileId.Length != 32 || profileId.Any(c => !char.IsAsciiHexDigitLower(c)))
            throw new InvalidDataException("Нужен существующий профиль MIGA.");
        using var reply = await RequestAsync(
            JsonSerializer.Serialize(new { operation = "update_ports", profile_id = profileId, update }),
            TimeSpan.FromSeconds(15), CancellationToken.None);
        if (!reply.RootElement.GetProperty("ok").GetBoolean())
            throw new InvalidDataException("Локальная служба отклонила обновление. Проверьте идентичность сервера, прежний диапазон и версию локальной службы.");
    }
}
