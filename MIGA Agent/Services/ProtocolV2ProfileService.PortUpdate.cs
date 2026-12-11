using System.IO;
using System.Text.Json;

namespace MIGA_Agent.Services;

internal sealed class ControlPortsProfileException(string message, Exception? inner = null) : IOException(message, inner);

public sealed partial class ProtocolV2ProfileService
{
    internal async Task UpdateControlPortsAsync(string profileId, JsonElement update)
    {
        if (!await SendControlPortsCommandAsync(profileId, new { operation = "update_ports", profile_id = profileId, update }))
            throw new InvalidDataException("Локальная служба отклонила обновление. Проверьте идентичность сервера, прежний диапазон и версию локальной службы.");
    }

    internal async Task CheckOnlineControlPortsTargetAsync(string profileId, string credentialId, string host)
    {
        if (!await SendControlPortsCommandAsync(credentialId,
            new { operation = "control_ports_target", profile_id = credentialId, session_profile_id = profileId, host }))
            throw new ControlPortsProfileException("Работающий сеанс не соответствует сохранённому приглашению. Примените настройки подключения и повторите действие.");
    }

    internal async Task UpdateOnlineControlPortsAsync(string profileId, string credentialId, string host, JsonElement update)
    {
        if (!await SendControlPortsCommandAsync(credentialId,
            new { operation = "update_ports", profile_id = credentialId, session_profile_id = profileId, host, update }))
            throw new ControlPortsProfileException("Локальная служба отклонила обновление. Проверьте действующий сеанс, идентичность сервера и прежний диапазон.");
    }

    private async Task<bool> SendControlPortsCommandAsync(string credentialId, object command)
    {
        if (credentialId.Length != 32 || credentialId.Any(c => !char.IsAsciiHexDigitLower(c)))
            throw new InvalidDataException("Нужен существующий профиль MIGA.");
        using var reply = await RequestAsync(JsonSerializer.Serialize(command),
            TimeSpan.FromSeconds(15), CancellationToken.None);
        return reply.RootElement.GetProperty("ok").GetBoolean();
    }
}
