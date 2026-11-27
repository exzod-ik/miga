using System.IO;
using System.Text.Json;
using MIGA_Agent.Services;

namespace MIGA_Agent.ViewModels;

public partial class ServerTabViewModel
{
    private async Task ApplyControlPortUpdateAsync(string value, Func<string, JsonElement, Task>? writeProfile = null)
    {
        string profile = ProfileId ?? "";
        if (profile.Length != 32 || RequiresInvitation)
            throw new InvalidDataException("Откройте пакет в существующем настроенном профиле MIGA.");
        using var document = JsonDocument.Parse(value);
        JsonElement update = document.RootElement;
        string[] expected = ["version", "host", "server_key", "old_ports", "new_ports", "proof"];
        if (update.ValueKind != JsonValueKind.Object)
            throw new InvalidDataException("Неверный формат обновления портов.");
        string[] fields = update.EnumerateObject().Select(field => field.Name).ToArray();
        if (fields.Length != expected.Length || !new HashSet<string>(fields, StringComparer.Ordinal).SetEquals(expected) ||
            update.GetProperty("version").ValueKind != JsonValueKind.Number || !update.GetProperty("version").TryGetInt32(out int version) || version != 2 ||
            update.GetProperty("host").ValueKind != JsonValueKind.String ||
            !string.Equals(update.GetProperty("host").GetString(), ServerIp, StringComparison.Ordinal))
            throw new InvalidDataException("Пакет не соответствует выбранному серверу.");
        var oldPorts = ReadRange(update.GetProperty("old_ports"));
        var newPorts = ReadRange(update.GetProperty("new_ports"));
        if (!_dialogService.ShowYesNo($"Обновить порты профиля «{DisplayName}» для {ServerIp}?\n\n" +
            $"UDP {oldPorts.Start}–{oldPorts.End} → {newPorts.Start}–{newPorts.End}.\n\n" +
            "Служба проверит привязку к серверу и прежнему диапазону. Идентификатор, ключи и правила профиля сохранятся.",
            "Обновление портов MIGA")) return;

        if (writeProfile is null)
        {
            await ProtocolV2ProfileService.EnsureReadyAsync(_localService);
            writeProfile = new ProtocolV2ProfileService().UpdateControlPortsAsync;
        }
        await writeProfile(profile, update);
        bool wasSuppressing = _suppressDirty;
        _suppressDirty = true;
        try
        {
            ControlPortsStart = newPorts.Start;
            ControlPortsEnd = newPorts.End;
        }
        finally
        {
            _suppressDirty = wasSuppressing;
        }
        ConnectionStatus = "Порты сохранены в профиле. Новый диапазон вступит в силу при следующем запуске службы MIGA.";
    }

    private static (int Start, int End) ReadRange(JsonElement value)
    {
        if (value.ValueKind != JsonValueKind.Array || value.GetArrayLength() != 2 ||
            value[0].ValueKind != JsonValueKind.Number || value[1].ValueKind != JsonValueKind.Number ||
            !value[0].TryGetInt32(out int start) || !value[1].TryGetInt32(out int end) || start < 1024 || end > 65535 || start > end)
            throw new InvalidDataException("Пакет содержит неверный диапазон UDP-портов.");
        return (start, end);
    }
}
