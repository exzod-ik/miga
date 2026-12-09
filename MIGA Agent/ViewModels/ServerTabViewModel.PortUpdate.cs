using System.IO;
using System.Text.Json;
using MIGA_Agent.Services;

namespace MIGA_Agent.ViewModels;

public partial class ServerTabViewModel
{
    private void StageControlPortUpdate(string value)
    {
        string profile = ProfileId ?? "";
        if (profile.Length != 32 || RequiresInvitation)
            throw new InvalidDataException("Откройте пакет в настройках сервера с действующим VPN-доступом.");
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
        if (oldPorts != (ControlPortsStart, ControlPortsEnd) || oldPorts == newPorts)
            throw new InvalidDataException("Прежний диапазон в пакете не совпадает с текущими портами подключения.");
        if (!_dialogService.ShowYesNo($"Обновить порты подключения «{DisplayName}» для {ServerIp}?\n\n" +
            $"UDP {oldPorts.Start}–{oldPorts.End} → {newPorts.Start}–{newPorts.End}.\n\n" +
            "Локальная служба проверит пакет при применении изменений. Ключи и правила перенаправления сохранятся.",
            "Обновление портов MIGA")) return;

        _stagePortUpdate(profile, update.Clone());
        SharedId ??= UserPackageExchange.ExchangeId(ToServerEntry());
        ControlPortsStart = newPorts.Start;
        ControlPortsEnd = newPorts.End;
        MarkDirty();
        ConnectionStatus = "Новый диапазон ожидает применения изменений.";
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
