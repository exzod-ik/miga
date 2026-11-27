using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Json;

namespace MIGA_Agent.Services;

internal static class ServerControlPorts
{
    internal readonly record struct Range(int Start, int End)
    {
        public bool IsValid => Start >= 1024 && End <= 65535 && Start <= End;
        public override string ToString() => Start == End ? Start.ToString(CultureInfo.InvariantCulture) : $"{Start}–{End}";
    }

    internal static readonly Range Default = new(10000, 15000);

    internal sealed record Result(string Status, string? Reason = null, int Start = 0, int End = 0, string? Digest = null,
        bool Active = false, int Free = 0, int Required = 0, int[]? Ports = null, int Count = 0, string? Backup = null,
        string? Host = null, JsonElement? Update = null, bool CanChange = false);

    private static readonly JsonSerializerOptions ResponseOptions = new() { PropertyNameCaseInsensitive = true };
    private static readonly Lazy<string> Script = new(() =>
    {
        using Stream stream = typeof(ServerControlPorts).Assembly.GetManifestResourceStream("MIGA.Admin.ControlPorts")
            ?? throw new InvalidOperationException("Компонент настройки портов отсутствует в сборке.");
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd().Replace("\r\n", "\n");
    });

    internal static async Task<Result> ExecuteAsync(ISshManager ssh, string action, string? digest = null, Range proposal = default)
    {
        if (action is not ("read" or "check" or "apply" or "recover" or "probe"))
            throw new ArgumentOutOfRangeException(nameof(action));
        string arguments = action;
        if (action is "check" or "apply")
        {
            if (!proposal.IsValid || digest is not { Length: 64 } || !digest.All(char.IsAsciiHexDigit))
                throw new InvalidDataException("Перечитайте конфигурацию VPS и проверьте диапазон портов.");
            arguments += FormattableString.Invariant($" {digest} {proposal.Start} {proposal.End}");
        }
        string command = $"python3 - {arguments} <<'MIGA_ADMIN_CONTROL_PORTS'\n{Script.Value}\nMIGA_ADMIN_CONTROL_PORTS";
        string json = await ssh.ExecuteCheckedAsync(command, action == "apply" ? TimeSpan.FromMinutes(3) : TimeSpan.FromSeconds(30));
        Result result = JsonSerializer.Deserialize<Result>(json, ResponseOptions) ?? throw new InvalidDataException("VPS не вернул результат операции.");
        if (action == "read" && result.Status == "loaded" &&
            (!(new Range(result.Start, result.End)).IsValid || result.Digest is not { Length: 64 } || !result.Digest.All(char.IsAsciiHexDigit)))
            throw new InvalidDataException("VPS вернул некорректную конфигурацию портов.");
        return result;
    }

    internal static async Task ProbeFromWindowsAsync(string host, int port)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(6));
        IPAddress[] addresses = (await Dns.GetHostAddressesAsync(host, AddressFamily.InterNetwork, deadline.Token)).Distinct().ToArray();
        if (addresses.Length != 1 || addresses[0].Equals(IPAddress.Any))
            throw new InvalidDataException("У VPS должен быть один проверяемый IPv4-адрес.");
        using var udp = new UdpClient(AddressFamily.InterNetwork);
        udp.Connect(addresses[0], port);
        var bytes = new byte[24];
        "MIGAPNG1"u8.CopyTo(bytes);
        RandomNumberGenerator.Fill(bytes.AsSpan(8));
        await udp.SendAsync(bytes, deadline.Token);
        while (true)
        {
            UdpReceiveResult reply = await udp.ReceiveAsync(deadline.Token);
            if (reply.Buffer.Length == bytes.Length && reply.Buffer.AsSpan(0, 8).SequenceEqual("MIGAPNG2"u8) &&
                reply.Buffer.AsSpan(8).SequenceEqual(bytes.AsSpan(8))) return;
        }
    }

    internal static string Failure(Result result) => result.Reason switch
    {
        "range" => "Укажите управляющий UDP-порт или диапазон от 1024 до 65535.",
        "reserve" => $"Для работы сессий требуется {result.Required} свободных UDP-портов вне управляющего диапазона. Доступно: {result.Free}.",
        "conflict" => "В диапазоне заняты или зарезервированы UDP-порты: " + string.Join(", ", result.Ports ?? []) +
            (result.Count > 20 ? $" (всего {result.Count})" : "") + ".",
        "stale" => "Конфигурация изменилась после загрузки. Перечитайте её и выполните проверку снова.",
        "upgrade_required" => "Обновите MIGA на VPS. Установленная версия может записывать настройки в обход общей блокировки.",
        "retired_binary" => "На VPS ещё выполняются команды прежней версии MIGA. Дождитесь их завершения и повторите операцию.",
        "lock" => "Настройки VPS сейчас изменяет другой процесс. Повторите проверку после завершения операции.",
        "service" => "Не удалось подтвердить состояние установленной службы MIGA.",
        "service_changed" => "Состояние службы изменилось после проверки. Повторите проверку перед применением.",
        "stop_required" => "Изменение и восстановление доступны при остановленной службе. Сначала дождитесь выхода пользователей и остановите MIGA.",
        "journal" => "На VPS осталась незавершённая операция смены портов. Перечитайте состояние и восстановите конфигурацию.",
        "recovery_changed" => "Конфигурация была изменена после прерванной операции. Журнал сохранён для ручного восстановления.",
        "identity" => "Не удалось прочитать идентичность сервера для пакета обновления портов.",
        "protocol" => "Для настройки управляющих портов требуется сервер MIGA с протоколом v2.",
        "config" => "Конфигурация сервера не соответствует формату v2.",
        "udp" => "Служба не ответила на проверку управляющего UDP-порта с VPS.",
        "changed" => "Конфигурация изменилась во время операции.",
        "interrupted" => "Операция была прервана.",
        "write" => "Не удалось подтвердить запись конфигурации.",
        _ => "VPS не завершил проверку конфигурации, сокетов или резервов сессий. Проверьте доступ по SSH."
    };
}
