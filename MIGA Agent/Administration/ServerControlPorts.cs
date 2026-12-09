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
        string? Host = null, JsonElement? Update = null, bool CanChange = false, string? ProbeId = null, string? ProbeKey = null);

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
        if (action is not ("read" or "check" or "apply" or "recover" or "probe" or "prepare-probe"))
            throw new ArgumentOutOfRangeException(nameof(action));
        string arguments = action;
        if (action is "check" or "apply")
        {
            if (!proposal.IsValid || digest is not { Length: 64 } || !digest.All(char.IsAsciiHexDigit))
                throw new InvalidDataException("Перечитайте конфигурацию сервера и проверьте диапазон портов.");
            arguments += FormattableString.Invariant($" {digest} {proposal.Start} {proposal.End}");
        }
        string command = $"python3 - {arguments} <<'MIGA_ADMIN_CONTROL_PORTS'\n{Script.Value}\nMIGA_ADMIN_CONTROL_PORTS";
        string json = await ssh.ExecuteCheckedAsync(command, action == "apply" ? TimeSpan.FromMinutes(3) : TimeSpan.FromSeconds(30));
        Result result = JsonSerializer.Deserialize<Result>(json, ResponseOptions) ?? throw new InvalidDataException("Сервер не вернул результат операции.");
        if (action == "read" && result.Status == "loaded" &&
            (!(new Range(result.Start, result.End)).IsValid || result.Digest is not { Length: 64 } || !result.Digest.All(char.IsAsciiHexDigit)))
            throw new InvalidDataException("Сервер вернул некорректную конфигурацию портов.");
        return result;
    }

    internal static async Task ProbeFromWindowsAsync(ISshManager ssh, string host, int port)
    {
        using var resolution = new CancellationTokenSource(TimeSpan.FromSeconds(6));
        IPAddress[] addresses = (await Dns.GetHostAddressesAsync(host, AddressFamily.InterNetwork, resolution.Token)).Distinct().ToArray();
        if (addresses.Length != 1 || addresses[0].Equals(IPAddress.Any))
            throw new InvalidDataException("У сервера должен быть один проверяемый IPv4-адрес.");
        using var udp = new UdpClient(AddressFamily.InterNetwork);
        udp.Connect(addresses[0], port);
        await ProbeAsync(ssh, port, async (packet, token) => { await udp.SendAsync(packet, token); },
            async token => (await udp.ReceiveAsync(token)).Buffer);
    }

    internal static async Task ProbeAsync(ISshManager ssh, int port, Func<byte[], CancellationToken, Task> send,
        Func<CancellationToken, Task<byte[]>> receive)
    {
        var ticket = await ExecuteAsync(ssh, "prepare-probe");
        if (ticket.Status != "probe_ready") throw new InvalidDataException(Failure(ticket));
        if (ticket.Start != port)
            throw new InvalidDataException("Управляющий порт изменился. Перечитайте настройки сервера.");

        const int tagSize = 32;
        byte[] id = DecodeProbeValue(ticket.ProbeId, 16);
        byte[] key = DecodeProbeValue(ticket.ProbeKey, tagSize);
        try
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(6));
            byte[] request = RandomNumberGenerator.GetBytes(RandomNumberGenerator.GetInt32(384, 769));
            id.CopyTo(request, 0);
            byte[] requestTag = ProbeTag(key, 0, request.AsSpan(0, request.Length - tagSize));
            requestTag.CopyTo(request, request.Length - tagSize);
            await send(request, deadline.Token);
            while (true)
            {
                byte[] reply = await receive(deadline.Token);
                if (reply.Length == request.Length && CryptographicOperations.FixedTimeEquals(
                    reply.AsSpan(request.Length - tagSize),
                    ProbeTag(key, 1, reply.AsSpan(0, request.Length - tagSize), requestTag)))
                    return;
            }
        }
        catch (OperationCanceledException)
        {
            throw new TimeoutException("Служба не вернула подтверждённый UDP-ответ из Windows.");
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    private static byte[] DecodeProbeValue(string? value, int size)
    {
        var bytes = new byte[size];
        if (value == null || !System.Buffers.Text.Base64Url.TryDecodeFromChars(value, bytes, out int written) ||
            written != size || !value.AsSpan().SequenceEqual(System.Buffers.Text.Base64Url.EncodeToString(bytes)))
        {
            CryptographicOperations.ZeroMemory(bytes);
            throw new InvalidDataException("Служба вернула некорректный ключ UDP-проверки.");
        }
        return bytes;
    }

    private static byte[] ProbeTag(byte[] key, byte direction, ReadOnlySpan<byte> body, ReadOnlySpan<byte> requestTag = default)
    {
        Span<byte> input = stackalloc byte[1 + requestTag.Length + body.Length];
        input[0] = direction;
        requestTag.CopyTo(input[1..]);
        body.CopyTo(input[(1 + requestTag.Length)..]);
        return HMACSHA256.HashData(key, input);
    }

    internal static string Failure(Result result) => result.Reason switch
    {
        "range" => "Укажите управляющий UDP-порт или диапазон от 1024 до 65535.",
        "reserve" => $"Для работы сессий требуется {result.Required} свободных UDP-портов вне управляющего диапазона. Доступно: {result.Free}.",
        "conflict" => "В диапазоне заняты или зарезервированы UDP-порты: " + string.Join(", ", result.Ports ?? []) +
            (result.Count > 20 ? $" (всего {result.Count})" : "") + ".",
        "stale" => "Конфигурация изменилась после загрузки. Перечитайте её и выполните проверку снова.",
        "upgrade_required" => "Обновите службу на сервере. Установленная версия может записывать настройки в обход общей блокировки.",
        "retired_binary" => "На сервере ещё выполняются команды прежней версии службы. Дождитесь их завершения и повторите операцию.",
        "lock" => "Настройки сервера сейчас изменяет другой процесс. Повторите проверку после завершения операции.",
        "service" => "Не удалось подтвердить состояние установленной службы.",
        "service_changed" => "Состояние службы изменилось после проверки. Повторите проверку перед применением.",
        "stop_required" => "Изменение и восстановление доступны при остановленной службе. Сначала дождитесь выхода пользователей и остановите службу.",
        "journal" => "На сервере осталась незавершённая операция смены портов. Перечитайте состояние и восстановите конфигурацию.",
        "recovery_changed" => "Конфигурация была изменена после прерванной операции. Журнал сохранён для ручного восстановления.",
        "identity" => "Не удалось прочитать идентичность сервера для пакета обновления портов.",
        "protocol" => "Для настройки управляющих портов требуется служба с протоколом v2.",
        "config" => "Конфигурация сервера не соответствует формату v2.",
        "udp" => "При проверке с сервера служба не вернула подтверждённый UDP-ответ.",
        "probe_upgrade_required" => "Обновите службу на сервере для защищённой проверки UDP.",
        "probe_unavailable" => "Служба не подготовила защищённую проверку UDP.",
        "probe_busy" => "Слишком много активных UDP-проверок. Повторите через несколько секунд.",
        "changed" => "Конфигурация изменилась во время операции.",
        "interrupted" => "Операция была прервана.",
        "write" => "Не удалось подтвердить запись конфигурации.",
        _ => "Сервер не завершил проверку конфигурации, сокетов или резервов сессий. Проверьте доступ по SSH."
    };
}
