using System.IO;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace MIGA_Agent.Services;

internal static class ServerLifecycle
{
    private const string WithoutPython = """
        if [ "$(id -u)" != 0 ]; then
            printf '%s\n' '{"status":"error","reason":"root_required"}'
        elif [ "$(systemctl show --property=LoadState --value miga_server.service 2>/dev/null)" = not-found ] &&
             [ "$(systemctl show --property=ActiveState --value miga_server.service 2>/dev/null)" = inactive ]; then
            for artifact in /usr/local/miga_server /usr/local/bin/miga-server /etc/miga/config.json /etc/miga/.miga-control-ports.journal /etc/miga/.miga-control-ports.last /etc/systemd/system/miga_server.service /etc/systemd/system/miga-rx-ring.service /usr/local/libexec/miga-rx-ring /etc/sysctl.d/90-miga-v2.conf /var/lib/miga/identity /var/lib/miga/clients.sqlite3; do
                if [ -e "$artifact" ] || [ -L "$artifact" ]; then
                    printf '%s\n' '{"status":"error","reason":"python_required"}'
                    exit 0
                fi
            done
            printf '%s\n' '{"status":"clean"}'
        else
            printf '%s\n' '{"status":"error","reason":"python_required"}'
        fi
        """;

    internal sealed record Result(string Status, string? Reason = null, string? Host = null,
        string? Version = null, bool Active = false, int[]? Ports = null, int? Invitations = null,
        [property: JsonPropertyName("server_fingerprint")] string? ServerFingerprint = null,
        [property: JsonPropertyName("max_sessions")] int MaxSessions = 0,
        [property: JsonPropertyName("pending_ports")] bool PendingPorts = false,
        string? Dns = null, string? Log = null,
        string[]? Files = null, string[]? Units = null, string[]? Chains = null, string[]? Hooks = null,
        string? Token = null, string[]? Directories = null);

    private static readonly Lazy<string> Script = new(() =>
    {
        using var stream = typeof(ServerLifecycle).Assembly.GetManifestResourceStream("MIGA.Admin.ServerLifecycle")
            ?? throw new InvalidOperationException("Компонент управления установкой отсутствует в сборке.");
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd().Replace("\r\n", "\n");
    });
    private static readonly JsonSerializerOptions JsonOptions = new() { PropertyNameCaseInsensitive = true };

    internal static async Task<Result> ExecuteAsync(ISshManager ssh, string operation, string? token = null)
    {
        if (operation is not ("inspect" or "recover" or "preview" or "remove" or "preview-full" or "remove-full"))
            throw new ArgumentOutOfRangeException(nameof(operation));
        bool remove = operation is "remove" or "remove-full";
        if (remove && (token is not { Length: 64 } || !token.All(char.IsAsciiHexDigit)))
            throw new InvalidDataException("Проверьте состав установки перед удалением.");
        string fallback = operation == "inspect" ? WithoutPython.Replace("\r\n", "\n")
            : "printf '%s\\n' '{\"status\":\"error\",\"reason\":\"python_required\"}'";
        string args = remove ? operation + " " + token : operation;
        string remote = $"if command -v python3 >/dev/null 2>&1; then\npython3 - {args} <<'MIGA_ADMIN_LIFECYCLE'\n{Script.Value}\nMIGA_ADMIN_LIFECYCLE\nelse\n{fallback}\nfi";
        string reply = await ssh.ExecuteCheckedAsync(remote, remove ? TimeSpan.FromMinutes(5) : TimeSpan.FromSeconds(30));
        if (reply.Length > 16384) throw new InvalidDataException("Слишком большой ответ сервера.");
        return JsonSerializer.Deserialize<Result>(reply, JsonOptions) ?? throw new InvalidDataException("Сервер не вернул результат проверки.");
    }

    internal static bool CanConfirmRemoval(Result preview) =>
        preview.Status == "preview" && preview.Token is { Length: 64 } token && token.All(char.IsAsciiHexDigit) &&
        preview.Files is { Length: > 0 };

    internal static string Failure(string? reason) => reason switch
    {
        "root_required" => "Для этой операции войдите по SSH с правами root.",
        "python_required" => "Не удалось проверить установленную службу. Проверьте наличие Python 3 и состояние службы на сервере.",
        "service_query" => "Не удалось прочитать состояние службы через systemd.",
        "incomplete" => "Обнаружены остатки или неполная установка службы. Проверьте её в диагностике перед дальнейшими действиями.",
        "unsupported" => "Обнаружена установка другого формата. Этот мастер поддерживает штатную установку службы с протоколом v2.",
        "foreign_unit" or "foreign_process" => "Служба или её параметры отличаются от штатной установки службы. Требуется ручная проверка.",
        "private_state" => "Не удалось подтвердить защиту ключей и базы приглашений на сервере.",
        "foreign_files" => "Обнаружены файлы с неожиданным содержимым, владельцем или типом. Требуется ручная проверка.",
        "foreign_firewall" => "В цепочках MIGA или ссылках на них обнаружены сторонние правила. Требуется ручная проверка.",
        "persistent_firewall" => "Сохранённые правила firewall содержат цепочки MIGA. Требуется ручная проверка этих файлов.",
        "busy" or "service_transition" => "На сервере идёт другая операция. Дождитесь её завершения и повторите проверку.",
        "pending_ports" => "Сначала восстановите конфигурацию после незавершённой смены портов.",
        "changed" => "Установка изменилась после подтверждения. Откройте новый список компонентов.",
        _ => "Не удалось проверить установку. Проверьте SSH и откройте диагностику сервера."
    };

    internal static string Partial(string? stage) => stage switch
    {
        "stop" => "остановка служб",
        "firewall" => "очистка правил MIGA",
        "disable" => "отключение автозапуска",
        "files" => "удаление файлов",
        "verify" => "итоговая проверка",
        _ => "неизвестный этап"
    };
}
