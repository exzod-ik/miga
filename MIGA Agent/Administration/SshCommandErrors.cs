using System.IO;
using System.Net.Sockets;
using System.Text.Json;
using Renci.SshNet.Common;

namespace MIGA_Agent.Services;

public sealed class SshCommandFailure : IOException
{
    public int? ExitStatus { get; }
    internal string? ServerErrorCode { get; }
    internal bool PageOptionUnsupported { get; }

    public SshCommandFailure(string response, int? exitStatus = null, string diagnostic = "")
        : this(exitStatus, diagnostic, ReadServerError(response))
    {
    }

    private SshCommandFailure(int? exitStatus, string diagnostic, (string? Code, bool PageOptionUnsupported) serverError)
        : base(FormatMessage(serverError.Code, exitStatus, diagnostic))
    {
        ExitStatus = exitStatus;
        ServerErrorCode = serverError.Code;
        PageOptionUnsupported = serverError.PageOptionUnsupported ||
            (serverError.Code == null && exitStatus is 1 or 2 && ReportsUnsupportedPageOption(diagnostic));
    }

    private static bool ReportsUnsupportedPageOption(string diagnostic)
    {
        var message = diagnostic.AsSpan().Trim();
        if (message.StartsWith("miga-server: ", StringComparison.Ordinal) ||
            message.StartsWith("miga_server: ", StringComparison.Ordinal))
            message = message["miga-server: ".Length..];
        return message is "unknown option --page" or "unknown option: --page" or
            "unknown option '--page'" or "unrecognized option '--page'" or "unsupported option --page";
    }

    private static readonly HashSet<string> KnownReasons = new(StringComparer.Ordinal)
    {
        "invalid_server_configuration", "invalid_interface", "invalid_log_level", "invalid_dns_server",
        "server_ipv4_not_assigned", "server_ipv4_ambiguous",
        "unsupported_state_directory", "unsupported_existing_protocol", "unknown_legacy_configuration",
        "invalid_legacy_ports", "invalid_legacy_keys", "automatic_interface_unavailable", "invalid_outgoing_interface",
        "unsafe_backup_symlink", "persistent_firewall_conflict", "rollback_temporary_exists", "rollback_displaced_exists",
        "backup_restore_failed", "unsupported_service_state", "unsupported_service_command", "running_server_identity_unknown",
        "running_server_command_unknown", "legacy_restart_failed", "legacy_restart_identity_unknown", "legacy_restart_timeout",
        "server_start_failed", "server_readiness_timeout", "dependency_preparation_failed", "invalid_server_host",
        "duplicate_configuration_key", "invalid_existing_server_host", "unsupported_legacy_version", "unexpected_candidate_version",
        "unsupported_service_unit_path", "unsupported_service_overrides", "service_unit_reload_required",
        "invalid_forwarding_state", "server_update_interrupted", "root_required", "systemd_required",
        "unsupported_package_manager", "package_command_failed", "legacy_configuration_expected", "virtual_subnet_conflict",
        "invalid_control_range", "control_port_conflict", "legacy_icmp_persistence_not_regular",
        "missing_dependency_python3", "missing_dependency_ip", "missing_dependency_iptables", "missing_dependency_conntrack",
        "missing_dependency_systemctl", "missing_dependency_install", "missing_dependency_sysctl", "missing_dependency_ethtool",
        "missing_dependency_bash", "missing_dependency_cp", "missing_dependency_awk",
        "missing_bootstrap_bash", "missing_bootstrap_timeout", "missing_bootstrap_install", "missing_bootstrap_cp",
        "missing_bootstrap_mktemp", "missing_bootstrap_chmod", "missing_bootstrap_mv", "missing_bootstrap_rm",
        "missing_bootstrap_cat", "missing_bootstrap_dirname", "missing_bootstrap_readlink", "missing_bootstrap_ln",
        "missing_bootstrap_mkdir", "missing_bootstrap_rmdir", "missing_bootstrap_sha256sum",
        "server_binary_execution_failed", "server_binary_checksum_failed", "server_binary_missing"
    };

    private static string FormatMessage(string? serverErrorCode, int? exitStatus, string diagnostic)
    {
        string details = SafeDiagnostic(diagnostic);
        string? serverMessage = ServerMessage(serverErrorCode);
        string message = serverMessage == null
            ? (details.Length == 0 ? "Команда на сервере завершилась с ошибкой." : details)
            : (details.Length == 0 ? serverMessage : serverMessage + " " + details);
        return message + " Код завершения " +
            (exitStatus?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "неизвестен") + ".";
    }

    private static string SafeDiagnostic(string diagnostic)
    {
        if (diagnostic.Length > 1024 * 1024) return "";
        var details = new List<string>();
        foreach (string source in diagnostic.Split('\n'))
        {
            string line = source.TrimEnd('\r');
            string? message = line switch
            {
                "root_required" => "Для установки нужны права root.",
                "invalid_outgoing_interface" => "Выходной интерфейс не найден или его имя недопустимо. Проверьте имя командой ip -4 route show default.",
                "server_ipv4_not_assigned" => "Выбранный IPv4-адрес не назначен серверу. Откройте список адресов заново.",
                "server_ipv4_ambiguous" => "Этот IPv4-адрес назначен нескольким интерфейсам. Выберите другой адрес.",
                "automatic_interface_unavailable" => "Не удалось определить выходной интерфейс по маршруту IPv4. Проверьте маршруты сервера.",
                "server_binary_execution_failed" => "На сервере не запускается загруженный miga_server. Проверьте архитектуру и совместимость пакета с системой.",
                "unexpected_candidate_version" => "Версия загруженного miga_server не совпадает с версией из ServerVersion.inc. Проверьте комплект установщика.",
                "server_binary_checksum_failed" => "Не удалось подтвердить контрольную сумму загруженного miga_server.",
                "server_install_error stage=stop_service" => "Не удалось остановить службу.",
                "server_install_error stage=rx_ring" => "Не удалось настроить очередь приёма сетевого адаптера. Проверьте журнал службы miga-rx-ring.",
                "server_install_error stage=install_files" => "Не удалось разместить файлы службы на сервере.",
                "server_install_error stage=ip_forward" => "Не удалось включить переадресацию IPv4.",
                "server_install_error stage=start_service" => "Не удалось запустить службу. Проверьте её журнал.",
                "server_install_error stage=legacy_firewall" => "Не удалось удалить устаревшее правило ICMP.",
                _ => null
            };
            if (message != null) details.Add(message);
            else if (KnownReasons.Contains(line)) details.Add("reason=" + line + ".");
            else if (line.StartsWith("server_update_error reason=", StringComparison.Ordinal) && KnownReasons.Contains(line["server_update_error reason=".Length..])) details.Add(line);
            else
            {
                var match = System.Text.RegularExpressions.Regex.Match(line, @"\Aserver_dependency_error manager=(none|apt-get|dnf|yum) stage=(preflight|refresh|install|verify) reason=([a-z0-9_]+) code=([0-9]{1,3})\z");
                if (match.Success && KnownReasons.Contains(match.Groups[3].Value) && int.TryParse(match.Groups[4].Value, out int code) && code <= 255)
                    details.Add(match.Value);
            }
            if (details.Count == 4) break;
        }
        return string.Join(" ", details);
    }

    private static (string? Code, bool PageOptionUnsupported) ReadServerError(string response)
    {
        if (response.Length > 1024 * 1024) return default;
        try
        {
            using var document = JsonDocument.Parse(response);
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("error", out var error) ||
                error.ValueKind != JsonValueKind.String)
                return default;
            string? code = error.GetString();
            bool unsupported = code == "pagination_unavailable" ||
                ((code is "unknown_option" or "unsupported_option") &&
                root.TryGetProperty("option", out var option) && option.ValueKind == JsonValueKind.String &&
                option.GetString() == "--page");
            return (code, unsupported);
        }
        catch (JsonException) { return default; }
    }

    private static string? ServerMessage(string? code)
    {
        string? message = code switch
        {
            "client_revoked" => "Приглашение отозвано.",
            "invalid_limit" => "Проверьте допустимые значения лимитов.",
            "invalid_id" or "client_not_found" => "Клиент не найден. Обновите список клиентов и выберите клиента повторно.",
            "client_add_failed" or "client_update_failed" or "client_revoke_failed" or "database_unavailable" => "Сервер не смог записать данные клиентов. Проверьте доступность базы и свободное место на сервере.",
            "config_read_failed" or "config_write_failed" or "config_sync_failed" => "Сервер не смог сохранить настройки. Проверьте права и свободное место на сервере.",
            "invalid_request" or "unknown_operation" or "unknown_scope" => "Сервер не поддерживает запрос. Обновите приложение и службу до совместимых версий.",
            "permission_denied" => "Для управления нужна действующая роль администратора сервера.",
            "admin_identity_changed" => "Идентичность выбранного подключения изменилась. Проверьте сервер и права перед командой.",
            "revision_conflict" => "Данные на сервере изменились. Обновите их перед повторным редактированием.",
            "admin_timeout" or "admin_response_unavailable" or "operation_outcome_unknown" => "Сервер не подтвердил результат команды. Повтор того же запроса сохранит его идентификатор.",
            "session_not_ready" or "session_changed" or "profile_not_configured" => "Подключение к выбранному серверу недоступно. Дождитесь активного VPN-сеанса.",
            "session_admin_unsupported" => "Сервер не поддерживает управление через этот VPN-сеанс.",
            "dns_apply_failed" or "dns_reconcile_pending" => "Сервер не подтвердил применение DNS. Обновите состояние службы перед повторной попыткой.",
            "request_conflict" => "Идентификатор уже использован для другой команды.",
            "admin_busy" => "Сервер занят другой административной операцией. Проверьте её состояние.",
            "server_not_running" => "Служба MIGA остановлена.",
            "control_ports_too_narrow" => "Новый диапазон должен содержать минимум три порта UDP.",
            "control_ports_unchanged" => "Этот диапазон уже действует.",
            "control_ports_busy" or "settings_update_busy" => "На сервере уже выполняется изменение конфигурации.",
            "control_port_occupied" or "control_port_unavailable" => "Один из портов занят или недоступен.",
            "control_ports_session_reserve" => "Недостаточно свободных портов для рабочих сеансов.",
            "control_ports_entry_unavailable" or "control_ports_check_failed" => "Сервер не смог подготовить проверку нового входа.",
            "control_entry_route_unavailable" => "Локальная служба не подтвердила прямой маршрут проверки управляющих портов.",
            "control_entry_target_unavailable" => "Не удалось получить реальный IPv4 выбранного сервера для проверки управляющих портов.",
            "control_ports_operation_not_found" or "control_ports_update_unavailable" => "Обновите состояние. Пакет операции пока недоступен.",
            "response_too_large" => "Текущий маршрут не позволяет получить ответ управления. Выберите сеть с большим MTU.",
            "unsupported_time_service" => "Для активной службы NTP запуск синхронизации из MIGA недоступен.",
            _ => null
        };
        return message == null ? null : message + " reason=" + code;
    }
}

public static class SshCommandErrors
{
    public static string UserMessage(Exception error) => UserMessage(error, useSshFallback: true);

    internal static string UserMessage(Exception error, bool useSshFallback) => error switch
    {
        ServerAdminAccessException or ServerAdminOutcomeUnknownException => error.Message,
        SshCommandFailure failure => failure.Message,
        SshOperationTimeoutException or TimeoutException or OperationCanceledException => "Истекло время ожидания сервера. Отключитесь и подключитесь к серверу повторно перед следующей командой.",
        InvalidDataException => "Проверьте имя клиента и лимиты. Если значения корректны, обновите приложение и службу до совместимых версий.",
        JsonException or FormatException or OverflowException or KeyNotFoundException => "Получен неподдерживаемый ответ сервера. Обновите приложение и службу до совместимых версий.",
        _ when !useSshFallback => "Не удалось выполнить действие в MIGA. Проверьте состояние сеанса управления.",
        SshException or SocketException or IOException or ObjectDisposedException or InvalidOperationException => "SSH-соединение недоступно. Отключитесь и подключитесь к серверу повторно перед следующей командой.",
        _ => "Команда не выполнена. Проверьте SSH, версию сервера и права администратора."
    };
}
