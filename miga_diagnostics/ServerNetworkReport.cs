using System.Text.Json.Nodes;

namespace Miga.Diagnostics;

public static class ServerNetworkReport
{
    public static string FormatInterval(JsonObject before, JsonObject after)
    {
        if (before["network"] is not JsonObject first || after["network"] is not JsonObject last ||
            first["delta"] is not JsonObject a || last["delta"] is not JsonObject b ||
            first["interface"]?.ToJsonString() != last["interface"]?.ToJsonString())
            return "Сетевые показатели за ступень недоступны.";
        var copy = (JsonObject)after.DeepClone();
        var delta = new JsonObject();
        foreach (var item in b)
            delta[item.Key] = item.Value is JsonValue end && end.TryGetValue<ulong>(out var y) &&
                a[item.Key] is JsonValue begin && begin.TryGetValue<ulong>(out var x) && y >= x ? JsonValue.Create(y - x) : null;
        copy["network"]!["delta"] = delta;
        copy["network"]!["elapsed_ms"] = Math.Max(0, (last["elapsed_ms"]?.GetValue<long>() ?? 0) - (first["elapsed_ms"]?.GetValue<long>() ?? 0));
        return Format(copy, before).Detail.Replace("За сеанс:", "За ступень:");
    }

    public static (string Status, string Detail) Format(JsonObject response) => Format(response, null);

    private static bool AppendPacketPaths(List<string> lines, JsonObject response, JsonObject? before)
    {
        if (response["packet_paths"] is not JsonObject paths) return false;
        var baseline = before?["packet_paths"] as JsonObject;
        if (before != null && baseline == null) return false;
        var warning = false;
        var summary = new List<string>();
        foreach (var (key, value) in paths)
        {
            if (value is not JsonObject path) continue;
            var parts = key.Split('/');
            if (parts.Length != 3 || parts[0] is not ("to_tun" or "to_client") ||
                parts[1] is not ("ipv4" or "ipv6") || parts[2] is not ("tcp" or "udp")) continue;
            ulong? Count(string name)
            {
                if (path[name] is not JsonValue end || !end.TryGetValue<ulong>(out var y)) return null;
                if (baseline == null || name == "pending") return y;
                return baseline[key] is JsonObject previous && previous[name] is JsonValue start &&
                    start.TryGetValue<ulong>(out var x) && x <= y ? y - x : null;
            }
            if (Count("sent") is not ulong sent || Count("errors") is not ulong errors ||
                Count("dropped") is not ulong dropped || Count("pending") is not ulong pending ||
                Count("over_50ms") is not ulong slow) continue;
            if (sent == 0 && errors == 0 && dropped == 0 && pending == 0 && slow == 0) continue;
            var direction = parts[0] == "to_tun" ? "Клиент → TUN" : "TUN → клиент";
            var maximum = baseline == null && sent > 0 && Count("max_ns") is ulong ns
                ? $", максимум {ns / 1_000_000.0:F3} мс" : "";
            summary.Add($"{direction} IPv{parts[1][3]} {parts[2].ToUpperInvariant()} — передано {sent}, дольше 50 мс {slow}, " +
                $"ошибок {errors}, отброшено {dropped}, ожидают отправки {pending}{maximum}.");
            warning |= slow > 0 || errors > 0 || dropped > 0;
        }
        if (summary.Count > 0)
        {
            var period = baseline == null ? "с запуска службы" : "за ступень";
            lines.Add($"Время от чтения до вызова отправки последнего фрагмента по всем клиентам {period}. Остаток очереди дан на момент замера.");
            lines.AddRange(summary);
        }
        return warning;
    }

    private static (string Status, string Detail) Format(JsonObject response, JsonObject? before)
    {
        if (response["ok"]?.GetValue<bool>() != true || response["network"] is not JsonObject network)
            return ("unavailable", "Служба не предоставила сетевые показатели. Возможно, требуется её обновление.");
        var lines = new List<string>();
        var name = network["interface"]?.GetValue<string>();
        var elapsed = network["elapsed_ms"]?.GetValue<long>() ?? 0;
        lines.Add($"Интерфейс: {(string.IsNullOrEmpty(name) ? "не определён" : name)}; интервал наблюдения: {elapsed / 1000.0:F1} с.");
        if (network["ring"] is JsonObject ring)
            lines.Add($"RX-кольцо: {ring["rx"]}, максимум: {ring["rx_max"]}.");
        else lines.Add("Размер RX-кольца: нет данных.");
        if (network["socket_rcvbuf"] is JsonValue buffer)
            lines.Add($"Буфер приёма сокета службы: {buffer.GetValue<long>() / 1048576.0:F1} МиБ.");
        var delta = network["delta"] as JsonObject ?? new JsonObject();
        ulong? Value(string key) => delta[key] is JsonValue value && value.TryGetValue<ulong>(out var number) ? number : null;
        string Count(string key) => Value(key)?.ToString("N0") ?? "нет данных";
        lines.Add($"За сеанс: принято интерфейсом {Count("interface/rx_packets")} пакетов, отправлено {Count("interface/tx_packets")}.");
        lines.Add($"Отброшено сокетом службы: {Count("socket/drops")}.");
        var warning = Value("socket/drops") is > 0;
        var anyCounter = delta.Any(item => item.Value is JsonValue);
        foreach (var (key, label) in new[] {
            ("interface/rx_dropped", "RX drops интерфейса"), ("interface/rx_errors", "Ошибки RX"),
            ("interface/rx_missed_errors", "Пропуски RX"), ("interface/rx_fifo_errors", "Ошибки RX FIFO"),
            ("interface/tx_dropped", "TX drops интерфейса"), ("interface/tx_errors", "Ошибки TX") })
        {
            lines.Add($"{label}: {Count(key)}.");
            warning |= Value(key) is > 0;
        }
        var driver = delta.Where(item => item.Key.StartsWith("driver/", StringComparison.Ordinal)).ToArray();
        var driverAvailable = driver.Any(item => item.Value is JsonValue);
        var changed = false;
        foreach (var item in driver)
        {
            var count = Value(item.Key);
            if (count is not > 0) continue;
            changed = true; warning = true;
            var label = item.Key[7..];
            var split = label.LastIndexOf('/');
            if (split >= 0) label = label[..split] + $" [счётчик {label[(split + 1)..]}]";
            var meaning = item.Key.Contains("oob", StringComparison.OrdinalIgnoreCase) ? " — не хватило приёмных буферов карты" : "";
            lines.Add($"Драйвер: {label} +{count:N0}{meaning}.");
        }
        if (!changed) lines.Add(driverAvailable ? "Доступные счётчики потерь и ошибок RX драйвера: прироста нет." : "Счётчики потерь RX драйвера: нет данных.");
        foreach (var suffix in new[] { "/dropped", "/time_squeeze" })
        {
            var entries = delta.Where(item => item.Key.StartsWith("softnet/", StringComparison.Ordinal) && item.Key.EndsWith(suffix, StringComparison.Ordinal)).ToArray();
            var valid = entries.Length > 0 && entries.All(item => Value(item.Key).HasValue);
            var total = valid ? entries.Aggregate(0UL, (sum, item) => sum + Value(item.Key)!.Value) : (ulong?)null;
            var label = suffix == "/dropped" ? "Отброшено сетевым стеком (все CPU)" : "Исчерпан бюджет обработки сети (не число потерянных пакетов)";
            lines.Add($"{label}: {total?.ToString("N0") ?? "нет данных"}.");
            warning |= total is > 0;
        }
        if (network["unavailable"] is JsonArray missing && missing.Count > 0)
            lines.Add("Недоступные источники: " + string.Join(", ", missing.Select(item => item?.GetValue<string>())) + ".");
        if (network["invalid"] is JsonArray invalid && invalid.Count > 0)
            lines.Add("Часть изменений не вычислена: счётчик сброшен, источник изменился или один из снимков отсутствует.");
        lines.Add("Прирост относится ко всему интерфейсу/сетевому стеку и сокету службы, включая фоновый трафик. Счётчики могут перекрываться; их нельзя складывать или считать процентом потерь теста.");
        warning |= AppendPacketPaths(lines, response, before);
        return (warning ? "warning" : anyCounter ? "info" : "unavailable", string.Join("\n", lines));
    }
}
