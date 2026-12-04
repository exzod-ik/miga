using System;
using System.Collections.Generic;
using System.Text;
using System.Text.Json.Serialization;

namespace MIGA_Agent.Models
{
    /// <summary>
    /// Корневая структура клиентского конфига: log_level, tunnel_max_mss и список серверов.
    /// </summary>
    public class ClientConfig
    {
        [JsonPropertyName("protocol")]
        public int Protocol { get; set; } = 2;

        [JsonPropertyName("log_level")]
        public string LogLevel { get; set; } = "none";

        [JsonPropertyName("tunnel_max_mss")]
        public int TunnelMaxMss { get; set; } = 1400;

        [JsonPropertyName("dns_resolver_enabled")]
        public bool DnsResolverEnabled { get; set; } = true;

        [JsonPropertyName("keep_split_after_last_profile")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
        public bool KeepSplitAfterLastProfile { get; set; }

        [JsonPropertyName("routing_mode")]
        public string RoutingMode { get; set; } = "split";

        [JsonPropertyName("full_routing_profile_id")]
        public string FullRoutingProfileId { get; set; } = "";

        [JsonPropertyName("primary_profile_id")]
        public string PrimaryProfileId { get; set; } = "";

        [JsonPropertyName("pending_package_routing")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public PackageRoutingPreference? PendingPackageRouting { get; set; }

        [JsonPropertyName("servers")]
        public List<ServerEntry> Servers { get; set; } = new List<ServerEntry>();
    }

    public sealed class PackageRoutingPreference
    {
        [JsonPropertyName("primary")]
        public string Primary { get; set; } = "";
        [JsonPropertyName("split")]
        public bool Split { get; set; }
    }
}
