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
        [JsonPropertyName("config_version")]
        public int ConfigVersion { get; set; } = 2;

        [JsonPropertyName("log_level")]
        public string LogLevel { get; set; } = "none";

        [JsonPropertyName("max_protocol_version")]
        public string MaxProtocolVersion { get; set; } = "auto";

        [JsonPropertyName("tunnel_max_mss")]
        public int TunnelMaxMss { get; set; } = 1400;

        [JsonPropertyName("experimental_kernel_rules")]
        public bool KernelRules { get; set; } = true;

        [JsonPropertyName("dns_resolver_enabled")]
        public bool DnsResolverEnabled { get; set; } = true;

        [JsonPropertyName("routing_mode")]
        public string RoutingMode { get; set; } = "split";

        [JsonPropertyName("full_routing_profile_id")]
        public string FullRoutingProfileId { get; set; } = "";

        [JsonPropertyName("primary_profile_id")]
        public string PrimaryProfileId { get; set; } = "";

        [JsonPropertyName("pending_package_routing")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public PackageRoutingPreference? PendingPackageRouting { get; set; }

        [JsonPropertyName("rule_lists")]
        public List<RuleList> RuleLists { get; set; } = [];

        [JsonPropertyName("rule_choices")]
        public Dictionary<string, string> RuleChoices { get; set; } = new();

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
