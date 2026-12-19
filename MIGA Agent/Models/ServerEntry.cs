using System;
using System.Collections.Generic;
using System.Text;
using System.Text.Json.Serialization;

namespace MIGA_Agent.Models
{
    /// <summary>
    /// Настройки одного сервера внутри клиентского конфига (элемент массива servers).
    /// </summary>
    public class ServerEntry
    {
        [JsonPropertyName("protocol")]
        public ServerProtocol Protocol { get; set; }

        [JsonPropertyName("enabled")]
        public bool Enabled { get; set; } = true;

        [JsonPropertyName("hidden_from_routes")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
        public bool HiddenFromRoutes { get; set; }

        [JsonPropertyName("profile_id")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? ProfileId { get; set; }

        [JsonPropertyName("credential_id")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? CredentialId { get; set; }

        [JsonIgnore]
        internal string? StoredCredentialId => CredentialId ?? ProfileId;

        [JsonPropertyName("requires_invitation")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
        public bool RequiresInvitation { get; set; }

        [JsonPropertyName("shared_id")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? SharedId { get; set; }

        [JsonPropertyName("package_import_sources")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public List<string>? PackageImportSources { get; set; }

        [JsonPropertyName("connection_name")]
        public string ConnectionName { get; set; } = string.Empty;

        [JsonPropertyName("server_ip")]
        public string ServerIp { get; set; } = string.Empty;

        [JsonPropertyName("control_ports")]
        public PortRange ControlPorts { get; set; } = new PortRange();

        [JsonPropertyName("rule_binding")]
        public RuleBinding Binding { get; set; } = new();

        [JsonPropertyName("child_processes")]
        public List<string> ChildProcesses { get; set; } = [];

        [JsonPropertyName("redirect_processes")]
        public List<string> RedirectProcesses { get; set; } = new List<string>();

        [JsonPropertyName("redirect_ips")]
        public List<string> RedirectIps { get; set; } = new List<string>();

        [JsonPropertyName("redirect_domains")]
        public List<string> RedirectDomains { get; set; } = new List<string>();
    }
}
