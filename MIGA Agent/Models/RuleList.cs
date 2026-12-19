using System.Text.Json.Serialization;

namespace MIGA_Agent.Models;

public sealed record RuleList(
    string Id, string Name, string[] Apps, string[] Domains, string[] Ips,
    string? Source = null, long RemoteId = 0, long Version = 0)
{
    public string[] ChildApps { get; init; } = [];

    public bool IncludesChildren(string app) => ChildApps.Contains(app, StringComparer.OrdinalIgnoreCase);

    public RuleList WithApps(string[] apps) => this with
    {
        Apps = apps,
        ChildApps = apps.Intersect(ChildApps, StringComparer.OrdinalIgnoreCase).ToArray()
    };

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public bool EnableWhenAssigned { get; init; }

    [JsonIgnore]
    public int Count => Apps.Length + Domains.Length + Ips.Length;
}

[method: JsonConstructor]
public sealed record RuleBinding(bool Manual, Dictionary<string, bool> Lists)
{
    public RuleBinding() : this(true, new()) { }

    public RuleBinding Snapshot() => new(Manual, new(Lists));
}
