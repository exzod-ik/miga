using System.Security.Cryptography;
using System.Text;
using MIGA_Agent.Models;
using Origin = MIGA_Agent.Services.RulePlan.Origin;

namespace MIGA_Agent.Services;

internal static class RulePriority
{
    internal static Origin? Select(Origin[] candidates, string? choice) =>
        candidates.All(r => r.Server == candidates[0].Server) ? candidates[0] :
            candidates.FirstOrDefault(r => r.Id == choice);
}

internal static class RuleChoiceKeys
{
    internal static (string Group, string Key) Resolve(ClientConfig config, RedirectKind kind, string value,
        Origin[] top, Origin[] all, Dictionary<string, List<Origin>> inactiveDomains)
    {
        string Group(Origin[] owners, Func<Origin, string> identity) =>
            kind + ":" + string.Join("|", owners.Select(r => r.Id + "@" + identity(r)));
        string ChoiceKey(string owners) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(owners + ":" + value.ToLowerInvariant())));
        string? ImportedKey(Origin[] owners)
        {
            var shared = ChoiceKey(Group(owners, r => config.Servers[r.Server].SharedId ?? r.ServerId));
            return config.RuleChoices.ContainsKey(shared) ? shared : null;
        }

        var group = Group(top, r => r.ServerId);
        string key = ChoiceKey(group);
        if (kind == RedirectKind.Domain && config.RuleChoices.Count > 0 && !config.RuleChoices.ContainsKey(key))
        {
            key = ImportedKey(top) ?? key;
            if (top[0].Local && inactiveDomains.Count > 0 && !config.RuleChoices.ContainsKey(key))
            {
                var extended = top.Concat(RulePlan.Wildcards(value).Where(pattern => pattern != value)
                    .SelectMany(pattern => inactiveDomains.GetValueOrDefault(pattern) ?? []))
                    .DistinctBy(r => r.Id).OrderBy(r => r.Id, StringComparer.Ordinal).ToArray();
                if (extended.Length > top.Length && ImportedKey(extended) is { } fullKey &&
                    all.Any(r => r.Id == config.RuleChoices[fullKey] && r.Value == value)) key = fullKey;
            }
        }
        return (group, key);
    }
}
