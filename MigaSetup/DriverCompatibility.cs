using System;

public enum RemovalRestriction { Unknown, External, Shared, None }

public static class DriverCompatibility
{
    public static readonly Version Bundled = new Version(3, 6, 2, 1);

    public static bool CanRemove(bool selected, bool owned, bool exclusive) => selected && owned && exclusive;

    public static RemovalRestriction RemovalBlock(string owner, string current, bool? shared)
    {
        if (owner == "external") return RemovalRestriction.External;
        if (string.IsNullOrEmpty(current) || current != owner || !shared.HasValue) return RemovalRestriction.Unknown;
        return shared.Value ? RemovalRestriction.Shared : RemovalRestriction.None;
    }

    public static bool IsBundled(string hash) => hash == "8623A9C34531CF73DE4286AD518B84AF03A331C78959769A1CA38723E3258984";

    public static bool CanReuse(Version package, Version binary, uint api, string hash)
    {
        return package >= Bundled && package == binary && api == 0x06023000 &&
            (package > Bundled || IsBundled(hash));
    }
}
