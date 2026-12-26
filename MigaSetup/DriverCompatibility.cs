using System;

public static class DriverCompatibility
{
    public static readonly Version Bundled = new Version(3, 6, 2, 1);

    public static bool CanReuse(Version package, Version binary, uint api, string hash)
    {
        return package >= Bundled && package == binary && api == 0x06023000 &&
            (package > Bundled || hash == "8623A9C34531CF73DE4286AD518B84AF03A331C78959769A1CA38723E3258984");
    }
}