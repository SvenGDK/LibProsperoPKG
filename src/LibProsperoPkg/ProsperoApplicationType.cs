// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// The type of an application and its name in param.json (applicationDrmType). The publishing tools know four values:
//
//   standard     the full version, with a license
//   upgradable   a trial that becomes the full version with another license
//   demo         a demo, with a license
//   free         an application without a license
//
// A fake-signed package always has a license for the full version, so everything except a demo is "standard" in it.
#nullable enable
using System;

namespace LibProsperoPkg;

/// <summary>
/// The PS5 application type.
/// </summary>
public enum ProsperoApplicationType
{
    /// <summary>No specific application type (code <c>0</c>, "Not specified"). It is a full application.</summary>
    NotSpecified = 0,

    /// <summary>A full, paid standalone application (code <c>1</c>, "Paid Standalone Full App").</summary>
    PaidStandaloneFullApp = 1,

    /// <summary>An upgradable application (code <c>2</c>, "Upgradable App").</summary>
    UpgradableApp = 2,

    /// <summary>A demo application (code <c>3</c>, "Demo App").</summary>
    DemoApp = 3,

    /// <summary>A free-to-play application with in-app purchases (code <c>4</c>, "Freemium App").</summary>
    FreemiumApp = 4,
}

/// <summary>
/// The names of the application types and their values in param.json. See the file header.
/// </summary>
public static class ProsperoApplicationTypes
{
    /// <summary>applicationDrmType of a full application.</summary>
    public const string DrmStandard = "standard";

    /// <summary>applicationDrmType of a demo.</summary>
    public const string DrmDemo = "demo";

    /// <summary>applicationDrmType for a fake-signed package.</summary>
    public static string ApplicationDrmType(ProsperoApplicationType type) => type == ProsperoApplicationType.DemoApp ? DrmDemo : DrmStandard;

    /// <summary>The display name for an application type.</summary>
    public static string DisplayName(ProsperoApplicationType type) => type switch
    {
        ProsperoApplicationType.PaidStandaloneFullApp => "Paid Standalone Full App",
        ProsperoApplicationType.UpgradableApp => "Upgradable App",
        ProsperoApplicationType.DemoApp => "Demo App",
        ProsperoApplicationType.FreemiumApp => "Freemium App",
        _ => "Not specified",
    };

    /// <summary>
    /// Parses an application-type display name (case-insensitive) into the enum. Unknown or empty
    /// input yields <see cref="ProsperoApplicationType.NotSpecified"/>.
    /// </summary>
    public static ProsperoApplicationType Parse(string? name)
    {
        if (string.IsNullOrWhiteSpace(name))
            return ProsperoApplicationType.NotSpecified;

        return name.Trim() switch
        {
            var s when s.Equals("Paid Standalone Full App", StringComparison.OrdinalIgnoreCase) => ProsperoApplicationType.PaidStandaloneFullApp,
            var s when s.Equals("Upgradable App", StringComparison.OrdinalIgnoreCase) => ProsperoApplicationType.UpgradableApp,
            var s when s.Equals("Demo App", StringComparison.OrdinalIgnoreCase) => ProsperoApplicationType.DemoApp,
            var s when s.Equals("Freemium App", StringComparison.OrdinalIgnoreCase) => ProsperoApplicationType.FreemiumApp,
            _ => ProsperoApplicationType.NotSpecified,
        };
    }
}
