// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// The values of param.json that other parts of a package repeat.
#nullable enable
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace LibProsperoPkg.PKG;

/// <summary>The content of param.json and its values for the other parts of a package.</summary>
internal sealed class ProsperoPackageParam
{
    /// <summary>The value for a version that is zero or missing: 2.00. The console refuses packages without these versions.</summary>
    private const string LowestVersion = "0x0200000000000000";

    // Values of applicationDrmType: an application without a license, and the full version of a game.
    private const string Free = "free", Standard = "standard";

    private const string DrmField = "applicationDrmType", SdkField = "sdkVersion", SystemField = "requiredSystemSoftwareVersion";

    private ProsperoPackageParam(byte[] data) => Data = data;

    /// <summary>param.json as it is stored in the package.</summary>
    public byte[] Data { get; }

    /// <summary>Empty when param.json has none.</summary>
    public string ContentId { get; private set; } = "";

    public string ContentVersion { get; private set; } = "01.000.000";
    public string MasterVersion { get; private set; } = "01.00";
    public string RequiredSystemSoftwareVersion { get; private set; } = "0x0000000000000000";
    public string ApplicationDrmType { get; private set; } = Free;
    public string TitleName { get; private set; } = "";

    /// <summary>Empty when param.json has none.</summary>
    public string SdkVersion { get; private set; } = "";

    /// <summary>
    /// The content version with two digits for the first part and three for each of the others: "01.002.003"
    /// is 0x01002003.
    /// </summary>
    public uint PackedContentVersion { get; private set; }

    /// <summary>
    /// The minimum system version the way the description of a package shows it: "0x0451000000000000" is
    /// "04.510.000.00000000".
    /// </summary>
    public string DisplaySystemVersion
    {
        get
        {
            string digits = RequiredSystemSoftwareVersion.Trim();
            if (digits.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
                digits = digits[2..];
            digits = digits.PadLeft(16, '0');
            return digits.Length == 16 && digits.All(char.IsAsciiHexDigit)
                ? $"{digits[..2]}.{digits[2..5]}.{digits[5..8]}.{digits[8..]}"
                : "00.000.000.00000000";
        }
    }

    /// <summary>True when the application only opens an address and needs no program for it.</summary>
    public bool HasLink { get; private set; }

    /// <summary>False for a free application. All others need a license.</summary>
    public bool NeedsLicense => ApplicationDrmType != Free;

    /// <summary>The version of the SDK as a number, or 0.</summary>
    public ulong SdkVersionNumber
        => SdkVersion.StartsWith("0x", StringComparison.OrdinalIgnoreCase) && ulong.TryParse(SdkVersion.AsSpan(2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out ulong version)
            ? version : 0;

    /// <summary>Reads param.json as it is. Only versions that are zero are raised.</summary>
    /// <param name="data">The file.</param>
    /// <exception cref="InvalidDataException">The file has no valid JSON.</exception>
    public static ProsperoPackageParam Read(byte[] data)
    {
        string text = Encoding.UTF8.GetString(data);
        foreach (string field in (string[])[SdkField, SystemField])
            text = Regex.Replace(text, $"(\"{field}\"\\s*:\\s*\")0x0+(\")", $"${{1}}{LowestVersion}$2");
        data = Encoding.UTF8.GetBytes(text);
        var param = new ProsperoPackageParam(data);
        using JsonDocument document = Parse(data);
        param.SetValues(document.RootElement);
        return param;
    }

    /// <summary>Reads param.json and prepares it for a fake-signed package. Versions that are missing are added.</summary>
    /// <param name="data">The file.</param>
    /// <param name="isApplication">False for an add-on.</param>
    /// <param name="hasProgram">
    /// True for an application with a program. It always has a license for the full version, so its applicationDrmType becomes
    /// "standard". With "upgradable" kstuff would start the trial. Demos stay demos.
    /// </param>
    /// <exception cref="InvalidDataException">The file has no valid JSON.</exception>
    public static ProsperoPackageParam ReadForFakePackage(byte[] data, bool isApplication, bool hasProgram)
    {
        string text = Encoding.UTF8.GetString(data);
        if (isApplication && hasProgram)
            text = Regex.Replace(text, $"(\"{DrmField}\"\\s*:\\s*\")(?!demo\")[^\"]*(\")", $"$1{Standard}$2");
        var missing = new List<(string Field, string Value)> { (SystemField, LowestVersion) };
        if (isApplication)
            missing.Add((SdkField, LowestVersion));
        if (isApplication && hasProgram)
            missing.Add((DrmField, Standard));
        using (JsonDocument document = Parse(Encoding.UTF8.GetBytes(text)))
            missing.RemoveAll(value => document.RootElement.TryGetProperty(value.Field, out _));
        foreach (var (field, value) in missing)
            text = text.Insert(text.IndexOf('{') + 1, $"\"{field}\": \"{value}\",");
        return Read(Encoding.UTF8.GetBytes(text));
    }

    private static JsonDocument Parse(byte[] data)
    {
        try
        {
            JsonDocument document = JsonDocument.Parse(data.AsMemory(data.AsSpan().StartsWith(Encoding.UTF8.Preamble) ? Encoding.UTF8.Preamble.Length : 0));
            if (document.RootElement.ValueKind == JsonValueKind.Object && document.RootElement.EnumerateObject().Any())
                return document;
            document.Dispose();
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException($"sce_sys/param.json cannot be read. {ex.Message}", ex);
        }
        throw new InvalidDataException("sce_sys/param.json has no values.");
    }

    private void SetValues(JsonElement root)
    {
        ContentId = Text(root, "contentId") ?? ContentId;
        ContentVersion = Text(root, "contentVersion") ?? ContentVersion;
        MasterVersion = Text(root, "masterVersion") ?? MasterVersion;
        SdkVersion = Text(root, SdkField) ?? SdkVersion;
        RequiredSystemSoftwareVersion = Text(root, SystemField) ?? RequiredSystemSoftwareVersion;
        ApplicationDrmType = Text(root, DrmField) ?? ApplicationDrmType;
        HasLink = !string.IsNullOrEmpty(Text(root, "deeplinkUri"));
        PackedContentVersion = PackVersion(ContentVersion);
        if (!root.TryGetProperty("localizedParameters", out JsonElement languages) || languages.ValueKind != JsonValueKind.Object)
            return;

        // The title in the default language, or the first one that is there.
        IEnumerable<JsonElement> titles = languages.EnumerateObject().Select(language => language.Value);
        if (languages.TryGetProperty(Text(languages, "defaultLanguage") ?? "en-US", out JsonElement preferred))
            titles = titles.Prepend(preferred);
        TitleName = titles.Where(title => title.ValueKind == JsonValueKind.Object).Select(title => Text(title, "titleName"))
            .FirstOrDefault(name => !string.IsNullOrEmpty(name)) ?? "";
    }

    private static string? Text(JsonElement element, string name)
        => element.TryGetProperty(name, out JsonElement value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    private static uint PackVersion(string version)
    {
        string[] parts = version.Split('.');
        uint packed = 0;
        for (int i = 0; i < 3; i++)
        {
            int digits = i == 0 ? 2 : 3;
            string part = i < parts.Length ? parts[i].Trim() : "";
            bool isValid = part.Length > 0 && part.Length <= digits && part.All(char.IsAsciiDigit);
            packed = (packed << (digits * 4)) | (isValid ? uint.Parse(part, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture) : 0);
        }
        return packed;
    }
}
