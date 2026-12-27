// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// Reads app.json of a disc backup: the list of the pieces, the digest of the package and the hash of app.crc.

using System;
using System.Collections.Generic;
using System.IO;
using System.Text.Json;

namespace LibProsperoPkg.DiscBackup;

/// <summary>A piece of the package.</summary>
public sealed class ProsperoDiscBackupPiece
{
    /// <summary>The number of the disc with this piece. The first disc has the number 0.</summary>
    public int DiscNumber { get; init; }

    /// <summary>The place in the joined package.</summary>
    public long FileOffset { get; init; }

    /// <summary>The size of the piece.</summary>
    public long FileSize { get; init; }

    /// <summary>The file name, for example <c>app_0.pkg</c>.</summary>
    public required string Url { get; init; }
}

/// <summary>The content of <c>app.json</c>.</summary>
public sealed class ProsperoDiscBackupManifest
{
    /// <summary>The number of pieces.</summary>
    public int NumberOfSplitFiles { get; init; }

    /// <summary>The size of the joined package.</summary>
    public long OriginalFileSize { get; init; }

    /// <summary>The digest of the package as text, see <see cref="ProsperoDiscBackup.ComputePackageDigest"/>.</summary>
    public string PackageDigest { get; init; } = "";

    /// <summary>The pieces in the order of the file.</summary>
    public IReadOnlyList<ProsperoDiscBackupPiece> Pieces { get; init; } = Array.Empty<ProsperoDiscBackupPiece>();

    /// <summary>The SHA-256 of <c>app.crc</c> as text.</summary>
    public string PlaygoChunkCrcHashValue { get; init; } = "";

    /// <summary>The file name of <c>app.crc</c>.</summary>
    public string PlaygoChunkCrcUrl { get; init; } = "";

    /// <summary>Reads the text of <c>app.json</c>.</summary>
    /// <exception cref="InvalidDataException">The text is something else.</exception>
    public static ProsperoDiscBackupManifest Parse(string json)
    {
        ArgumentException.ThrowIfNullOrEmpty(json);
        using var doc = JsonDocument.Parse(json);
        return FromRoot(doc.RootElement);
    }

    /// <summary>Reads <c>app.json</c>.</summary>
    /// <exception cref="InvalidDataException">The file is something else.</exception>
    public static ProsperoDiscBackupManifest Read(string path)
    {
        using FileStream file = File.OpenRead(path);
        try
        {
            using var doc = JsonDocument.Parse(file);
            return FromRoot(doc.RootElement);
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException($"{Path.GetFileName(path)} is damaged. {ex.Message}", ex);
        }
    }

    private static ProsperoDiscBackupManifest FromRoot(JsonElement root)
    {
        if (root.ValueKind != JsonValueKind.Object)
            throw new InvalidDataException("app.json has no values.");

        var pieces = new List<ProsperoDiscBackupPiece>();
        if (root.TryGetProperty("pieces", out JsonElement arr) && arr.ValueKind == JsonValueKind.Array)
        {
            foreach (JsonElement e in arr.EnumerateArray())
            {
                if (e.ValueKind != JsonValueKind.Object) continue;
                pieces.Add(new ProsperoDiscBackupPiece
                {
                    DiscNumber = Int(e, "discNumber"),
                    FileOffset = Long(e, "fileOffset"),
                    FileSize = Long(e, "fileSize"),
                    Url = Str(e, "url"),
                });
            }
        }

        return new ProsperoDiscBackupManifest
        {
            NumberOfSplitFiles = Int(root, "numberOfSplitFiles"),
            OriginalFileSize = Long(root, "originalFileSize"),
            PackageDigest = Str(root, "packageDigest"),
            Pieces = pieces,
            PlaygoChunkCrcHashValue = Str(root, "playgoChunkCrcHashValue"),
            PlaygoChunkCrcUrl = Str(root, "playgoChunkCrcUrl"),
        };
    }

    private static int Int(JsonElement o, string name) =>
        o.TryGetProperty(name, out JsonElement v) && v.ValueKind == JsonValueKind.Number && v.TryGetInt32(out int i) ? i : 0;

    private static long Long(JsonElement o, string name) =>
        o.TryGetProperty(name, out JsonElement v) && v.ValueKind == JsonValueKind.Number && v.TryGetInt64(out long l) ? l : 0;

    private static string Str(JsonElement o, string name) =>
        o.TryGetProperty(name, out JsonElement v) && v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : "";
}
