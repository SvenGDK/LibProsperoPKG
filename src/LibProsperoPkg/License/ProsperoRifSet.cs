// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// A license file with one or more records, see ProsperoRif, and a short summary of it.
#nullable enable
using LibProsperoPkg.Util;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;

namespace LibProsperoPkg.License;

/// <summary>A short summary of a license file. The names in the text are the ones that the console writes into its log.</summary>
public sealed class ProsperoRifSetSummary
{
    /// <summary>The number of records.</summary>
    public required int RecordCount { get; init; }

    /// <summary>True when the application has a record.</summary>
    public required bool HasApp { get; init; }

    /// <summary>The content ID of the record of the application, or null.</summary>
    public string? AppContentId { get; init; }

    /// <summary>The first part of this content ID, or null.</summary>
    public string? ServiceId { get; init; }

    /// <summary>The number of the other records.</summary>
    public required int AdditionalContentCount { get; init; }

    /// <summary>The size of a file with so many records.</summary>
    public required long ExpectedSize { get; init; }

    /// <summary>The size of the file.</summary>
    public required long ActualSize { get; init; }

    /// <summary>True when both sizes are the same.</summary>
    public bool SizeMatches => ExpectedSize == ActualSize;

    /// <summary>The summary as one line of text.</summary>
    public override string ToString() =>
        $"ServiceID={ServiceId ?? "-"}, rif_size(exp/act)={ExpectedSize:D8}/{ActualSize:D8}, " +
        $"has_app={(HasApp ? "true" : "false")}, n_ac={AdditionalContentCount}, n_rif={RecordCount}";
}

/// <summary>A license file with one or more records.</summary>
public sealed class ProsperoRifSet
{
    /// <summary>The records in their order.</summary>
    public required IReadOnlyList<ProsperoRif> Records { get; init; }

    /// <summary>The size of the file.</summary>
    public required long FileSize { get; init; }

    /// <summary>The number of records.</summary>
    public int Count => Records.Count;

    /// <summary>The size of a file with so many records.</summary>
    public long ExpectedSize => (long)Count * ProsperoRif.RecordSize;

    /// <summary>The content IDs.</summary>
    public IReadOnlyList<string> ContentIds =>
        Records.Select(r => r.ContentId).Distinct(StringComparer.Ordinal).ToArray();

    /// <summary>The title IDs.</summary>
    public IReadOnlyList<string> TitleIds =>
        Records.Select(r => r.TitleId).Where(t => t is not null).Select(t => t!).Distinct(StringComparer.Ordinal).ToArray();

    /// <summary>The first parts of the content IDs.</summary>
    public IReadOnlyList<string> ServiceLabels =>
        Records.Select(r => r.ServiceLabel).Where(s => s is not null).Select(s => s!).Distinct(StringComparer.Ordinal).ToArray();

    /// <summary>Reads a license file.</summary>
    public static ProsperoRifSet ReadFile(string path)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        long size = InputFile.SizeOf(path);
        IReadOnlyList<ProsperoRif> records = ProsperoRif.ReadAll(path);
        return new ProsperoRifSet { Records = records, FileSize = size };
    }

    /// <summary>Reads a license file from the current place of a stream.</summary>
    public static ProsperoRifSet Read(Stream stream)
    {
        ArgumentNullException.ThrowIfNull(stream);
        // The size is counted from the same place.
        long size = stream.Length - stream.Position;
        IReadOnlyList<ProsperoRif> records = ProsperoRif.ReadAll(stream);
        return new ProsperoRifSet { Records = records, FileSize = size };
    }

    /// <summary>Makes a set from records.</summary>
    /// <exception cref="ArgumentException">There are no records.</exception>
    public static ProsperoRifSet FromRecords(IEnumerable<ProsperoRif> records)
    {
        ArgumentNullException.ThrowIfNull(records);
        var list = records.ToArray();
        if (list.Length == 0)
            throw new ArgumentException("At least one license is needed.", nameof(records));
        return new ProsperoRifSet { Records = list, FileSize = (long)list.Length * ProsperoRif.RecordSize };
    }

    /// <summary>Checks the size of the file and each record.</summary>
    /// <param name="error">The first problem, or null.</param>
    public bool Validate(out string? error)
    {
        if (Count == 0)
        {
            error = "The file has no license.";
            return false;
        }
        if (FileSize != ExpectedSize)
        {
            error = $"The license file has {FileSize:N0} bytes. {Count} licenses need {ExpectedSize:N0}.";
            return false;
        }
        for (int i = 0; i < Records.Count; i++)
        {
            if (!Records[i].Validate(out string? recordError))
            {
                error = $"License {i + 1}: {recordError}";
                return false;
            }
        }
        error = null;
        return true;
    }

    /// <summary>Makes a summary. The record with the title ID belongs to the application, and all others are additional content.</summary>
    /// <param name="appTitleId">The title ID of the application, for example <c>PPSA00000</c>, or null.</param>
    public ProsperoRifSetSummary Summarize(string? appTitleId = null)
    {
        ProsperoRif? app = appTitleId is null
            ? null
            : Records.FirstOrDefault(r => string.Equals(r.TitleId, appTitleId, StringComparison.OrdinalIgnoreCase));

        bool hasApp = app is not null;
        return new ProsperoRifSetSummary
        {
            RecordCount = Count,
            HasApp = hasApp,
            AppContentId = app?.ContentId,
            ServiceId = app?.ServiceLabel ?? (Records.Count > 0 ? Records[0].ServiceLabel : null),
            AdditionalContentCount = hasApp ? Count - 1 : Count,
            ExpectedSize = ExpectedSize,
            ActualSize = FileSize,
        };
    }

    /// <summary>All records as text, one line for each.</summary>
    public string Describe()
    {
        var sb = new StringBuilder();
        sb.Append("License set: ").Append(Count).Append(" record(s), ").Append(FileSize).AppendLine(" bytes");
        for (int i = 0; i < Records.Count; i++)
        {
            ProsperoRif r = Records[i];
            sb.Append("  [").Append(i).Append("] ContentId=").Append(r.ContentId)
              .Append(", ServiceID=").Append(r.ServiceLabel ?? "-")
              .Append(", TitleId=").Append(r.TitleId ?? "-")
              .Append(", keyBlob=").AppendLine(r.HasKeyBlob ? "present" : "empty");
        }
        return sb.ToString();
    }
}
