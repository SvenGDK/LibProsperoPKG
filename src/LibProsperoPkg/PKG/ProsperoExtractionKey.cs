// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// The key for the encrypted image of a package. It comes from the content ID and the passcode, or it is given
// directly. Fake-signed packages do not need one.
#nullable enable
using LibProsperoPkg.PFS;
using LibProsperoPkg.Util;
using System;
using System.Collections.Generic;

namespace LibProsperoPkg.PKG;

/// <summary>The kind of a key.</summary>
public enum ProsperoExtractionKeyKind
{
    /// <summary>There is no key. Only packages without encryption can be read.</summary>
    None,

    /// <summary>The key comes from the content ID and the passcode.</summary>
    Passcode,

    /// <summary>The key EKPFS of the image is given.</summary>
    Ekpfs,
}

/// <summary>The key for a package. See the file header.</summary>
public sealed class ProsperoExtractionKey
{
    private readonly byte[]? _ekpfs;

    private ProsperoExtractionKey(ProsperoExtractionKeyKind kind, string? contentId, string? passcode, byte[]? ekpfs)
    {
        Kind = kind;
        ContentId = contentId;
        Passcode = passcode;
        _ekpfs = ekpfs;
    }

    /// <summary>The kind of the key.</summary>
    public ProsperoExtractionKeyKind Kind { get; }

    /// <summary>The content ID, or null to use the one of the package.</summary>
    public string? ContentId { get; }

    /// <summary>The passcode, or null when there is none.</summary>
    public string? Passcode { get; }

    /// <summary>The key EKPFS, or null when it is not given.</summary>
    public byte[]? Ekpfs => _ekpfs is null ? null : (byte[])_ekpfs.Clone();

    /// <summary>For fake-signed packages and others without encryption.</summary>
    public static ProsperoExtractionKey None { get; } =
        new(ProsperoExtractionKeyKind.None, null, null, null);

    /// <summary>A key from a passcode. The content ID is read from the package.</summary>
    /// <param name="passcode">The passcode with 32 characters.</param>
    public static ProsperoExtractionKey FromPasscode(string passcode)
    {
        ValidatePasscode(passcode);
        return new ProsperoExtractionKey(ProsperoExtractionKeyKind.Passcode, null, passcode, null);
    }

    /// <summary>A key from a content ID and a passcode.</summary>
    /// <param name="contentId">The content ID with 36 characters.</param>
    /// <param name="passcode">The passcode with 32 characters.</param>
    public static ProsperoExtractionKey FromPasscode(string contentId, string passcode)
    {
        ValidateContentId(contentId);
        ValidatePasscode(passcode);
        return new ProsperoExtractionKey(ProsperoExtractionKeyKind.Passcode, contentId, passcode, null);
    }

    /// <summary>The key EKPFS of an image, for example from a license.</summary>
    /// <param name="ekpfs">The key with 32 bytes.</param>
    public static ProsperoExtractionKey FromEkpfs(ReadOnlySpan<byte> ekpfs)
    {
        if (ekpfs.Length != 32)
            throw new ArgumentException($"The key must have exactly 32 bytes. It has {ekpfs.Length}.", nameof(ekpfs));
        return new ProsperoExtractionKey(ProsperoExtractionKeyKind.Ekpfs, null, null, ekpfs.ToArray());
    }

    /// <summary>All keys that the image can have. A passcode gives two of them, because older packages use SHA-256 instead of SHA3-256.</summary>
    /// <param name="packageContentId">The content ID of the package.</param>
    public IReadOnlyList<byte[]> ResolveEkpfsCandidates(string? packageContentId)
    {
        switch (Kind)
        {
            case ProsperoExtractionKeyKind.Ekpfs:
                return new[] { (byte[])_ekpfs!.Clone() };

            case ProsperoExtractionKeyKind.Passcode:
                string? contentId = ContentId ?? packageContentId;
                if (string.IsNullOrEmpty(contentId) || contentId.Length != 36)
                    throw new ProsperoExtractionException(
                        "The package has no content ID. It is needed together with the passcode.");
                return new[]
                {
                    Crypto.ComputeKeys(contentId, Passcode!, 1, useSha3: false),
                    Crypto.ComputeKeys(contentId, Passcode!, 1, useSha3: true),
                };

            default:
                return Array.Empty<byte[]>();
        }
    }

    private static void ValidatePasscode(string passcode)
    {
        ArgumentNullException.ThrowIfNull(passcode);
        if (passcode.Length != 32)
            throw new ArgumentException("The passcode must have exactly 32 characters.", nameof(passcode));
    }

    private static void ValidateContentId(string contentId)
    {
        ArgumentNullException.ThrowIfNull(contentId);
        if (contentId.Length != 36)
            throw new ArgumentException("The content ID must have exactly 36 characters.", nameof(contentId));
    }
}
