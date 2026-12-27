// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// The entries of the container and its table.
#nullable enable
using LibProsperoPkg.Keys;
using LibProsperoPkg.Util;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;

namespace LibProsperoPkg.PKG;

/// <summary>An entry with its data.</summary>
public abstract class ProsperoCntEntry
{
    /// <summary>The number of the entry.</summary>
    public abstract ProsperoCntEntryId Id { get; }

    /// <summary>The size of the data.</summary>
    public abstract uint Length { get; }

    /// <summary>The file name, or null when the entry has none.</summary>
    public abstract string? Name { get; }

    /// <summary>The row in the table of the container.</summary>
    public ProsperoCntMetaEntry meta = new();

    /// <summary>Writes the data.</summary>
    public abstract void Write(Stream s);

    /// <summary>Writes the encrypted data. Zeros fill it up to a multiple of 16 bytes.</summary>
    public void WriteEncrypted(Stream s, string contentId, string passcode)
    {
        byte[] data = new byte[(Length + 15) & ~15];
        Write(new MemoryStream(data));
        s.Write(Crypto.CryptEntry(data, meta.GetBytes(), meta.KeyIndex, contentId, passcode, encrypt: true));
    }
}

/// <summary>A row in the table of the container.</summary>
public class ProsperoCntMetaEntry
{
    private const int Size = 32;

    /// <summary>The number of the entry.</summary>
    public ProsperoCntEntryId id;

    /// <summary>The place of the file name in the list of names.</summary>
    public uint NameTableOffset;

    /// <summary>The highest bit marks an encrypted entry.</summary>
    public uint Flags1;

    /// <summary>The bits 12 to 15 have the number of the key.</summary>
    public uint Flags2;

    /// <summary>The place of the data in the container.</summary>
    public uint DataOffset;

    /// <summary>The size of the data.</summary>
    public uint DataSize;

    /// <summary>The number of the key for an encrypted entry.</summary>
    public uint KeyIndex => (Flags2 & 0xF000) >> 12;

    /// <summary>True when the data is encrypted.</summary>
    public bool Encrypted => (Flags1 & ProsperoPkgLayout.EntryFlagEncrypted) != 0;

    /// <summary>The row as it is in the container. The last 8 bytes are zeros.</summary>
    public byte[] GetBytes()
    {
        byte[] row = new byte[Size];
        var stream = new MemoryStream(row);
        foreach (uint value in (uint[])[(uint)id, NameTableOffset, Flags1, Flags2, DataOffset, DataSize])
            stream.WriteUInt32BE(value);
        return row;
    }
}

/// <summary>An entry with any data.</summary>
public class ProsperoCntGenericEntry(ProsperoCntEntryId id, string? name = null) : ProsperoCntEntry
{
    /// <summary>The data.</summary>
    public byte[] FileData = [];

    /// <inheritdoc/>
    public override ProsperoCntEntryId Id => id;

    /// <inheritdoc/>
    public override string? Name => name;

    /// <inheritdoc/>
    public override uint Length => (uint)FileData.Length;

    /// <inheritdoc/>
    public override void Write(Stream s) => s.Write(FileData);
}

/// <summary>An encrypted key and its digest.</summary>
public class ProsperoCntEntryKey
{
    /// <summary>The digest of the key, combined with the key itself.</summary>
    public required byte[] digest;

    /// <summary>The encrypted key.</summary>
    public required byte[] key;
}

/// <summary>
/// The seven keys of the package (ENTRY_KEYS). They are made from the content ID and the passcode, and each one is encrypted with
/// a public RSA key of its own (3072 bits). The first one is the passcode itself.
/// </summary>
public class ProsperoCntKeysEntry : ProsperoCntEntry
{
    private const int KeyCount = 7, RsaKeySize = 384, DigestSize = 32;

    /// <summary>Makes the keys of a package.</summary>
    /// <param name="contentId">The content ID with 36 characters.</param>
    /// <param name="passcode">The passcode with 32 characters.</param>
    public ProsperoCntKeysEntry(string contentId, string passcode)
    {
        seedDigest = Crypto.Sha3_256(Encoding.ASCII.GetBytes(contentId.PadRight(ProsperoPkgLayout.ContentIdSize, '\0')));
        Keys = [.. Enumerable.Range(0, KeyCount).Select(i =>
        {
            byte[] derived = Crypto.ComputeKeys(contentId, passcode, (uint)i, useSha3: true);
            return new ProsperoCntEntryKey
            {
                digest = Crypto.Sha3_256(derived).Xor(derived),
                key = Crypto.RsaPkcs1EncryptKey(
                    ProsperoKeys.PasscodeKey.Slice(i * RsaKeySize, RsaKeySize).ToArray(), i == 0 ? Encoding.ASCII.GetBytes(passcode) : derived),
            };
        })];
    }

    /// <summary>The digest of the content ID.</summary>
    public byte[] seedDigest;

    /// <summary>The keys.</summary>
    public ProsperoCntEntryKey[] Keys;

    /// <inheritdoc/>
    public override ProsperoCntEntryId Id => ProsperoCntEntryId.ENTRY_KEYS;

    /// <inheritdoc/>
    public override string? Name => null;

    /// <inheritdoc/>
    public override uint Length => DigestSize + (KeyCount * (DigestSize + RsaKeySize));

    /// <inheritdoc/>
    public override void Write(Stream s)
    {
        s.Write(seedDigest);
        foreach (ProsperoCntEntryKey key in Keys)
            s.Write(key.digest);
        foreach (ProsperoCntEntryKey key in Keys)
            s.Write(key.key);
    }
}

/// <summary>The list of the file names (ENTRY_NAMES). It starts with an empty name.</summary>
public class ProsperoCntNameTableEntry : ProsperoCntEntry
{
    private readonly List<string> _names = [""];
    private readonly Dictionary<string, uint> _places = new() { [""] = 0 };
    private uint _length = 1;

    /// <summary>The place of a name. A new one is added.</summary>
    public uint GetOffset(string? name)
    {
        name ??= "";
        if (!_places.TryGetValue(name, out uint place))
        {
            place = _length;
            _names.Add(name);
            _places.Add(name, place);
            _length += (uint)name.Length + 1;
        }
        return place;
    }

    /// <inheritdoc/>
    public override ProsperoCntEntryId Id => ProsperoCntEntryId.ENTRY_NAMES;

    /// <inheritdoc/>
    public override string? Name => null;

    /// <inheritdoc/>
    public override uint Length => _length;

    /// <inheritdoc/>
    public override void Write(Stream s)
    {
        foreach (string name in _names)
            s.Write(Encoding.ASCII.GetBytes(name + "\0"));
    }
}

/// <summary>The digests in <see cref="ProsperoCntGeneralDigestsEntry"/>, in their order.</summary>
[Flags]
public enum ProsperoCntGeneralDigest : int
{
    DigestMetaData = 1 << 0, // This one is never used.
    ContentDigest = 1 << 1,
    GameDigest = 1 << 2,
    HeaderDigest = 1 << 3,
    SystemDigest = 1 << 4,
    MajorParamDigest = 1 << 5,
    ParamDigest = 1 << 6,
    PlaygoDigest = 1 << 7,
    TrophyDigest = 1 << 8,
    ManualDigest = 1 << 9,
    KeymapDigest = 1 << 10,
    OriginDigest = 1 << 11,
    TargetDigest = 1 << 12,
    OriginGameDigest = 1 << 13,
    TargetGameDigest = 1 << 14,
}

/// <summary>The digests of the parts of a package (GENERAL_DIGESTS), see <see cref="ProsperoImageDigests"/>.</summary>
public class ProsperoCntGeneralDigestsEntry : ProsperoCntEntry
{
    private const int HeaderSize = 0x20, Count = 14;
    private const ushort Magic = 0xD256, Version = 0x0102;

    /// <summary>The digests that are used. The other ones are zeros.</summary>
    public Dictionary<ProsperoCntGeneralDigest, byte[]> Digests { get; } = [];

    /// <inheritdoc/>
    public override ProsperoCntEntryId Id => ProsperoCntEntryId.GENERAL_DIGESTS;

    /// <inheritdoc/>
    public override string? Name => null;

    /// <inheritdoc/>
    public override uint Length => HeaderSize + (Count * ProsperoImageDigests.DigestSize);

    /// <inheritdoc/>
    public override void Write(Stream s)
    {
        s.WriteUInt16BE(Magic);
        s.WriteUInt16BE(Version);
        s.Write(new byte[HeaderSize - (2 * sizeof(ushort)) - sizeof(int)]);
        s.WriteInt32BE((int)Digests.Keys.Aggregate(default(ProsperoCntGeneralDigest), (all, digest) => all | digest));
        for (int bit = 1; bit <= Count; bit++)
            s.Write(Digests.GetValueOrDefault((ProsperoCntGeneralDigest)(1 << bit)) ?? new byte[ProsperoImageDigests.DigestSize]);
    }
}

/// <summary>The table of the container (METAS): a row for each entry.</summary>
public class ProsperoCntMetasEntry : ProsperoCntEntry
{
    /// <summary>The rows.</summary>
    public List<ProsperoCntMetaEntry> Metas = [];

    /// <inheritdoc/>
    public override ProsperoCntEntryId Id => ProsperoCntEntryId.METAS;

    /// <inheritdoc/>
    public override string? Name => null;

    /// <inheritdoc/>
    public override uint Length => (uint)Metas.Count * ProsperoPkgLayout.EntryMetaSize;

    /// <inheritdoc/>
    public override void Write(Stream s)
    {
        foreach (ProsperoCntMetaEntry row in Metas)
            s.Write(row.GetBytes());
    }
}
