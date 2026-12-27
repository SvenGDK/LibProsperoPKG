// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// Builds the container (\x7FCNT) of a package: param.json, pictures, PlayGo data and other system files,
// the hashes of the image, the keys and the hashes of everything.
//
// Layout (big-endian):
//   0x0000  header, its seal at 0x0FE0, the signature at 0x1000
//   0x2000  keys, key of the image, digests, table of the entries, hashes of the entries, names
//           param.json, licenses and network files, hashes of the image, all other files by their number
//
// The table of the entries, their hashes and the names are sorted by the numbers of the entries.
#nullable enable
using LibProsperoPkg.Keys;
using LibProsperoPkg.PFS;
using LibProsperoPkg.Util;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;

namespace LibProsperoPkg.PKG;

/// <summary>A file for the container.</summary>
/// <param name="Id">Number of the entry.</param>
/// <param name="Name">Path below <c>sce_sys</c>.</param>
/// <param name="Data">The content.</param>
internal sealed record ProsperoContainerFile(ProsperoCntEntryId Id, string Name, byte[] Data);

/// <summary>A finished container.</summary>
internal sealed class ProsperoContainer
{
    /// <summary>Everything from the header to the last entry, whole blocks of 64 KiB.</summary>
    public required byte[] Data { get; init; }

    public required ProsperoCntHeader Header { get; init; }

    /// <summary>The digests of the groups of files.</summary>
    public required IReadOnlyDictionary<ProsperoCntGeneralDigest, byte[]> Digests { get; init; }

    /// <summary>The seal of the header.</summary>
    public required byte[] PackageDigest { get; init; }

    /// <summary>All files in the order of their data.</summary>
    public required IReadOnlyList<(string Name, uint Offset, uint Size)> Files { get; init; }

    public required byte[] PlayGoChunks { get; init; }

    public string ContentId => Header.content_id;
}

/// <summary>Builds the container of a package. See the file header.</summary>
internal static class ProsperoContainerBuilder
{
    private const int BlockSize = ProsperoPkgLayout.FihHeaderRegionSize;
    private const int BodyOffset = 0x2000;
    private const int SealOffset = 0xFE0;
    private const int SignatureOffset = 0x1000;
    private const int SmallestSize = 2 * BlockSize;

    /// <summary>The first entries are the tables of the container.</summary>
    private const int TableCount = 6;

    /// <summary>Licenses and other entries in front of this number have no name in the container.</summary>
    private const uint FirstNamedId = 0x1000;

    private const uint FlagEncrypted = ProsperoPkgLayout.EntryFlagEncrypted;

    /// <summary>The value in the header of a package with a license.</summary>
    private const uint LicenseType = 0x10;

    /// <param name="contentId">The content ID with 36 characters.</param>
    /// <param name="passcode">The passcode with 32 characters.</param>
    /// <param name="volumeType">The kind of the package.</param>
    /// <param name="files">All files with their PlayGo data and the hashes of the image.</param>
    /// <param name="image">The finished image.</param>
    /// <param name="seed">The 16 bytes in the superblock of the image, see <see cref="ProsperoPfsKeys.PlainImageSeed"/>.</param>
    /// <param name="firstBlock">The first block of the package.</param>
    public static ProsperoContainer Build(string contentId, string passcode, ProsperoVolumeType volumeType,
        IEnumerable<ProsperoContainerFile> files, ProsperoImageResult image, byte[] seed, byte[] firstBlock)
    {
        List<ProsperoContainerFile> sorted = [.. files.OrderBy(f => PlaceOf(f.Id)).ThenBy(f => f.Id)];
        var container = new ProsperoCnt
        {
            EntryKeys = new ProsperoCntKeysEntry(contentId, passcode),
            ImageKey = new ProsperoCntGenericEntry(ProsperoCntEntryId.IMAGE_KEY)
            {
                FileData = BuildImageKey(ProsperoPfsKeys.DeriveEkpfs(contentId, passcode)),
            },
            GeneralDigests = new ProsperoCntGeneralDigestsEntry(),
            Metas = new ProsperoCntMetasEntry(),
            Digests = new ProsperoCntGenericEntry(ProsperoCntEntryId.DIGESTS)
            {
                FileData = new byte[(TableCount + sorted.Count) * ProsperoCnt.HASH_SIZE],
            },
            EntryNames = new ProsperoCntNameTableEntry(),
        };
        container.Entries =
        [
            container.EntryKeys, container.ImageKey, container.GeneralDigests, container.Metas, container.Digests, container.EntryNames,
            .. sorted.Select(f => new ProsperoCntGenericEntry(f.Id, (uint)f.Id < FirstNamedId ? null : f.Name) { FileData = f.Data }),
        ];

        byte[] data = new byte[PlaceEntries(container)];
        container.Header = BuildHeader(container, contentId, volumeType, image, seed, firstBlock, data.Length);
        SetDigests(container, sorted, volumeType);
        using var stream = new MemoryStream(data);
        var writer = new ProsperoCntWriter(stream);
        writer.WriteBody(container, contentId, passcode);
        HashEntries(container, data);
        writer.WriteHeader(container.Header);
        Seal(container, data);
        return new ProsperoContainer
        {
            Data = data,
            Header = container.Header,
            Digests = container.GeneralDigests.Digests,
            PackageDigest = container.HeaderDigest,
            Files = [.. sorted.Zip(container.Entries.Skip(TableCount), (f, e) => (f.Name, e.meta.DataOffset, e.meta.DataSize))],
            PlayGoChunks = sorted.First(f => f.Id == ProsperoCntEntryId.PLAYGO_CHUNK_DAT).Data,
        };
    }

    /// <summary>
    /// The console installs the first files before all others: param.json, licenses and network files, and
    /// the hashes of the image.
    /// </summary>
    private static int PlaceOf(ProsperoCntEntryId id) => id switch
    {
        ProsperoCntEntryId.PARAM_JSON => 0,
        < ProsperoCntEntryId.IMAGEDIGS_DAT or ProsperoCntEntryId.UDS__NPBIND_DAT or ProsperoCntEntryId.TROPHY2__NPBIND_DAT => 1,
        ProsperoCntEntryId.IMAGEDIGS_DAT => 2,
        _ => 3,
    };

    private static uint Flags1For(ProsperoCntEntryId id) => id switch
    {
        ProsperoCntEntryId.DIGESTS or ProsperoCntEntryId.ENTRY_NAMES => 0x40000000,
        ProsperoCntEntryId.ENTRY_KEYS or ProsperoCntEntryId.IMAGE_KEY
            or ProsperoCntEntryId.GENERAL_DIGESTS or ProsperoCntEntryId.METAS => 0x60000000,
        ProsperoCntEntryId.PARAM_JSON => 0,
        _ => KeyIndexFor(id) > 0 ? FlagEncrypted : 0x08000000,
    };

    /// <summary>Licenses and network files are encrypted with one of the seven keys of the package.</summary>
    private static uint KeyIndexFor(ProsperoCntEntryId id) => id switch
    {
        ProsperoCntEntryId.LICENSE_INFO => 2,
        ProsperoCntEntryId.LICENSE_DAT or ProsperoCntEntryId.NPTITLE_DAT or ProsperoCntEntryId.NPBIND_DAT
            or ProsperoCntEntryId.UDS__NPBIND_DAT or ProsperoCntEntryId.TROPHY2__NPBIND_DAT => 3,
        _ => 0,
    };

    /// <summary>Fills the table of the entries and the names.</summary>
    /// <returns>Size of the container.</returns>
    private static int PlaceEntries(ProsperoCnt container)
    {
        foreach (ProsperoCntEntry entry in container.Entries.OrderBy(e => e.Id))
            container.EntryNames.GetOffset(entry.Name);

        long offset = BodyOffset;
        foreach (ProsperoCntEntry entry in container.Entries)
        {
            uint size = entry == container.Metas ? (uint)(container.Entries.Count * ProsperoPkgLayout.EntryMetaSize) : entry.Length;
            entry.meta = new ProsperoCntMetaEntry
            {
                id = entry.Id,
                NameTableOffset = container.EntryNames.GetOffset(entry.Name),
                DataOffset = checked((uint)offset),
                DataSize = size,
                Flags1 = Flags1For(entry.Id),
                Flags2 = KeyIndexFor(entry.Id) << 12,
            };
            container.Metas.Metas.Add(entry.meta);
            offset = (offset + size + 15) & ~15L;
        }
        container.Metas.Metas.Sort((a, b) => a.id.CompareTo(b.id));
        return (int)Math.Max(SmallestSize, checked((int)((offset + BlockSize - 1) / BlockSize * BlockSize)));
    }

    private static ProsperoCntHeader BuildHeader(ProsperoCnt container, string contentId, ProsperoVolumeType volumeType,
        ProsperoImageResult image, byte[] seed, byte[] firstBlock, int size)
    {
        uint count = (uint)container.Entries.Count;
        bool hasLicense = container.Entries.Exists(e => e.Id == ProsperoCntEntryId.LICENSE_DAT);
        ProsperoCntContentFlags flags = volumeType == ProsperoVolumeType.AdditionalContentNoData ? 0 : ProsperoCntContentFlags.GD_AC | ProsperoCntContentFlags.GD_BASE;
        ulong containerOffset = (ulong)(BlockSize + image.ImageSize);
        ProsperoCntMetaEntry imageKey = container.ImageKey.meta;
        ProsperoCntMetaEntry imageDigests = container.Metas.Metas.First(m => m.id == ProsperoCntEntryId.IMAGEDIGS_DAT);
        return new ProsperoCntHeader
        {
            CNTMagic = ProsperoCnt.MAGIC,
            // The console checks the signature of a header only when the first field has the bit 0x00020000
            // and the first byte of the second one is negative.
            flags = (ProsperoCntFlags)0x00020001,
            unk_0x08 = 0x80000000,
            unk_0x0C = 0xC,
            entry_count = count,
            sc_entry_count = TableCount,
            entry_count_2 = checked((ushort)count),
            entry_table_offset = container.Metas.meta.DataOffset,
            main_ent_data_size = (uint)container.Entries.Take(TableCount - 1).Sum(e => e.meta.DataSize),
            body_offset = BodyOffset,
            body_size = (ulong)(size - BodyOffset),
            mandatory_size = imageDigests.DataOffset,
            content_id = contentId,
            drm_type = hasLicense ? LicenseType : 0,
            content_type = ProsperoPkgBuilder.ContentTypeFor(volumeType),
            content_flags = hasLicense ? flags | ProsperoCntContentFlags.Unk_x8000000 : flags,
            promote_size = ProsperoPkgBuilder.IsAdditionalContent(volumeType) ? 0 : (uint)size,
            // Fixed values of the package format. The console refuses packages without them.
            version_date = 0x20200722,
            version_hash = 0x01FE52E9,
            iro_tag = ProsperoCntIroTag.None,
            ekc_version = hasLicense ? 1u : 0,

            unk_0x400 = 1,
            pfs_image_count = 1,
            // An image with the newer kind of keys.
            pfs_flags = 0xA00000000000030C,
            pfs_image_offset = BlockSize,
            pfs_image_size = (ulong)image.ImageSize,
            mount_image_offset = 0,
            mount_image_size = containerOffset + (ulong)size,
            package_size = containerOffset + (ulong)size,
            pfs_signed_size = BlockSize,
            pfs_cache_size = 0,
            pfs_image_digest = image.SuperblockDigest.ToArray(),
            pfs_signed_digest = ProsperoSha3.Hash(firstBlock),
            image_seed = seed,
            cnt_region_offset = containerOffset,
            cnt_region_size = (ulong)size,
            desc_image_key_offset = imageKey.DataOffset,
            desc_image_key_size = imageKey.DataSize,
            desc_mandatory_offset = imageDigests.DataOffset,
            desc_mandatory_size = imageDigests.DataSize,

            // Set by HashEntries.
            sc_entries1_hash = new byte[ProsperoCnt.HASH_SIZE],
            sc_entries2_hash = new byte[ProsperoCnt.HASH_SIZE],
            digest_table_hash = new byte[ProsperoCnt.HASH_SIZE],
            body_digest = new byte[ProsperoCnt.HASH_SIZE],
            desc_digest = new byte[2 * ProsperoCnt.HASH_SIZE],
        };
    }

    // The key of the image, encrypted with RSA-3072 (PKCS #1 v1.5). The entry has a fixed size, so the encrypted key is in
    // it several times, and the last one is cut off. The image of a fake-signed package needs no key.
    private static byte[] BuildImageKey(byte[] ekpfs)
    {
        const int ImageKeySize = 0x800;
        byte[] modulus = ProsperoKeys.MountImageKey.ToArray();
        byte[] data = new byte[ImageKeySize];
        for (int offset = 0; offset < ImageKeySize; offset += modulus.Length)
        {
            byte[] wrapped = Crypto.RsaPkcs1EncryptKey(modulus, ekpfs);
            wrapped.AsSpan(0, Math.Min(wrapped.Length, ImageKeySize - offset)).CopyTo(data.AsSpan(offset));
        }
        return data;
    }

    // ---- Digests ----

    /// <summary>Pictures, sounds and other media.</summary>
    private static bool IsMedia(ProsperoCntEntryId id) => (uint)id is >= 0x1002 and < 0x1480 or >= 0x2030 and < 0x2100;

    /// <summary>Trophies and activities.</summary>
    private static bool IsTrophy(ProsperoCntEntryId id) => (uint)id is >= 0x1480 and < 0x14C0;

    private static bool IsPlayGo(ProsperoCntEntryId id)
        => id is ProsperoCntEntryId.PLAYGO_CHUNK_DAT or ProsperoCntEntryId.PLAYGO_HASH_TABLE_DAT or ProsperoCntEntryId.PLAYGO_FICM_DAT;

    private static void SetDigests(ProsperoCnt container, List<ProsperoContainerFile> files, ProsperoVolumeType volumeType)
    {
        byte[] game = container.Header.pfs_image_digest;
        bool hasGame = volumeType != ProsperoVolumeType.AdditionalContentNoData;
        byte[] header = new byte[SignatureOffset];
        using (var stream = new MemoryStream(header))
            new ProsperoCntWriter(stream).WriteHeader(container.Header);

        Dictionary<ProsperoCntGeneralDigest, byte[]> digests = container.GeneralDigests.Digests;
        digests[ProsperoCntGeneralDigest.ContentDigest] = ProsperoImageDigests.ContentDigest(header, hasGame ? game : []);
        digests[ProsperoCntGeneralDigest.HeaderDigest] = ProsperoImageDigests.HeaderDigest(header);
        if (hasGame)
            digests[ProsperoCntGeneralDigest.GameDigest] = digests[ProsperoCntGeneralDigest.TargetDigest] = game;
        digests[ProsperoCntGeneralDigest.ParamDigest] = ProsperoSha3.Hash(files.First(f => f.Id == ProsperoCntEntryId.PARAM_JSON).Data);
        SetGroup(ProsperoCntGeneralDigest.SystemDigest, IsMedia);
        SetGroup(ProsperoCntGeneralDigest.PlaygoDigest, IsPlayGo);
        SetGroup(ProsperoCntGeneralDigest.TrophyDigest, IsTrophy);

        void SetGroup(ProsperoCntGeneralDigest digest, Func<ProsperoCntEntryId, bool> belongs)
        {
            List<byte[]> group = [.. files.Where(f => belongs(f.Id)).OrderBy(f => f.Id).Select(f => f.Data)];
            if (group.Count > 0)
                digests[digest] = ProsperoImageDigests.GroupDigest(group);
        }
    }

    /// <summary>Writes the hash of every entry and sets the hashes of the header.</summary>
    private static void HashEntries(ProsperoCnt container, byte[] data)
    {
        // The table of the hashes has no hash of itself. Encrypted entries are hashed as they are stored.
        Span<byte> table = DataOf(data, container.Digests.meta);
        for (int i = 0; i < container.Metas.Metas.Count; i++)
        {
            ProsperoCntMetaEntry entry = container.Metas.Metas[i];
            if (entry.id != ProsperoCntEntryId.DIGESTS)
                ProsperoSha3.Hash(DataOf(data, entry), table.Slice(i * ProsperoCnt.HASH_SIZE, ProsperoCnt.HASH_SIZE));
        }

        ProsperoCntHeader header = container.Header;
        header.body_digest = ProsperoSha3.Hash(data.AsSpan(BodyOffset));
        header.digest_table_hash = ProsperoSha3.Hash(table);
        header.desc_digest =
        [
            .. ProsperoSha3.Hash(DataOf(data, container.ImageKey.meta)),
            .. ProsperoSha3.Hash(DataOf(data, container.Metas.Metas.First(m => m.id == ProsperoCntEntryId.IMAGEDIGS_DAT))),
        ];
        byte[] keys = [.. DataOf(data, container.EntryKeys.meta), .. DataOf(data, container.ImageKey.meta), .. DataOf(data, container.GeneralDigests.meta)];
        Span<byte> entries = DataOf(data, container.Metas.meta);
        header.sc_entries1_hash = ProsperoSha3.Hash([.. keys, .. entries, .. table]);
        header.sc_entries2_hash = ProsperoSha3.Hash([.. keys, .. entries[..(TableCount * ProsperoPkgLayout.EntryMetaSize)]]);
        container.Header = header;
    }

    /// <summary>The stored bytes of an entry. Encrypted ones are always a multiple of 16 bytes.</summary>
    private static Span<byte> DataOf(byte[] data, ProsperoCntMetaEntry entry)
        => data.AsSpan((int)entry.DataOffset, (int)(entry.Encrypted ? (entry.DataSize + 15) & ~15u : entry.DataSize));

    /// <summary>The seal is the hash of the header, the signature is made over both.</summary>
    private static void Seal(ProsperoCnt container, byte[] data)
    {
        container.HeaderDigest = ProsperoSha3.Hash(data.AsSpan(0, SealOffset));
        container.HeaderDigest.CopyTo(data, SealOffset);
        container.HeaderSignature = ProsperoPkgSigner.EncryptHeaderDigest(ProsperoSha3.Hash(data.AsSpan(0, SignatureOffset)));
        container.HeaderSignature.CopyTo(data, SignatureOffset);
    }
}
