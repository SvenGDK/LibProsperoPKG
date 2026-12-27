// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// The digests of a package. All of them are SHA3-256. Most are in the entry GENERAL_DIGESTS of the container and in
// pfsimage.xml.
//
//   game, target   the superblock of the outer image. The first block of the package has it three times.
//   content        0x40 to 0x78 of the container header, the game digest and 32 zeros
//   header         0x00 to 0x40 and 0x400 to 0x480 of the container header
//   system         the digests of the pictures and sounds, one after the other
//   param          param.json
//   playgo         the digests of the three PlayGo files, one after the other
//   trophy         the digests of the trophy and activity files, one after the other
//   fixed info     the first block of the package (only in pfsimage.xml)
//   package        0x000 to 0xFE0 of the container header, stored behind it at 0xFE0
//
// The entry DIGESTS has a digest for every entry of the container. The one of DIGESTS itself is zero.
//
// GENERAL_DIGESTS starts with 0xD256, the type 0x0102, 24 zeros and the bits of the digests that are used. Then
// follow 14 digests of 32 bytes: content, game, header, system, major param, param, playgo, trophy, manual, keymap,
// origin, target, origin game, target game.
#nullable enable
using LibProsperoPkg.Util;
using System;
using System.Collections.Generic;
using System.Linq;

namespace LibProsperoPkg.PKG;

/// <summary>The digests in GENERAL_DIGESTS that cover more than one part of the package. See the file header.</summary>
public static class ProsperoImageDigests
{
    /// <summary>The size of a digest.</summary>
    public const int DigestSize = 32;

    /// <summary>The place of the package digest in the header of the container.</summary>
    internal const int PackageDigestOffset = 0xFE0;

    /// <summary>The digest of the package: the hash of the container header, which has the hashes of all entries. It is stored at 0xFE0.</summary>
    /// <param name="header">The header of the container, at least 0xFE0 bytes.</param>
    public static byte[] PackageDigest(ReadOnlySpan<byte> header) => ProsperoSha3.Hash(header[..PackageDigestOffset]);

    /// <summary>The digest of the content ID and the types of the package, together with the game digest.</summary>
    /// <param name="header">The header of the container.</param>
    /// <param name="gameDigest">The digest of the superblock. It is empty for additional content without data.</param>
    public static byte[] ContentDigest(ReadOnlySpan<byte> header, ReadOnlySpan<byte> gameDigest)
        => ProsperoSha3.Hash([.. header[0x40..0x78], .. gameDigest, .. new byte[DigestSize]]);

    /// <summary>The digest of the first fields and of the ones about the image.</summary>
    /// <param name="header">The header of the container.</param>
    public static byte[] HeaderDigest(ReadOnlySpan<byte> header) => ProsperoSha3.Hash([.. header[..0x40], .. header[0x400..0x480]]);

    /// <summary>The digest of a group of files: the hash of their hashes, in the order of their numbers.</summary>
    /// <param name="files">The data of the files.</param>
    public static byte[] GroupDigest(IEnumerable<byte[]> files) => ProsperoSha3.Hash([.. files.SelectMany(file => ProsperoSha3.Hash(file))]);
}
