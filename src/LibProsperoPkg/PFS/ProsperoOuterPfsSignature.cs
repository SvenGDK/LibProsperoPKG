// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// The digests of the outer image and the numbers of its encrypted blocks.
//
//   block        SHA3-256 of the plain block. Next to it is the number of the block (36 bytes together).
//   superblock   the digest at 0x380 covers the first 0x5A0 bytes. The digest itself counts as zeros.
//
// In an encrypted image each block of 64 KiB is one sector (AES-XTS) with its place as number. Blocks with tables have
// bit 47 set in this number, and the superblock is not encrypted.
#nullable enable
using LibProsperoPkg.Util;
using System;

namespace LibProsperoPkg.PFS;

/// <summary>The digests of the outer image. See the file header.</summary>
public static class ProsperoOuterPfsSignature
{
    /// <summary>The size of a digest.</summary>
    public const int HashLength = 32;

    /// <summary>The bit in the number of an encrypted block with tables.</summary>
    public const ulong SignedBlockTweakFlag = 0x800000000000UL;

    /// <summary>The part of the superblock that is in its digest.</summary>
    public const int SuperblockIcvCoverage = 0x5a0;

    /// <summary>The place of the digest in the superblock.</summary>
    public const int SuperblockIcvOffset = 0x380;

    /// <summary>The place of the digest of the first block of nodes.</summary>
    public const int SuperblockRootHashOffset = 0xb8;

    /// <summary>The place of the number of this block.</summary>
    public const int SuperblockRootBlockIndexOffset = 0xd8;

    /// <summary>The digest of a block.</summary>
    public static byte[] ComputeBlockHash(ReadOnlySpan<byte> plaintextBlock) => ProsperoSha3.Hash(plaintextBlock);

    /// <summary>The number of a block for its encryption.</summary>
    /// <param name="blockIndex">The number of the block in the image.</param>
    /// <param name="signed">True for a block with tables.</param>
    public static ulong BlockSector(int blockIndex, bool signed)
    {
        if (blockIndex < 0)
            throw new ArgumentOutOfRangeException(nameof(blockIndex));
        ulong sector = (ulong)(uint)blockIndex;
        if (signed)
            sector |= SignedBlockTweakFlag;
        return sector;
    }

    /// <summary>The digest of a superblock. The field for the digest counts as zeros.</summary>
    public static byte[] ComputeSuperblockIcv(ReadOnlySpan<byte> superblock)
    {
        if (superblock.Length < SuperblockIcvCoverage)
            throw new ArgumentException(
                $"The superblock must have at least {SuperblockIcvCoverage} bytes.", nameof(superblock));
        Span<byte> region = stackalloc byte[SuperblockIcvCoverage];
        superblock[..SuperblockIcvCoverage].CopyTo(region);
        region.Slice(SuperblockIcvOffset, HashLength).Clear();
        return ProsperoSha3.Hash(region);
    }

    /// <summary>Writes the digest into a superblock.</summary>
    public static void WriteSuperblockIcv(Span<byte> superblock)
    {
        byte[] icv = ComputeSuperblockIcv(superblock);
        icv.CopyTo(superblock.Slice(SuperblockIcvOffset, HashLength));
    }

}
