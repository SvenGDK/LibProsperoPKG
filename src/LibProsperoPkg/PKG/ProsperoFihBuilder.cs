// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// The first block (\x7FFIH) of a finalized debug package. A package has four parts:
//   first block     64 KiB with the places, sizes and hashes of the other parts (little-endian)
//   image           the outer file system with the packed inner image
//   container       \x7FCNT with param.json, pictures, PlayGo data and all hashes (big-endian)
//   installation    ZIP archive with a description of the package and the checksums of its blocks
//
// The byte at 0x05 is 0x00 for debug packages and 0x80 for submitted ones.
//   0x10, 0x18   place and size of the image
//   0x20, 0x28   place and size of the superblock of the outer file system
//   0x30         SHA3-256 of the superblock, again at 0x70 and 0xD0
//   0x50, 0x60   place of the superblock of the inner image, unpacked, in blocks of the size at 0x60
//   0x58         place of the container
//   0x90         number of blocks of the packed inner image
//   0x94         number of entries in the block table: files with content, gaps, empty area, tables
//   0x98         the same with the files without content
//   0x9C         content version, "01.002.003" is 0x01002003
//   0xA0         size of the packed inner image in whole blocks
//   0xA8, 0xB0   size and SHA3-256 of the block table (naps_pkg_layout.dat)
//   0xF0         number of files outside of sce_sys
//   0xF4         number of gaps between small files
//   0xF8         number of parts of the PlayGo chunk
//   0xFC         number of files without content
#nullable enable
using LibProsperoPkg.PFS;
using LibProsperoPkg.Util;
using System;
using System.Buffers.Binary;
using System.Linq;

namespace LibProsperoPkg.PKG;

/// <summary>Builds the first block of a finalized debug package. See the file header.</summary>
internal static class ProsperoFihBuilder
{
    private const int BlockSize = ProsperoPkgLayout.FihHeaderRegionSize;

    /// <param name="plan">The arrangement of the inner image.</param>
    /// <param name="image">The finished image.</param>
    /// <param name="contentVersion">Content version as four bytes, see the file header.</param>
    public static byte[] Build(ProsperoInnerImagePlan plan, ProsperoImageResult image, uint contentVersion)
    {
        byte[] block = new byte[BlockSize];
        ProsperoPkgLayout.FihMagic.CopyTo(block, 0);
        block[0x04] = 1;
        BinaryPrimitives.WriteUInt16LittleEndian(block.AsSpan(ProsperoPkgLayout.FihFormatVersionField), ProsperoPkgLayout.FihRequiredFormatVersion);
        U32(0x08, 1);
        U64(ProsperoPkgLayout.FihPfsImageOffsetField, BlockSize);
        U64(ProsperoPkgLayout.FihPfsImageSizeField, image.ImageSize);
        U64(ProsperoPkgLayout.FihSuperblockOffsetField, (long)(image.Outer.SuperblockIndex + 1) * BlockSize);
        U64(ProsperoPkgLayout.FihSuperblockSizeField, BlockSize);
        U64(ProsperoPkgLayout.FihDataRegionBlockCountField, plan.TablesStart / BlockSize);
        U64(ProsperoPkgLayout.FihEmbeddedCntOffsetField, BlockSize + image.ImageSize);
        U64(0x60, BlockSize);
        U64(0x68, 0x800000000000);
        foreach (int offset in (ReadOnlySpan<int>)[0x30, 0x70, 0xD0])
            image.SuperblockDigest.CopyTo(block.AsSpan(offset));

        U32(ProsperoPkgLayout.FihInnerImageBlockCountField, (uint)image.PackedBlocks);
        U32(ProsperoPkgLayout.FihBlockTableEntryCountField, (uint)(plan.Starts.Count - 1));
        U32(ProsperoPkgLayout.FihFileCountField, (uint)(plan.Starts.Count - 1 + plan.EmptyFiles.Count));
        U32(ProsperoPkgLayout.FihContentVersionField, contentVersion);
        U64(ProsperoPkgLayout.FihInnerImageSizeField, (long)image.PackedBlocks * BlockSize);
        U64(ProsperoPkgLayout.FihBlockTableSizeField, image.BlockTable.Length);
        ProsperoSha3.Hash(image.BlockTable, block.AsSpan(ProsperoPkgLayout.FihBlockTableDigestField, ProsperoSha3.DigestLength));

        U32(ProsperoPkgLayout.FihApplicationFileCountField, (uint)plan.Data.Concat(plan.EmptyFiles).Count(f => !f.IsSystem));
        U32(ProsperoPkgLayout.FihGapCountField, (uint)plan.Gaps);
        U32(ProsperoPkgLayout.FihPartCountField, (uint)image.Parts.Count);
        U32(ProsperoPkgLayout.FihEmptyFileCountField, (uint)plan.EmptyFiles.Count);
        return block;

        void U32(int offset, uint value) => BinaryPrimitives.WriteUInt32LittleEndian(block.AsSpan(offset), value);
        void U64(int offset, long value) => BinaryPrimitives.WriteInt64LittleEndian(block.AsSpan(offset), value);
    }
}
