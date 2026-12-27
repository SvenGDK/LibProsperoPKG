// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// The digests of a PFSC container with Kraken blocks: SHA3-256 of every block before it was packed, and one of the
// whole file in the header.
#nullable enable
using LibProsperoPkg.Util;
using System;
using System.Buffers.Binary;
using System.Security.Cryptography;

namespace LibProsperoPkg.PFS.Compression;

/// <summary>Calculates the digests of a container. They work on every system, with or without SHA-3 of its own.</summary>
public static class ProsperoPfsDigest
{
    /// <summary>The size of a digest.</summary>
    public const int DigestLength = 32;

    /// <summary>Always true. The library calculates SHA3-256 itself when the operating system has none.</summary>
    public static bool IsSupported => true;

    /// <summary>The digest of a block.</summary>
    /// <param name="uncompressedBlock">The block before it was packed.</param>
    public static byte[] ComputeBlockDigest(ReadOnlySpan<byte> uncompressedBlock) => ProsperoSha3.Hash(uncompressedBlock);

    /// <summary>Writes the digest of a block to a place in memory.</summary>
    /// <param name="data">The block before it was packed.</param>
    /// <param name="destination">Gets the digest.</param>
    /// <returns>The size of the digest.</returns>
    public static int ComputeBlockDigest(ReadOnlySpan<byte> data, Span<byte> destination)
    {
        ProsperoSha3.Hash(data, destination);
        return DigestLength;
    }

    /// <summary>True when the digest of a block is right.</summary>
    /// <param name="uncompressedBlock">The block before it was packed.</param>
    /// <param name="expected">The digest in the container.</param>
    public static bool VerifyBlockDigest(ReadOnlySpan<byte> uncompressedBlock, ReadOnlySpan<byte> expected)
    {
        if (expected.Length != DigestLength)
            return false;
        Span<byte> actual = stackalloc byte[DigestLength];
        ProsperoSha3.Hash(uncompressedBlock, actual);
        return CryptographicOperations.FixedTimeEquals(actual, expected);
    }

    /// <summary>The size of the part of the header that is in the digest of the file: 0x08 to 0x20.</summary>
    public const int FileDigestHeaderParamsLength = 0x18;

    /// <summary>
    /// The digest of the file, which is in the header at 0x28. It covers the number 1, a part of the header, and the lists of the
    /// patterns, of the blocks and of their digests.
    /// </summary>
    /// <param name="headerParams">The bytes 0x08 to 0x20 of the header.</param>
    /// <param name="shuffleSection">The list of the patterns.</param>
    /// <param name="boundarySection">The list of the blocks.</param>
    /// <param name="blockHashSection">The digests of the blocks.</param>
    /// <exception cref="ArgumentException">The part of the header has a wrong size.</exception>
    public static byte[] ComputeFileDigest(
        ReadOnlySpan<byte> headerParams,
        ReadOnlySpan<byte> shuffleSection,
        ReadOnlySpan<byte> boundarySection,
        ReadOnlySpan<byte> blockHashSection)
    {
        if (headerParams.Length != FileDigestHeaderParamsLength)
            throw new ArgumentException(
                $"The values of the header must have exactly {FileDigestHeaderParamsLength} bytes.",
                nameof(headerParams));

        // The two parts of the header start at multiples of 8.
        Span<byte> header32 = stackalloc byte[32];
        BinaryPrimitives.WriteUInt32LittleEndian(header32, 1u);
        headerParams[..8].CopyTo(header32[4..]);   // blockSize (0x08) + param0C (0x0C)
        // The next 4 bytes stay zero.
        headerParams[8..].CopyTo(header32[16..]);  // param10 (0x10) + uncompressedSize (0x18)

        using var hash = new ProsperoSha3();
        hash.Append(header32);
        hash.Append(shuffleSection);
        hash.Append(boundarySection);
        hash.Append(blockHashSection);
        return hash.Finish();
    }

    /// <summary>True when the digest of the file is right.</summary>
    public static bool VerifyFileDigest(
        ReadOnlySpan<byte> headerParams,
        ReadOnlySpan<byte> shuffleSection,
        ReadOnlySpan<byte> boundarySection,
        ReadOnlySpan<byte> blockHashSection,
        ReadOnlySpan<byte> expected)
    {
        if (expected.Length != DigestLength)
            return false;
        byte[] actual = ComputeFileDigest(headerParams, shuffleSection, boundarySection, blockHashSection);
        return CryptographicOperations.FixedTimeEquals(actual, expected);
    }
}
