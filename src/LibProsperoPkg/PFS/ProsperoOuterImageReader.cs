// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// Reads the outer file system of a package. Each block of 64 KiB is read and decrypted when it is needed, so the
// size of a package does not matter for the memory. The image of a fake-signed package is not encrypted.
//
// The package has a digest of every block (imagedigs.dat, stored backwards). With them each block is checked, so
// damaged data is noticed.
//
// The sector of a block is its number in the image. All blocks except the ones of the packed inner image
// have an additional bit in it, see ProsperoOuterPfsSignature. The superblock is not encrypted.
#nullable enable
using LibProsperoPkg.Util;
using System;
using System.Collections.Concurrent;
using System.IO;

namespace LibProsperoPkg.PFS;

/// <summary>Reads the outer file system of a package block by block. Several threads can use it at the same time.</summary>
internal sealed class ProsperoOuterImageReader : IMemoryReader
{
    /// <summary>Size of a block.</summary>
    public const int BlockSize = 0x10000;

    private sealed record Block(long Number, byte[] Data);

    private readonly IMemoryReader _image;
    private readonly long _blocks;
    private readonly long _superblock;
    private readonly (byte[] Tweak, byte[] Data)? _keys;
    private readonly ConcurrentBag<XtsBlockTransform> _ciphers = [];
    private volatile Block? _last;
    private (long First, long End) _innerImage;

    /// <param name="image">The image.</param>
    /// <param name="size">Size of the image, whole blocks.</param>
    /// <param name="superblock">Number of the superblock.</param>
    /// <param name="keys">The keys for the image, see <see cref="ProsperoPfsKeys"/>. Null when it is not encrypted.</param>
    public ProsperoOuterImageReader(IMemoryReader image, long size, long superblock, (byte[] Tweak, byte[] Data)? keys)
        => (_image, _blocks, _superblock, _keys) = (image, size / BlockSize, superblock, keys);

    /// <summary>The digests of all blocks with 32 bytes each, or null when they are not known.</summary>
    public byte[]? Digests { get; init; }

    /// <summary>
    /// The blocks of the packed inner image. They are only known when the file system was read, which does not
    /// need them.
    /// </summary>
    public (long First, long End) InnerImage
    {
        get => _innerImage;
        set => (_innerImage, _last) = (value, null);
    }

    /// <inheritdoc/>
    public void Read(long pos, byte[] buf, int offset, int count)
    {
        while (count > 0)
        {
            int inside = (int)(pos % BlockSize), length = Math.Min(count, BlockSize - inside);
            ReadBlock(pos / BlockSize).AsSpan(inside, length).CopyTo(buf.AsSpan(offset));
            pos += length;
            offset += length;
            count -= length;
        }
    }

    /// <summary>Compares a block with its digest.</summary>
    /// <param name="block">The decrypted block.</param>
    /// <param name="digests">The digests of all blocks.</param>
    /// <param name="number">Number of the block.</param>
    public static bool HasDigest(ReadOnlySpan<byte> block, ReadOnlySpan<byte> digests, long number)
    {
        Span<byte> digest = stackalloc byte[ProsperoOuterPfsSignature.HashLength];
        ProsperoSha3.Hash(block, digest);
        digest.Reverse();
        return digests.Slice(checked((int)number * digest.Length), digest.Length).SequenceEqual(digest);
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        foreach (XtsBlockTransform cipher in _ciphers)
            cipher.Dispose();
        _ciphers.Clear();
    }

    private byte[] ReadBlock(long number)
    {
        if (_last is { } last && last.Number == number)
            return last.Data;
        if (number < 0 || number >= _blocks)
            throw new InvalidDataException($"Block {number} is outside of the image.");

        byte[] data = new byte[BlockSize];
        _image.Read(number * BlockSize, data, 0, BlockSize);
        if (_keys is { } keys && number != _superblock)
        {
            bool isInner = number >= InnerImage.First && number < InnerImage.End;
            if (!_ciphers.TryTake(out XtsBlockTransform? cipher))
                cipher = new XtsBlockTransform(keys.Data, keys.Tweak);
            cipher.CryptSector(data.AsSpan(), ProsperoOuterPfsSignature.BlockSector((int)number, signed: !isInner), encrypt: false);
            _ciphers.Add(cipher);
        }
        if (Digests is { } digests && !HasDigest(data, digests, number))
            throw new InvalidDataException($"Block {number} of the image is damaged.");
        _last = new Block(number, data);
        return data;
    }
}
