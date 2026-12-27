// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// Reads a file system whose sectors are encrypted one by one (AES-XTS), as in inner images and old packages. The
// outer image of a package has whole blocks as sectors, see ProsperoOuterImageReader.
#nullable enable
using LibProsperoPkg.Util;
using System;
using System.Collections.Concurrent;

namespace LibProsperoPkg.PFS;

/// <summary>Decrypts the data of another reader. Several threads can use it at the same time.</summary>
/// <param name="reader">The encrypted data. It is not closed with this reader.</param>
/// <param name="dataKey">The data key.</param>
/// <param name="tweakKey">The tweak key.</param>
/// <param name="startSector">The first encrypted sector. The ones in front of it are not encrypted.</param>
/// <param name="sectorSize">Size of a sector.</param>
public sealed class ProsperoXtsDecryptReader(IMemoryReader reader, byte[] dataKey, byte[] tweakKey, uint startSector = 16, uint sectorSize = 0x1000) : IMemoryReader
{
    private readonly ConcurrentBag<XtsBlockTransform> _ciphers = [];

    /// <inheritdoc/>
    public void Read(long position, byte[] buffer, int offset, int count)
    {
        if (!_ciphers.TryTake(out XtsBlockTransform? cipher))
            cipher = new XtsBlockTransform(dataKey, tweakKey);
        byte[] sector = new byte[sectorSize];
        while (count > 0)
        {
            long number = position / sectorSize;
            int inside = (int)(position % sectorSize), length = Math.Min(sector.Length - inside, count);
            reader.Read(number * sectorSize, sector, 0, sector.Length);
            if (number >= startSector)
                cipher.CryptSector(sector, (ulong)number);
            sector.AsSpan(inside, length).CopyTo(buffer.AsSpan(offset));
            position += length;
            offset += length;
            count -= length;
        }
        _ciphers.Add(cipher);
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        foreach (XtsBlockTransform cipher in _ciphers)
            cipher.Dispose();
        _ciphers.Clear();
    }
}
