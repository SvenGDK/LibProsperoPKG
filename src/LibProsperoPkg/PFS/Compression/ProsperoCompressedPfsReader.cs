// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// Reads the content of a PFS compression container block by block, so that neither the container nor its
// content has to be in memory.
#nullable enable
using LibProsperoPkg.Util;
using System;
using System.Collections.Generic;
using System.IO;

namespace LibProsperoPkg.PFS.Compression;

/// <summary>Gives access to the unpacked content of a <see cref="ProsperoCompressedPfsFile"/>.</summary>
internal sealed class ProsperoCompressedPfsReader : IMemoryReader
{
    private readonly IMemoryReader _container;
    private int _current = -1;
    private byte[] _data = [];

    /// <param name="container">The container.</param>
    /// <param name="size">Size of the container.</param>
    /// <exception cref="InvalidDataException">The data is not a valid container.</exception>
    public ProsperoCompressedPfsReader(IMemoryReader container, long size)
        => (_container, Tables) = (container, ProsperoCompressedPfsFile.ParseTables(container, size));

    /// <summary>The header and the list of blocks.</summary>
    public ProsperoCompressedPfsFile Tables { get; }

    /// <inheritdoc/>
    public void Read(long pos, byte[] buf, int offset, int count)
    {
        while (count > 0)
        {
            if (pos < 0 || pos >= Tables.UncompressedSize)
                throw new EndOfStreamException("The compression container has no more data.");
            int number = Find(pos);
            if (number != _current)
                (_data, _current) = (Unpack(number), number);
            int inside = (int)(pos - Tables.Blocks[number].UncompressedOffset), length = Math.Min(count, _data.Length - inside);
            _data.AsSpan(inside, length).CopyTo(buf.AsSpan(offset));
            pos += length;
            offset += length;
            count -= length;
        }
    }

    /// <summary>Unpacks one block. Several threads can do this at the same time when the container allows it.</summary>
    public byte[] Unpack(int number)
    {
        PfsBlock block = Tables.Blocks[number];
        byte[] packed = new byte[block.CompressedSize];
        _container.Read(block.CompressedOffset, packed, 0, packed.Length);
        return block.Unpack(packed);
    }

    /// <inheritdoc/>
    public void Dispose() => _container.Dispose();

    /// <summary>The number of the block with a byte. In containers with regions the blocks have different sizes.</summary>
    private int Find(long position)
    {
        IReadOnlyList<PfsBlock> blocks = Tables.Blocks;
        int low = 0, high = blocks.Count - 1;
        while (low < high)
        {
            int middle = (low + high + 1) / 2;
            if (blocks[middle].UncompressedOffset <= position)
                low = middle;
            else
                high = middle - 1;
        }
        return low;
    }
}
