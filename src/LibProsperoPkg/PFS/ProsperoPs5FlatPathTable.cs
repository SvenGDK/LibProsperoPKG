// The two tables in the inner image of a package with the hash of every path: inode_flat_path_table has the numbers of the
// nodes, and apr_flat_path_table has the sizes of the files. They start with a header of 64 bytes ("\x7FFLT"). Behind it are
// 16 bytes for each path, sorted by the hash. The older table of other images is in ProsperoFlatPathTable.
#nullable enable
using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace LibProsperoPkg.PFS;

/// <summary>Makes the tables of an inner image with the hashes of all paths. See the file header.</summary>
public static class ProsperoPs5FlatPathTable
{
    // The start values and the constant of the hash. They are the same for all packages.
    private const ulong Seed0 = 0x92ca8aab26a24f51UL;
    private const ulong Seed1 = 0x09bbb761a41bc44dUL;
    private const ulong RoundConst = 0x8000000080008081UL;

    /// <summary>The size of the header.</summary>
    public const int HeaderSize = 0x40;

    /// <summary>The start values as they are in the header, at 0x30.</summary>
    public static readonly byte[] HeaderSeed =
    {
        0x51, 0x4f, 0xa2, 0x26, 0xab, 0x8a, 0xca, 0x92,
        0x4d, 0xc4, 0x1b, 0xa4, 0x61, 0xb7, 0xbb, 0x09,
    };

    private static ulong Rotl(ulong x, int n) => (x << n) | (x >> (64 - n));
    private static ulong Rotr(ulong x, int n) => (x >> n) | (x << (64 - n));

    /// <summary>The hash of a path. Upper and lower case are the same, and the "/" at the start does not count.</summary>
    public static ulong HashPath(string path)
    {
        if (path.Length > 0 && path[0] == '/')
            path = path.Substring(1);
        return HashBytes(Encoding.ASCII.GetBytes(path.ToUpperInvariant()));
    }

    /// <summary>The hash of data.</summary>
    public static ulong HashBytes(ReadOnlySpan<byte> str)
    {
        int len = str.Length;
        ulong s0 = Seed0, s1 = Rotl(Seed0, 11), s2 = Rotl(Seed0, 23);
        ulong tail = 0;
        if (len != 0)
        {
            int nwords = (len - 1) >> 3;
            ulong a0 = s0, a1 = s1, a2 = s2;
            int off = 0;
            for (int i = 0; i < nwords; i++)
            {
                ulong w = BinaryPrimitives.ReadUInt64LittleEndian(str.Slice(off, 8));
                off += 8;
                a0 ^= w;
                ulong t18 = Rotr(Rotl(a2 ^ a1, 5) ^ a0, 11);
                ulong t12 = Rotl(Rotl(a2 ^ a0, 17) ^ a1, 11);
                a2 = Rotr(Rotl(a1 ^ a0, 1) ^ a2, 5);
                a0 = (~t12 & a2) ^ t18 ^ RoundConst;
                a1 = (~a2 & t18) ^ t12;
                a2 = (~t18 & t12) ^ a2;
            }
            s0 = a0; s1 = a1; s2 = a2;
            int tlen = ((len - 1) & 7) + 1;
            for (int j = 0; j < tlen; j++)
                tail |= (ulong)str[off + j] << (8 * j);
        }
        ulong u16 = s1, u11 = s2, u6 = tail ^ s0 ^ Seed1;
        ulong u17 = Rotl(u11 ^ u16, 5) ^ u6;
        ulong u18 = Rotl(u11 ^ u6, 17) ^ u16;
        u11 = Rotl(u16 ^ u6, 1) ^ u11;
        return (~Rotl(u18, 11) & Rotr(u11, 5)) ^ Rotr(u17, 11) ^ RoundConst;
    }

    /// <summary>A row of a table.</summary>
    public readonly struct Entry
    {
        /// <summary>The hash of the path. The rows are sorted by it.</summary>
        public readonly ulong Hash;

        /// <summary>The value, see <see cref="PackInodeEntry(uint, bool, bool, uint)"/> and <see cref="PackAprEntry"/>.</summary>
        public readonly ulong Packed;

        public Entry(ulong hash, ulong packed)
        {
            Hash = hash;
            Packed = packed;
        }
    }

    // Bits of the value.
    private const ulong FlagEmpty = 0x20000000UL;     // bit 29: the file has no content
    private const ulong FlagDirectory = 0x40000000UL; // bit 30: node is a directory
    private const ulong FlagSubtree = 0x80000000UL;   // bit 31: node is outside the apr (top-level file) set
    private const ulong DirValue = 0xffffffUL;        // directories store 0xffffff in the value field (bits 40+)

    /// <summary>A value of inode_flat_path_table: the number of the node, two marks, and the number of the file in the upper bits.</summary>
    public static ulong PackInodeEntry(uint inode, bool isDirectory, bool isSubtree, uint afid)
        => PackInodeEntry(inode, isDirectory, isSubtree, afid, isEmpty: false);

    /// <summary>The same with a mark for files without content.</summary>
    public static ulong PackInodeEntry(uint inode, bool isDirectory, bool isSubtree, uint afid, bool isEmpty)
    {
        ulong packed = inode & 0xffffffUL;
        if (isEmpty) packed |= FlagEmpty;
        if (isDirectory) packed |= FlagDirectory;
        if (isSubtree) packed |= FlagSubtree;
        packed |= (isDirectory ? DirValue : afid) << 40;
        return packed;
    }

    /// <summary>A value of apr_flat_path_table: the size of the file, and the number of the file in the upper bits.</summary>
    public static ulong PackAprEntry(long uncompressedSize, uint afid)
        => ((ulong)uncompressedSize & 0xffffffffffUL) | ((ulong)afid << 40);

    /// <summary>Writes a table into a stream.</summary>
    public static void Write(Stream s, IEnumerable<Entry> entries)
    {
        var list = new List<Entry>(entries);
        list.Sort((a, b) => a.Hash.CompareTo(b.Hash));

        Span<byte> hdr = stackalloc byte[HeaderSize];
        hdr.Clear();
        BinaryPrimitives.WriteUInt32LittleEndian(hdr, 1);              // +0x00 version
        hdr[0x04] = 0x10;                                             // +0x04 entry stride (16)
        BinaryPrimitives.WriteUInt32LittleEndian(hdr[0x08..], 0x40);  // +0x08 header size / data start
        Encoding.ASCII.GetBytes("FLT").CopyTo(hdr[0x21..]);         // +0x20 magic = 7F 'F' 'L' 'T'
        hdr[0x20] = 0x7f;
        BinaryPrimitives.WriteUInt32LittleEndian(hdr[0x2c..], (uint)list.Count); // +0x2c entry count
        HeaderSeed.CopyTo(hdr[0x30..]);                              // +0x30 seed (global constants)
        s.Write(hdr);

        Span<byte> ent = stackalloc byte[16];
        foreach (var e in list)
        {
            BinaryPrimitives.WriteUInt64LittleEndian(ent, e.Hash);
            BinaryPrimitives.WriteUInt64LittleEndian(ent[8..], e.Packed);
            s.Write(ent);
        }
    }

    /// <summary>Makes a table.</summary>
    public static byte[] ToBytes(IEnumerable<Entry> entries)
    {
        using var ms = new MemoryStream();
        Write(ms, entries);
        return ms.ToArray();
    }
}
