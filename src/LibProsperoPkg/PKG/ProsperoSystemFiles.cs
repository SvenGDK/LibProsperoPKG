// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// Checks the files in sce_sys that only the server of the publisher can make: npbind.dat, nptitle.dat, license.dat and
// license.info. A package gets them as they are, so a damaged one is found before.
#nullable enable
using System;
using System.Buffers.Binary;
using System.Text;

namespace LibProsperoPkg.PKG;

/// <summary>Checks system files. See the file header.</summary>
public static class ProsperoSystemFiles
{
    /// <summary>The first four bytes of <c>npbind.dat</c>.</summary>
    public const uint NpbindMagic = 0xD294A018;

    /// <summary>The size of <c>npbind.dat</c>.</summary>
    public const int NpbindSize = 532;

    /// <summary>The size of <c>nptitle.dat</c>.</summary>
    public const int NptitleSize = 160;

    private static ReadOnlySpan<byte> NptitleMagic => "NPTD"u8;

    // The value with this number is the communication ID. Values have a number, a size and their data.
    private const ushort NpbindCommIdTag = 0x0010;
    private const int NpbindTlvStart = 0x80;
    private const int NpbindTlvEnd = 0x200; // trailing authentication code starts here

    /// <summary>Checks <c>npbind.dat</c> and reads its communication ID.</summary>
    /// <param name="data">The file.</param>
    /// <param name="commId">The communication ID, for example <c>NPWR23725_00</c>, or null.</param>
    /// <param name="error">The first problem, or null.</param>
    public static bool ValidateNpbind(ReadOnlySpan<byte> data, out string? commId, out string? error)
    {
        commId = null;
        if (data.Length != NpbindSize) { error = $"The file must have {NpbindSize} bytes. It has {data.Length}."; return false; }
        if (BinaryPrimitives.ReadUInt32BigEndian(data) != NpbindMagic) { error = "This is not an npbind.dat."; return false; }
        if (BinaryPrimitives.ReadUInt32BigEndian(data[4..]) != 1) { error = "The file has an unknown version."; return false; }
        uint sizeField = BinaryPrimitives.ReadUInt32BigEndian(data[0x0C..]);
        if (sizeField != NpbindSize) { error = $"The file is damaged. Its header has the size {sizeField}."; return false; }

        int p = NpbindTlvStart;
        while (p + 4 <= NpbindTlvEnd)
        {
            ushort tag = BinaryPrimitives.ReadUInt16BigEndian(data[p..]);
            ushort len = BinaryPrimitives.ReadUInt16BigEndian(data[(p + 2)..]);
            if (tag == 0) break;
            if (p + 4 + len > data.Length) { error = "The file is damaged. A value goes beyond its end."; return false; }
            if (tag == NpbindCommIdTag)
            {
                commId = Encoding.ASCII.GetString(data.Slice(p + 4, len)).TrimEnd('\0');
                break;
            }
            p += 4 + len;
        }
        if (string.IsNullOrEmpty(commId)) { error = "The file has no communication ID."; return false; }
        error = null;
        return true;
    }

    /// <summary>Checks <c>nptitle.dat</c> and reads its title ID.</summary>
    /// <param name="data">The file.</param>
    /// <param name="titleId">The title ID, for example <c>PPSA00000_00</c>, or null.</param>
    /// <param name="error">The first problem, or null.</param>
    public static bool ValidateNptitle(ReadOnlySpan<byte> data, out string? titleId, out string? error)
    {
        titleId = null;
        if (data.Length != NptitleSize) { error = $"The file must have {NptitleSize} bytes. It has {data.Length}."; return false; }
        if (!data[..4].SequenceEqual(NptitleMagic)) { error = "This is not an nptitle.dat."; return false; }
        uint sigOffset = BinaryPrimitives.ReadUInt32BigEndian(data[4..]);
        if (sigOffset != 0x80) { error = "The file is damaged. Its signature is at the wrong place."; return false; }

        titleId = Encoding.ASCII.GetString(data.Slice(0x10, 16)).TrimEnd('\0');
        if (titleId.Length == 0) { error = "The file has no title ID."; return false; }
        error = null;
        return true;
    }

    /// <summary>Checks <c>license.dat</c>. It is encrypted, so only an empty file is an error.</summary>
    public static bool ValidateLicenseDat(ReadOnlySpan<byte> data, out string? error) =>
        RequireNonEmpty(data, out error);

    /// <summary>Checks <c>license.info</c>. It is encrypted, so only an empty file is an error.</summary>
    public static bool ValidateLicenseInfo(ReadOnlySpan<byte> data, out string? error) =>
        RequireNonEmpty(data, out error);

    /// <summary>Checks a file by its name. All files without a check are right.</summary>
    /// <param name="relativeName">The path below <c>sce_sys</c>, with "/" between the folders.</param>
    /// <param name="data">The file.</param>
    /// <param name="error">The first problem, or null.</param>
    public static bool Validate(string relativeName, ReadOnlySpan<byte> data, out string? error)
    {
        switch (relativeName)
        {
            case "npbind.dat":
                return ValidateNpbind(data, out _, out error);
            case "nptitle.dat":
                return ValidateNptitle(data, out _, out error);
            case "license.dat":
                return ValidateLicenseDat(data, out error);
            case "license.info":
                return ValidateLicenseInfo(data, out error);
            default:
                error = null;
                return true;
        }
    }

    private static bool RequireNonEmpty(ReadOnlySpan<byte> data, out string? error)
    {
        if (data.Length == 0) { error = "The file is empty."; return false; }
        error = null;
        return true;
    }
}
