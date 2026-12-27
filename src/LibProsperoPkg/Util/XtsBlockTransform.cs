// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// The encryption of images: AES-XTS with keys of 128 bits.
#nullable disable
using System;
using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace LibProsperoPkg.Util;

/// <summary>Encrypts and decrypts sectors. An instance is for one thread only.</summary>
public sealed class XtsBlockTransform : IDisposable
{
    /// <summary>The tweak values are prepared for this many bytes at once.</summary>
    private const int PartSize = 0x1000;

    // The first one is for the data and the second one for the start value.
    private readonly Aes cipher;
    private readonly Aes tweakCipher;
    private readonly byte[] mask = new byte[PartSize];

    /// <summary>Sets the keys.</summary>
    /// <param name="dataKey">The data key with 16 bytes.</param>
    /// <param name="tweakKey">The tweak key with 16 bytes.</param>
    public XtsBlockTransform(byte[] dataKey, byte[] tweakKey)
    {
        cipher = Aes.Create();
        cipher.Key = dataKey;
        tweakCipher = Aes.Create();
        tweakCipher.Key = tweakKey;
    }

    public void EncryptSector(byte[] sector, ulong sectorNum) => CryptSector(sector, sectorNum, true);
    public void DecryptSector(byte[] sector, ulong sectorNum) => CryptSector(sector, sectorNum, false);

    /// <summary>Encrypts or decrypts a sector.</summary>
    /// <param name="sector">The data. It is changed.</param>
    /// <param name="sectorNum">The number of the sector.</param>
    /// <param name="encrypt">True to encrypt, false to decrypt.</param>
    public void CryptSector(byte[] sector, ulong sectorNum, bool encrypt = false)
        => CryptSector(sector.AsSpan(), sectorNum, encrypt);

    /// <summary>Encrypts or decrypts a sector.</summary>
    /// <param name="sector">The data, a multiple of 16 bytes. It is changed.</param>
    /// <param name="sectorNum">The number of the sector.</param>
    /// <param name="encrypt">True to encrypt, false to decrypt.</param>
    public void CryptSector(Span<byte> sector, ulong sectorNum, bool encrypt)
    {
        Span<byte> start = stackalloc byte[16];
        start.Clear();
        BinaryPrimitives.WriteUInt64LittleEndian(start, sectorNum);
        CryptUnit(sector, start, encrypt);
    }

    /// <summary>Encrypts or decrypts a sector with any start value.</summary>
    /// <param name="data">The data, a multiple of 16 bytes. It is changed.</param>
    /// <param name="start">The start value with 16 bytes.</param>
    /// <param name="encrypt">True to encrypt, false to decrypt.</param>
    public void CryptUnit(Span<byte> data, ReadOnlySpan<byte> start, bool encrypt)
    {
        if ((data.Length & 15) != 0)
            throw new ArgumentException($"The size {data.Length} is not a multiple of the AES block size (16).", nameof(data));

        Span<byte> tweak = stackalloc byte[16];
        tweakCipher.EncryptEcb(start, tweak, PaddingMode.None);
        ulong low = BinaryPrimitives.ReadUInt64LittleEndian(tweak);
        ulong high = BinaryPrimitives.ReadUInt64LittleEndian(tweak[8..]);

        for (; data.Length > 0; data = data[Math.Min(data.Length, PartSize)..])
        {
            Span<byte> part = data[..Math.Min(data.Length, PartSize)];
            for (int i = 0; i < part.Length; i += 16)
            {
                BinaryPrimitives.WriteUInt64LittleEndian(mask.AsSpan(i), low);
                BinaryPrimitives.WriteUInt64LittleEndian(mask.AsSpan(i + 8), high);

                // The next value is the double of this one.
                ulong carry = high >> 63;
                high = (high << 1) | (low >> 63);
                low = (low << 1) ^ (carry * 0x87);
            }

            ApplyMask(part);
            if (encrypt)
                cipher.EncryptEcb(part, part, PaddingMode.None);
            else
                cipher.DecryptEcb(part, part, PaddingMode.None);
            ApplyMask(part);
        }
    }

    public void Dispose()
    {
        cipher.Dispose();
        tweakCipher.Dispose();
    }

    private void ApplyMask(Span<byte> part)
    {
        Span<ulong> target = MemoryMarshal.Cast<byte, ulong>(part);
        ReadOnlySpan<ulong> values = MemoryMarshal.Cast<byte, ulong>(mask.AsSpan(0, part.Length));
        for (int i = 0; i < target.Length; i++)
            target[i] ^= values[i];
    }
}
