// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// Encrypts and decrypts a PFS image that starts with its superblock. Every 4 KiB behind the first block are a sector
// of AES-XTS with its own number. The two keys come from the EKPFS (content id and passcode) and the 16 bytes of the
// seed in the superblock. The first block itself is not encrypted, because the seed and the marks have to be readable.

#nullable enable
using LibProsperoPkg.Util;
using System;
using System.Buffers.Binary;
using System.IO;
using System.Security.Cryptography;

namespace LibProsperoPkg.PFS;

/// <summary>The fields of the superblock that belong to the encryption.</summary>
public sealed class ProsperoPfsImageInfo
{
    /// <summary>The version. The PS5 uses 2.</summary>
    public required long Version { get; init; }

    /// <summary>The marks of the image.</summary>
    public required ushort Mode { get; init; }

    /// <summary>The size of a block.</summary>
    public required uint BlockSize { get; init; }

    /// <summary>The seed for the keys. It has only zeros when the image was never encrypted.</summary>
    public required byte[] Seed { get; init; }

    /// <summary>True when the image is encrypted.</summary>
    public bool Encrypted => (Mode & ProsperoPfsImage.EncryptedModeFlag) != 0;

    /// <summary>True when the image has signatures.</summary>
    public bool Signed => (Mode & ProsperoPfsImage.SignedModeFlag) != 0;
}

/// <summary>The settings for the encryption.</summary>
public sealed class ProsperoPfsImageOptions
{
    /// <summary>The key of the image with 32 bytes. Without a value it has only zeros.</summary>
    public byte[]? Ekpfs { get; set; }

    /// <summary>
    /// The seed with 16 bytes. Without a value the image keeps the one in its superblock. When there is none, the image gets random
    /// bytes.
    /// </summary>
    public byte[]? Seed { get; set; }

    /// <summary>
    /// How the keys are made from the EKPFS and the seed: <see langword="true"/> is the way of PS5 packages, and
    /// <see langword="false"/> the older one of PS4 packages. Without a value new images get the way of the PS5,
    /// and an encrypted image is read with the one that fits.
    /// </summary>
    public bool? NewCrypt { get; set; }
}

/// <summary>What <see cref="ProsperoPfsImage"/> did.</summary>
public sealed class ProsperoPfsImageResult
{
    /// <summary>The path of the image.</summary>
    public required string OutputPath { get; init; }

    /// <summary>The size of the image.</summary>
    public required long ImageSize { get; init; }

    /// <summary>The size of a block.</summary>
    public required uint BlockSize { get; init; }

    /// <summary>The number of changed sectors.</summary>
    public required long SectorsTransformed { get; init; }

    /// <summary>The seed for the keys.</summary>
    public required byte[] Seed { get; init; }
}

/// <summary>Encrypts and decrypts images. See the file header.</summary>
public static class ProsperoPfsImage
{
    /// <summary>The size of an encrypted sector.</summary>
    public const int XtsSectorSize = 0x1000;

    /// <summary>The mark of an encrypted image.</summary>
    public const ushort EncryptedModeFlag = 0x4;

    /// <summary>The mark of an image with signatures.</summary>
    public const ushort SignedModeFlag = 0x1;

    // Places in the superblock.
    private const long ModeField = 0x1C;
    private const long SeedField = 0x370;

    /// <summary>So many sectors are read and written at once.</summary>
    private const int SectorsPerPart = 1024;

    /// <summary>A key with only zeros.</summary>
    public static byte[] ZeroEkpfs => new byte[32];

    /// <summary>Reads the superblock of an image.</summary>
    public static ProsperoPfsImageInfo Inspect(string imagePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(imagePath);
        if (!File.Exists(imagePath))
            throw new FileNotFoundException("The image does not exist.", imagePath);

        using var fs = File.OpenRead(imagePath);
        var hdr = ProsperoPfsHeader.ReadFromStream(fs);
        return new ProsperoPfsImageInfo
        {
            Version = hdr.Version,
            Mode = (ushort)hdr.Mode,
            BlockSize = hdr.BlockSize,
            Seed = hdr.Seed ?? new byte[16],
        };
    }

    /// <summary>True when the image is encrypted.</summary>
    public static bool IsEncrypted(string imagePath) => Inspect(imagePath).Encrypted;

    /// <summary>Encrypts an image. The file is changed.</summary>
    /// <exception cref="InvalidDataException">The image is encrypted already, or the file is not an image.</exception>
    public static ProsperoPfsImageResult EncryptInPlace(
        string imagePath, ProsperoPfsImageOptions? options = null, Action<string>? logger = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(imagePath);
        return Transform(imagePath, encrypt: true, options, logger);
    }

    /// <summary>Encrypts an image into a new file.</summary>
    public static ProsperoPfsImageResult Encrypt(
        string inputImagePath, string outputPath, ProsperoPfsImageOptions? options = null, Action<string>? logger = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(inputImagePath);
        ArgumentException.ThrowIfNullOrWhiteSpace(outputPath);
        return Transform(inputImagePath, outputPath, encrypt: true, options, logger);
    }

    /// <summary>Decrypts an image. The file is only changed when the key fits.</summary>
    /// <exception cref="InvalidDataException">The image is not encrypted, or the key does not fit.</exception>
    public static ProsperoPfsImageResult DecryptInPlace(
        string imagePath, ProsperoPfsImageOptions? options = null, Action<string>? logger = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(imagePath);
        return Transform(imagePath, encrypt: false, options, logger);
    }

    /// <summary>Decrypts an image into a new file.</summary>
    public static ProsperoPfsImageResult Decrypt(
        string inputImagePath, string outputPath, ProsperoPfsImageOptions? options = null, Action<string>? logger = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(inputImagePath);
        ArgumentException.ThrowIfNullOrWhiteSpace(outputPath);
        return Transform(inputImagePath, outputPath, encrypt: false, options, logger);
    }

    /// <summary>Encrypts a copy of an image, decrypts it again and compares both. The superblock is different, because it has the seed then.</summary>
    public static bool VerifyRoundTrip(string plaintextImagePath, ProsperoPfsImageOptions? options = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(plaintextImagePath);
        string enc = Path.GetTempFileName();
        string dec = Path.GetTempFileName();
        try
        {
            var info = Inspect(plaintextImagePath);
            Encrypt(plaintextImagePath, enc, options);
            Decrypt(enc, dec, options);
            // The superblock has the seed now.
            return FilesEqual(plaintextImagePath, dec, fromOffset: info.BlockSize);
        }
        finally
        {
            TryDelete(enc);
            TryDelete(dec);
        }
    }

    private static ProsperoPfsImageResult Transform(
        string sourcePath, string targetPath, bool encrypt, ProsperoPfsImageOptions? options, Action<string>? logger)
    {
        if (!File.Exists(sourcePath))
            throw new FileNotFoundException("The image does not exist.", sourcePath);
        OutputFile.ThrowIfSource(targetPath, sourcePath);
        using var target = new OutputFile(targetPath);
        using (FileStream source = File.OpenRead(sourcePath))
            source.CopyTo(target.Stream);
        ProsperoPfsImageResult result = Transform(target.Stream, targetPath, encrypt, options, logger);
        target.Commit();
        return result;
    }

    private static ProsperoPfsImageResult Transform(string imagePath, bool encrypt, ProsperoPfsImageOptions? options, Action<string>? logger)
    {
        if (!File.Exists(imagePath))
            throw new FileNotFoundException("The image does not exist.", imagePath);
        using var image = new FileStream(imagePath, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
        return Transform(image, imagePath, encrypt, options, logger);
    }

    private static ProsperoPfsImageResult Transform(
        FileStream image, string path, bool encrypt, ProsperoPfsImageOptions? options, Action<string>? logger)
    {
        options ??= new ProsperoPfsImageOptions();
        var log = logger ?? (_ => { });
        byte[] ekpfs = ResolveEkpfs(options.Ekpfs);

        long length = image.Length;
        image.Position = 0;
        ProsperoPfsHeader header = ProsperoPfsHeader.ReadFromStream(image);
        uint blockSize = header.BlockSize;
        if (blockSize == 0 || blockSize % XtsSectorSize != 0)
            throw new InvalidDataException($"The image is damaged. It has the block size {blockSize}.");
        if (length % XtsSectorSize != 0 || length < 2L * blockSize)
            throw new InvalidDataException($"The image is not complete. It has {length:N0} bytes.");
        if (header.Mode.HasFlag(ProsperoPfsMode.Encrypted) == encrypt)
            throw new InvalidDataException(encrypt ? "The image is already encrypted." : "The image is not encrypted.");

        // The seed of the options, the one in the image, or a new one.
        byte[] seed = options.Seed ?? (encrypt && IsAllZero(header.Seed) ? RandomNumberGenerator.GetBytes(16) : header.Seed);
        if (seed.Length != 16)
            throw new ArgumentException("The seed must have exactly 16 bytes.", nameof(options));

        long firstSector = blockSize / XtsSectorSize, sectors = length / XtsSectorSize;
        var (tweakKey, dataKey) = encrypt ? Crypto.PfsGenEncKey(ekpfs, seed, options.NewCrypt ?? true) : FindKeys(image, ekpfs, seed, options.NewCrypt, blockSize);
        log($"{(encrypt ? "Encrypting" : "Decrypting")} {Path.GetFileName(path)} ({length:N0} bytes)...");

        int threads = Environment.ProcessorCount;
        var parts = new byte[threads][];
        for (int i = 0; i < threads; i++)
            parts[i] = new byte[SectorsPerPart * XtsSectorSize];
        long percent = -1;
        for (long sector = firstSector; sector < sectors; sector += threads * SectorsPerPart)
        {
            long start = sector;
            int count = (int)Math.Min(threads, (sectors - start + SectorsPerPart - 1) / SectorsPerPart);
            image.Position = start * XtsSectorSize;
            for (int i = 0; i < count; i++)
                image.ReadExactly(Part(i));
            ParallelWork.Run(count, threads, i =>
            {
                using var transform = new XtsBlockTransform(dataKey, tweakKey);
                Span<byte> part = Part(i);
                for (int k = 0; k < part.Length; k += XtsSectorSize)
                    transform.CryptSector(part.Slice(k, XtsSectorSize), (ulong)(start + ((long)i * SectorsPerPart) + (k / XtsSectorSize)), encrypt);
            });
            image.Position = start * XtsSectorSize;
            for (int i = 0; i < count; i++)
                image.Write(Part(i));
            long done = Math.Min(start + ((long)count * SectorsPerPart), sectors) * 100 / sectors;
            if (done != percent)
                log($"  {percent = done,3}%");

            Span<byte> Part(int number) => parts[number].AsSpan(0, (int)Math.Min(SectorsPerPart, sectors - start - ((long)number * SectorsPerPart)) * XtsSectorSize);
        }

        // The mark is changed at the end, so an image is never marked as encrypted before it is.
        ushort mode = (ushort)(encrypt ? header.Mode | ProsperoPfsMode.Encrypted : header.Mode & ~ProsperoPfsMode.Encrypted);
        Span<byte> field = stackalloc byte[sizeof(ushort)];
        BinaryPrimitives.WriteUInt16LittleEndian(field, mode);
        image.Position = ModeField;
        image.Write(field);
        if (encrypt)
        {
            image.Position = SeedField - sizeof(int);
            image.Write([0, 0, 0, 0]);
            image.Write(seed);
        }
        image.Flush();
        log("Done.");
        return new ProsperoPfsImageResult { OutputPath = path, ImageSize = length, BlockSize = blockSize, SectorsTransformed = sectors - firstSector, Seed = seed };
    }

    /// <summary>Finds the keys of an encrypted image. They fit when the first node is the folder that every image starts with.</summary>
    private static Tuple<byte[], byte[]> FindKeys(FileStream image, byte[] ekpfs, byte[] seed, bool? newCrypt, uint blockSize)
    {
        byte[] encrypted = new byte[XtsSectorSize];
        image.Position = blockSize;
        image.ReadExactly(encrypted);
        foreach (bool way in newCrypt is { } only ? [only] : (bool[])[true, false])
        {
            Tuple<byte[], byte[]> keys = Crypto.PfsGenEncKey(ekpfs, seed, way);
            using var transform = new XtsBlockTransform(keys.Item2, keys.Item1);
            byte[] sector = [.. encrypted];
            transform.CryptSector(sector.AsSpan(), blockSize / XtsSectorSize, encrypt: false);
            var mode = (ProsperoInodeMode)BinaryPrimitives.ReadUInt16LittleEndian(sector);
            long size = BinaryPrimitives.ReadInt64LittleEndian(sector.AsSpan(8));
            if (((ushort)mode & 0xF000) == (ushort)ProsperoInodeMode.dir && size > 0 && size < 1L << 40 && size % blockSize == 0)
                return keys;
        }
        throw new InvalidDataException("The keys do not fit to the image. The content ID or the passcode is wrong.");
    }

    private static byte[] ResolveEkpfs(byte[]? ekpfs)
    {
        if (ekpfs is null)
            return ZeroEkpfs;
        if (ekpfs.Length != 32)
            throw new ArgumentException($"The key EKPFS must have exactly 32 bytes. It has {ekpfs.Length}.", nameof(ekpfs));
        return ekpfs;
    }

    private static bool IsAllZero(byte[] data) => !data.AsSpan().ContainsAnyExcept((byte)0);

    private static bool FilesEqual(string a, string b, long fromOffset = 0)
    {
        using FileStream sa = File.OpenRead(a), sb = File.OpenRead(b);
        if (sa.Length != sb.Length)
            return false;
        sa.Position = fromOffset;
        sb.Position = fromOffset;
        var ba = new byte[1 << 16];
        var bb = new byte[1 << 16];
        int na;
        while ((na = sa.Read(ba, 0, ba.Length)) > 0)
        {
            int off = 0;
            while (off < na)
            {
                int nb = sb.Read(bb, off, na - off);
                if (nb == 0) return false;
                off += nb;
            }
            if (!ba.AsSpan(0, na).SequenceEqual(bb.AsSpan(0, na)))
                return false;
        }
        return true;
    }

    private static void TryDelete(string path)
    {
        try { if (File.Exists(path)) File.Delete(path); }
        catch { /* best-effort cleanup */ }
    }
}
