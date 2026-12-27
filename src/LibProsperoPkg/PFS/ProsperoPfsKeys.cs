// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// The keys of an image. The key EKPFS comes from the content ID and the passcode. Together with the seed in the
// superblock it gives the two keys of the encryption (AES-XTS).
//
// The image of a fake-signed package is not encrypted. A retail console has no keys for it, so kstuff reads the
// blocks as they are when the superblock has PlainImageSeed in the place of the seed.
#nullable enable
using LibProsperoPkg.Util;
using System;

namespace LibProsperoPkg.PFS;

/// <summary>Makes the keys of an image. See the file header.</summary>
public static class ProsperoPfsKeys
{
    /// <summary>The number of the key for images. The seven keys of a package have the numbers 0 to 6.</summary>
    public const uint EkpfsIndex = 1;

    /// <summary>
    /// The mark of a fake-signed package. It is in the place of the seed and tells kstuff that the image is not
    /// encrypted. Everything else is as in an encrypted package, also the digests of the blocks.
    /// </summary>
    public static ReadOnlySpan<byte> PlainImageSeed => "PPRPLAIN-NOAUTH!"u8;

    /// <summary>True when the image with this seed is not encrypted.</summary>
    public static bool IsPlainImage(ReadOnlySpan<byte> seed) => seed.SequenceEqual(PlainImageSeed);

    /// <summary>The key EKPFS of a package.</summary>
    public static byte[] DeriveEkpfs(string contentId, string passcode)
    {
        ArgumentNullException.ThrowIfNull(contentId);
        ArgumentNullException.ThrowIfNull(passcode);
        return Crypto.ComputeKeys(contentId, passcode, EkpfsIndex, useSha3: true);
    }

    /// <summary>The two keys for the encryption of an image.</summary>
    /// <param name="ekpfs">The key EKPFS with 32 bytes.</param>
    /// <param name="seed">The 16 bytes in the superblock.</param>
    public static (byte[] TweakKey, byte[] DataKey) DeriveImageEncryptionKeys(byte[] ekpfs, byte[] seed)
    {
        ValidateEkpfs(ekpfs);
        ValidateSeed(seed);
        var pair = Crypto.PfsGenEncKey(ekpfs, seed, newCrypt: true);
        return (pair.Item1, pair.Item2);
    }

    /// <summary>The two keys for the encryption of the image of a package.</summary>
    public static (byte[] TweakKey, byte[] DataKey) DeriveImageEncryptionKeys(
        string contentId, string passcode, byte[] seed)
        => DeriveImageEncryptionKeys(DeriveEkpfs(contentId, passcode), seed);

    /// <summary>The key for the signatures of an image.</summary>
    /// <param name="ekpfs">The key EKPFS with 32 bytes.</param>
    /// <param name="seed">The 16 bytes in the superblock.</param>
    public static byte[] DeriveImageSignKey(byte[] ekpfs, byte[] seed)
    {
        ValidateEkpfs(ekpfs);
        ValidateSeed(seed);
        return Crypto.PfsGenSignKey(ekpfs, seed, newCrypt: true);
    }

    private static void ValidateEkpfs(byte[] ekpfs)
    {
        ArgumentNullException.ThrowIfNull(ekpfs);
        if (ekpfs.Length != 32)
            throw new ArgumentException($"The key EKPFS must have exactly 32 bytes. It has {ekpfs.Length}.", nameof(ekpfs));
    }

    private static void ValidateSeed(byte[] seed)
    {
        ArgumentNullException.ThrowIfNull(seed);
        if (seed.Length != 16)
            throw new ArgumentException($"The seed must have exactly 16 bytes. It has {seed.Length}.", nameof(seed));
    }
}
