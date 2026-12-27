// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// Creates the DDS files of the pictures in sce_sys: icon0.dds, pic0.dds, pic1.dds and pic2.dds have the same
// content as the PNG files with these names. The console shows the DDS files. They have one picture in the
// texture format BC7 without smaller copies: 148 bytes for the header, then 16 bytes for every 4 x 4 pixels.
#nullable enable

using LibProsperoPkg.Util;
using System;
using System.IO;

namespace LibProsperoPkg.PKG;

/// <summary>Creates the DDS pictures of a package from PNG files. See the file header.</summary>
public static class ProsperoDdsEncoder
{
    /// <summary>The total size, in bytes, of the DDS magic + DDS_HEADER + DDS_HEADER_DXT10 prefix.</summary>
    public const int HeaderSize = 148;

    /// <summary>DXGI_FORMAT_BC7_UNORM, the texture format used by the PS5 sce_sys *.dds files.</summary>
    private const uint DxgiFormatBc7Unorm = 98; // 0x62

    /// <summary>
    /// Decodes <paramref name="pngBytes"/> and re-encodes it as a BC7 DX10 DDS file (full
    /// resolution, no mipmaps). Throws if the image cannot be decoded.
    /// </summary>
    public static byte[] EncodePngToDds(byte[] pngBytes)
    {
        if (pngBytes is null || pngBytes.Length == 0)
            throw new ArgumentException("Empty image.", nameof(pngBytes));

        ProsperoPngDecoder.Image image = ProsperoPngDecoder.Decode(pngBytes);
        if (image.Width <= 0 || image.Height <= 0)
            throw new InvalidDataException("The picture has no pixels.");

        return EncodeRgbaToDds(image.Rgba, image.Width, image.Height);
    }

    /// <summary>
    /// Encodes a tightly-packed top-down RGBA8 buffer (<paramref name="width"/>x<paramref name="height"/>,
    /// 4 bytes/pixel) into a BC7 DX10 DDS file. The header carries the true image dimensions; the block
    /// surface is rounded up to a multiple of four (edge pixels are repeated) for the partial-block payload.
    /// </summary>
    public static byte[] EncodeRgbaToDds(byte[] rgba, int width, int height)
    {
        if (width <= 0 || height <= 0)
            throw new ArgumentOutOfRangeException(nameof(width), "The picture has an impossible size.");
        if (rgba.Length < width * height * 4)
            throw new ArgumentException("The picture has fewer pixels than its size needs.", nameof(rgba));

        int blocksX = (width + 3) / 4;
        int blocksY = (height + 3) / 4;
        int surfaceWidth = blocksX * 4;
        int surfaceHeight = blocksY * 4;
        long payloadSize = (long)surfaceWidth * surfaceHeight; // BC7 is 16 bytes per 4x4 block = 1 byte/texel.

        byte[] dds = new byte[HeaderSize + payloadSize];
        // dwWidth/dwHeight are the true image dimensions; block padding is implicit in the BC7 format.
        WriteHeader(dds, width, height, (uint)payloadSize);

        ParallelWork.Run(blocksY, Environment.ProcessorCount, by =>
        {
            var encoder = new ProsperoBc7Encoder();
            Span<byte> block = stackalloc byte[16 * 4];
            Span<byte> target = dds.AsSpan(HeaderSize + (by * blocksX * ProsperoBc7Encoder.BlockSize), blocksX * ProsperoBc7Encoder.BlockSize);
            for (int bx = 0; bx < blocksX; bx++)
            {
                GatherBlock(rgba, width, height, bx * 4, by * 4, block);
                encoder.Encode(block, target.Slice(bx * ProsperoBc7Encoder.BlockSize, ProsperoBc7Encoder.BlockSize));
            }
        });

        return dds;
    }

    private static void WriteHeader(byte[] dst, int width, int height, uint linearSize)
    {
        // "DDS " magic.
        dst[0] = (byte)'D'; dst[1] = (byte)'D'; dst[2] = (byte)'S'; dst[3] = (byte)' ';
        WriteU32(dst, 0x04, 124);                       // dwSize (DDS_HEADER)
        WriteU32(dst, 0x08, 0x000A1007);                // CAPS | HEIGHT | WIDTH | PIXELFORMAT | MIPMAPCOUNT | LINEARSIZE
        WriteU32(dst, 0x0C, (uint)height);              // dwHeight
        WriteU32(dst, 0x10, (uint)width);               // dwWidth
        WriteU32(dst, 0x14, linearSize);                // dwPitchOrLinearSize
        WriteU32(dst, 0x18, 0);                         // dwDepth
        WriteU32(dst, 0x1C, 1);                         // dwMipMapCount
        // 0x20..0x4B: 11 reserved dwords (already zero).
        WriteU32(dst, 0x4C, 32);                        // ddspf.dwSize
        WriteU32(dst, 0x50, 0x04);                      // ddspf.dwFlags = DDPF_FOURCC
        dst[0x54] = (byte)'D'; dst[0x55] = (byte)'X'; dst[0x56] = (byte)'1'; dst[0x57] = (byte)'0'; // "DX10"
        // 0x58..0x6B: ddspf masks (zero).
        WriteU32(dst, 0x6C, 0x1000);                    // dwCaps = DDSCAPS_TEXTURE
        // 0x70..0x7F: caps2/3/4 + reserved2 (zero).
        WriteU32(dst, 0x80, DxgiFormatBc7Unorm);        // DXGI format
        WriteU32(dst, 0x84, 3);                         // resourceDimension = TEXTURE2D
        WriteU32(dst, 0x88, 0);                         // miscFlag
        WriteU32(dst, 0x8C, 1);                         // arraySize
        WriteU32(dst, 0x90, 0);                         // miscFlags2
    }

    private static void WriteU32(byte[] dst, int offset, uint value)
    {
        dst[offset] = (byte)value;
        dst[offset + 1] = (byte)(value >> 8);
        dst[offset + 2] = (byte)(value >> 16);
        dst[offset + 3] = (byte)(value >> 24);
    }

    // Copies a 4x4 RGBA block from (x0,y0); pixels past the image edge repeat the nearest valid pixel.
    private static void GatherBlock(byte[] rgba, int width, int height, int x0, int y0, Span<byte> block)
    {
        for (int y = 0; y < 4; y++)
        {
            int sy = Math.Min(y0 + y, height - 1);
            for (int x = 0; x < 4; x++)
            {
                int sx = Math.Min(x0 + x, width - 1);
                int src = (sy * width + sx) * 4;
                int dst = (y * 4 + x) * 4;
                block[dst] = rgba[src];
                block[dst + 1] = rgba[src + 1];
                block[dst + 2] = rgba[src + 2];
                block[dst + 3] = rgba[src + 3];
            }
        }
    }
}
