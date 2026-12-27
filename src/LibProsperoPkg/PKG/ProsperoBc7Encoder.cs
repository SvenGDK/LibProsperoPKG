// LibProsperoPkg - A library for building and inspecting PS5 packages.
// Copyright (C) 2026 SvenGDK
//
// Encodes blocks of 4 x 4 pixels in the texture format BC7. A block has 16 bytes. It stores two end colors, or
// more of them for groups of pixels, and for each pixel an index of a color between them. There are eight block
// types: some have many colors on one line, others two or three groups with a line each, or an own index for one
// of the channels. The encoder tries the ones that fit and takes the best result.
#nullable enable
using System;
using System.Numerics;
using System.Runtime.Intrinsics;

namespace LibProsperoPkg.PKG;

/// <summary>Encodes BC7 blocks. An instance is not for several threads at once.</summary>
internal sealed class ProsperoBc7Encoder
{
    /// <summary>Size of an encoded block.</summary>
    public const int BlockSize = 16;

    private const int Pixels = 16;

    /// <summary>A result with this error or less is good enough, so the slower block types are not tried.</summary>
    private const int GoodError = 2;

    /// <summary>The most promising groupings of a type that are tried.</summary>
    private const int GroupingsToTry = 8;

    /// <summary>The end colors are improved at most this many times.</summary>
    private const int Rounds = 3;

    /// <summary>The lowest bit of the end colors.</summary>
    private enum LowBit
    {
        /// <summary>It is a normal part of the color.</summary>
        None,

        /// <summary>Both end colors of a group have the same one for all channels.</summary>
        PerGroup,

        /// <summary>Each end color has one for all channels.</summary>
        PerColor,
    }

    /// <summary>A block type.</summary>
    /// <param name="Number">Its number.</param>
    /// <param name="Groups">Number of pixel groups.</param>
    /// <param name="GroupingBits">Bits for the number of the grouping.</param>
    /// <param name="ColorBits">Bits for each color channel, without the common low bit.</param>
    /// <param name="AlphaBits">Bits for alpha, or for the channel that has its own index.</param>
    /// <param name="IndexBits">Bits for the index of a pixel.</param>
    /// <param name="LowBit">See <see cref="ProsperoBc7Encoder.LowBit"/>.</param>
    private sealed record BlockType(int Number, int Groups, int GroupingBits, int ColorBits, int AlphaBits, int IndexBits, LowBit LowBit);

    private static readonly BlockType[] Types =
    [
        new(0, 3, 4, 4, 0, 3, LowBit.PerColor), new(1, 2, 6, 6, 0, 3, LowBit.PerGroup), new(2, 3, 6, 5, 0, 2, LowBit.None),
        new(3, 2, 6, 7, 0, 2, LowBit.PerColor), new(4, 1, 0, 5, 6, 2, LowBit.None), new(5, 1, 0, 7, 8, 2, LowBit.None),
        new(6, 1, 0, 7, 7, 4, LowBit.PerColor), new(7, 2, 6, 5, 5, 2, LowBit.PerColor),
    ];

    /// <summary>How much of the second end color a pixel has, in 1/64, for indices of 2, 3 and 4 bits.</summary>
    private static readonly int[][] Weights = [[0, 21, 43, 64], [0, 9, 18, 27, 37, 46, 55, 64], [0, 4, 9, 13, 17, 21, 26, 30, 34, 38, 43, 47, 51, 55, 60, 64]];

    /// <summary>The groupings with two groups. Bit n is the group of pixel n.</summary>
    private static ReadOnlySpan<ushort> TwoGroups =>
    [
        0xCCCC, 0x8888, 0xEEEE, 0xECC8, 0xC880, 0xFEEC, 0xFEC8, 0xEC80, 0xC800, 0xFFEC, 0xFE80, 0xE800, 0xFFE8, 0xFF00, 0xFFF0, 0xF000,
        0xF710, 0x008E, 0x7100, 0x08CE, 0x008C, 0x7310, 0x3100, 0x8CCE, 0x088C, 0x3110, 0x6666, 0x366C, 0x17E8, 0x0FF0, 0x718E, 0x399C,
        0xAAAA, 0xF0F0, 0x5A5A, 0x33CC, 0x3C3C, 0x55AA, 0x9696, 0xA55A, 0x73CE, 0x13C8, 0x324C, 0x3BDC, 0x6996, 0xC33C, 0x9966, 0x0660,
        0x0272, 0x04E4, 0x4E40, 0x2720, 0xC936, 0x936C, 0x39C6, 0x639C, 0x9336, 0x9CC6, 0x817E, 0xE718, 0xCCF0, 0x0FCC, 0x7744, 0xEE22,
    ];

    /// <summary>The groupings with three groups. The group of pixel n has the bits 2n and 2n + 1.</summary>
    private static ReadOnlySpan<uint> ThreeGroups =>
    [
        0xAA685050, 0x6A5A5040, 0x5A5A4200, 0x5450A0A8, 0xA5A50000, 0xA0A05050, 0x5555A0A0, 0x5A5A5050,
        0xAA550000, 0xAA555500, 0xAAAA5500, 0x90909090, 0x94949494, 0xA4A4A4A4, 0xA9A59450, 0x2A0A4250,
        0xA5945040, 0x0A425054, 0xA5A5A500, 0x55A0A0A0, 0xA8A85454, 0x6A6A4040, 0xA4A45000, 0x1A1A0500,
        0x0050A4A4, 0xAAA59090, 0x14696914, 0x69691400, 0xA08585A0, 0xAA821414, 0x50A4A450, 0x6A5A0200,
        0xA9A58000, 0x5090A0A8, 0xA8A09050, 0x24242424, 0x00AA5500, 0x24924924, 0x24499224, 0x50A50A50,
        0x500AA550, 0xAAAA4444, 0x66660000, 0xA5A0A5A0, 0x50A050A0, 0x69286928, 0x44AAAA44, 0x66666600,
        0xAA444444, 0x54A854A8, 0x95809580, 0x96969600, 0xA85454A8, 0x80959580, 0xAA141414, 0x96960000,
        0xAAAA1414, 0xA05050A0, 0xA0A5A5A0, 0x96000000, 0x40804080, 0xA9A8A9A8, 0xAAAAAA44, 0x2A4A5254,
    ];

    // The first bit of an index is not stored for one pixel of each group. In the first group it is pixel 0.
    private static ReadOnlySpan<byte> SecondOfTwo =>
    [
        15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 2, 8, 2, 2, 8, 8, 15, 2, 8, 2, 2, 8, 8, 2, 2,
        15, 15, 6, 8, 2, 8, 15, 15, 2, 8, 2, 2, 2, 15, 15, 6, 6, 2, 6, 8, 15, 15, 2, 2, 15, 15, 15, 15, 15, 2, 2, 15,
    ];

    private static ReadOnlySpan<byte> SecondOfThree =>
    [
        3, 3, 15, 15, 8, 3, 15, 15, 8, 8, 6, 6, 6, 5, 3, 3, 3, 3, 8, 15, 3, 3, 6, 10, 5, 8, 8, 6, 8, 5, 15, 15,
        8, 15, 3, 5, 6, 10, 8, 15, 15, 3, 15, 5, 15, 15, 15, 15, 3, 15, 5, 5, 5, 8, 5, 10, 5, 10, 8, 13, 15, 12, 3, 3,
    ];

    private static ReadOnlySpan<byte> ThirdOfThree =>
    [
        15, 8, 8, 3, 15, 15, 3, 8, 15, 15, 15, 15, 15, 15, 15, 8, 15, 8, 15, 3, 15, 8, 15, 8, 3, 15, 6, 10, 15, 15, 10, 8,
        15, 3, 15, 10, 10, 8, 9, 10, 6, 15, 8, 15, 3, 6, 6, 8, 15, 3, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 3, 15, 15, 8,
    ];

    /// <summary>
    /// End colors of one channel whose color for the index 1 has the value. They have 7 bits and are stored one
    /// behind the other.
    /// </summary>
    private static readonly byte[] EndsOfValue = FindEndsOfValues();

    private static readonly Vector128<int> Colors = Vector128.Create(-1, -1, -1, 0), OneChannel = Vector128.Create(-1, 0, 0, 0);

    // The pixels, and the same ones after one color changed places with alpha.
    private readonly Vector128<int>[] _pixels = new Vector128<int>[Pixels], _colors = new Vector128<int>[Pixels], _alphas = new Vector128<int>[Pixels];

    // Two end colors for each group and an index for each pixel. The last two end colors and the second half of
    // the indices belong to the channel with its own index.
    private readonly Vector128<int>[] _ends = new Vector128<int>[8], _bestEnds = new Vector128<int>[8];
    private readonly byte[] _indices = new byte[2 * Pixels], _bestIndices = new byte[2 * Pixels], _newIndices = new byte[Pixels];

    // What the best result uses.
    private BlockType _type = Types[6];
    private int _grouping, _rotation, _error;
    private bool _isSwapped;

    // Memory for the single steps.
    private readonly Vector128<int>[] _palette = new Vector128<int>[16];
    private readonly byte[] _members = new byte[Pixels];
    private readonly Vector4[] _products = new Vector4[4 * Pixels];
    private readonly float[] _losses = new float[64];
    private readonly byte[] _order = new byte[64];

    /// <summary>Encodes a block.</summary>
    /// <param name="pixels">16 pixels with red, green, blue and alpha.</param>
    /// <param name="target">Gets the 16 bytes of the block.</param>
    public void Encode(ReadOnlySpan<byte> pixels, Span<byte> target)
    {
        bool isOpaque = true, isOneColor = true;
        for (int i = 0; i < Pixels; i++)
        {
            _pixels[i] = Vector128.Create((int)pixels[4 * i], pixels[(4 * i) + 1], pixels[(4 * i) + 2], pixels[(4 * i) + 3]);
            isOpaque &= pixels[(4 * i) + 3] == 255;
            isOneColor &= _pixels[i] == _pixels[0];
        }

        _error = int.MaxValue;
        if (isOneColor)
            UseOneColor();
        else
            FindBest(isOpaque);
        Write(target);
    }

    /// <summary>All pixels get the index 1 of type 5, whose colors can have every value.</summary>
    private void UseOneColor()
    {
        (_type, _grouping, _rotation, _isSwapped) = (Types[5], 0, 0, false);
        Vector128<int> color = _pixels[0];
        for (int end = 0; end < 2; end++)
            _bestEnds[end] = Vector128.Create((int)EndsOfValue[(2 * color[0]) + end], EndsOfValue[(2 * color[1]) + end], EndsOfValue[(2 * color[2]) + end], 0);
        _bestEnds[6] = _bestEnds[7] = Vector128.Create(color[3], 0, 0, 0);
        _bestIndices.AsSpan(0, Pixels).Fill(1);
        _bestIndices.AsSpan(Pixels).Clear();
    }

    private static byte[] FindEndsOfValues()
    {
        byte[] ends = new byte[512];
        for (int first = 0; first < 128; first++)
        {
            for (int second = 0; second < 128; second++)
            {
                int value = (((64 - Weights[0][1]) * (first << 1 | first >> 6)) + (Weights[0][1] * (second << 1 | second >> 6)) + 32) >> 6;
                (ends[2 * value], ends[(2 * value) + 1]) = ((byte)first, (byte)second);
            }
        }
        return ends;
    }

    /// <summary>Tries the block types until the result is good enough.</summary>
    private void FindBest(bool isOpaque)
    {
        TryGrouping(Types[6], 0);
        for (int rotation = 0; rotation < 4 && _error > GoodError; rotation++)
        {
            Rotate(rotation);
            TryOwnIndex(Types[5], rotation, isSwapped: false);
            TryOwnIndex(Types[4], rotation, isSwapped: false);
            TryOwnIndex(Types[4], rotation, isSwapped: true);
        }

        if (_error > GoodError)
        {
            RankGroupings(2);
            // The types with many bits for the colors have no alpha.
            TryGroupings(isOpaque ? Types[1] : Types[7]);
            if (isOpaque)
                TryGroupings(Types[3]);
        }
        if (_error > GoodError && isOpaque)
        {
            RankGroupings(3);
            TryGroupings(Types[2]);
            TryGroupings(Types[0]);
        }
    }

    // ---- Block types with groups ----

    private static int GroupOf(int pixel, int groups, int grouping) => groups switch
    {
        1 => 0,
        2 => TwoGroups[grouping] >> pixel & 1,
        _ => (int)(ThreeGroups[grouping] >> (2 * pixel)) & 3,
    };

    /// <summary>Tries the best groupings of <see cref="RankGroupings"/>.</summary>
    private void TryGroupings(BlockType type)
    {
        int tried = 0;
        for (int i = 0; i < _order.Length && tried < GroupingsToTry && _error > GoodError; i++)
        {
            if (_order[i] >= 1 << type.GroupingBits)
                continue;
            TryGrouping(type, _order[i]);
            tried++;
        }
    }

    private void TryGrouping(BlockType type, int grouping)
    {
        int error = 0;
        for (int group = 0; group < type.Groups && error < _error; group++)
        {
            int count = 0;
            for (int i = 0; i < Pixels; i++)
            {
                if (GroupOf(i, type.Groups, grouping) == group)
                    _members[count++] = (byte)i;
            }
            error += FitLine(_pixels, _members.AsSpan(0, count), type.ColorBits, type.LowBit, type.IndexBits,
                type.AlphaBits > 0 ? Vector128<int>.AllBitsSet : Colors, _ends.AsSpan(2 * group, 2), _indices.AsSpan(0, Pixels));
        }
        Keep(type, grouping, 0, isSwapped: false, error);
    }

    private void Keep(BlockType type, int grouping, int rotation, bool isSwapped, int error)
    {
        if (error >= _error)
            return;
        (_type, _grouping, _rotation, _isSwapped, _error) = (type, grouping, rotation, isSwapped, error);
        _ends.CopyTo(_bestEnds, 0);
        _indices.CopyTo(_bestIndices, 0);
    }

    /// <summary>
    /// Sorts the groupings by the distance of the pixels from the best line of their group. That is much
    /// faster than trying all of them.
    /// </summary>
    private void RankGroupings(int groups)
    {
        for (int i = 0; i < Pixels; i++)
        {
            Vector4 pixel = ToVector(_pixels[i]);
            _products[4 * i] = pixel * pixel.X;
            _products[(4 * i) + 1] = pixel * pixel.Y;
            _products[(4 * i) + 2] = pixel * pixel.Z;
            _products[(4 * i) + 3] = pixel * pixel.W;
        }

        Span<Vector4> sums = stackalloc Vector4[5];
        for (int grouping = 0; grouping < _losses.Length; grouping++)
        {
            float loss = 0;
            for (int group = 0; group < groups; group++)
            {
                sums.Clear();
                int count = 0;
                for (int i = 0; i < Pixels; i++)
                {
                    if (GroupOf(i, groups, grouping) != group)
                        continue;
                    count++;
                    sums[4] += ToVector(_pixels[i]);
                    for (int k = 0; k < 4; k++)
                        sums[k] += _products[(4 * i) + k];
                }
                for (int k = 0; k < 4; k++)
                    sums[k] -= sums[4] * (sums[4][k] / count);
                Vector4 axis = FindAxis(sums, 3);
                float length = axis.LengthSquared();
                float all = sums[0].X + sums[1].Y + sums[2].Z + sums[3].W;
                loss += length > 0 ? Math.Max(0, all - (Vector4.Dot(Multiply(sums, axis), axis) / length)) : all;
            }
            _losses[grouping] = loss;
            _order[grouping] = (byte)grouping;
        }
        _losses.AsSpan().Sort(_order.AsSpan());
    }

    // ---- Block types where one channel has its own index ----

    /// <summary>Exchanges alpha with red, green or blue, or with nothing.</summary>
    private void Rotate(int rotation)
    {
        for (int i = 0; i < Pixels; i++)
        {
            Vector128<int> pixel = _pixels[i];
            int own = pixel[rotation == 0 ? 3 : rotation - 1];
            _colors[i] = (rotation == 0 ? pixel : pixel.WithElement(rotation - 1, pixel[3])) & Colors;
            _alphas[i] = Vector128.Create(own, 0, 0, 0);
        }
    }

    private void TryOwnIndex(BlockType type, int rotation, bool isSwapped)
    {
        Span<byte> all = _members;
        for (int i = 0; i < Pixels; i++)
            all[i] = (byte)i;
        int other = type.Number == 4 ? 3 : 2;
        int error = FitLine(_colors, all, type.ColorBits, LowBit.None, isSwapped ? other : type.IndexBits, Colors, _ends.AsSpan(0, 2), _indices.AsSpan(0, Pixels));
        if (error < _error)
            error += FitLine(_alphas, all, type.AlphaBits, LowBit.None, isSwapped ? type.IndexBits : other, OneChannel, _ends.AsSpan(6, 2), _indices.AsSpan(Pixels));
        Keep(type, 0, rotation, isSwapped, error);
    }

    // ---- The colors on a line ----

    private static Vector4 ToVector(Vector128<int> color) => Vector128.ConvertToSingle(color).AsVector4();

    /// <summary>Finds two end colors and the best index of each pixel.</summary>
    /// <param name="pixels">All pixels of the block.</param>
    /// <param name="members">The pixels of the group.</param>
    /// <param name="bits">Bits of a channel without the common low bit.</param>
    /// <param name="lowBit">The common low bit.</param>
    /// <param name="indexBits">Bits of an index.</param>
    /// <param name="channels">The channels that count.</param>
    /// <param name="ends">Gets the end colors.</param>
    /// <param name="indices">Gets the indices of the members.</param>
    /// <returns>The squared error.</returns>
    private int FitLine(Vector128<int>[] pixels, ReadOnlySpan<byte> members, int bits, LowBit lowBit, int indexBits,
        Vector128<int> channels, Span<Vector128<int>> ends, Span<byte> indices)
    {
        int best = int.MaxValue;
        int[] weights = Weights[indexBits - 2];
        if (lowBit != LowBit.None)
            bits++;
        (Vector4 first, Vector4 second) = FindLine(pixels, members, channels);
        for (int round = 0; round < Rounds && best > 0; round++)
        {
            (Vector128<int> from, Vector128<int> to) = Round(first, second, bits, lowBit, channels);
            int error = FindIndices(pixels, members, channels, Expand(from, bits) & channels, Expand(to, bits) & channels, weights, best);
            if (error >= best)
                break;
            best = error;
            (ends[0], ends[1]) = (from, to);
            foreach (byte i in members)
                indices[i] = _newIndices[i];
            if (!Improve(pixels, members, channels, weights, ref first, ref second))
                break;
        }
        return best;
    }

    /// <summary>The line through the pixels with the smallest distance, from the first to the last pixel on it.</summary>
    private static (Vector4 First, Vector4 Second) FindLine(Vector128<int>[] pixels, ReadOnlySpan<byte> members, Vector128<int> channels)
    {
        Vector4 center = default;
        foreach (byte i in members)
            center += ToVector(pixels[i] & channels);
        center /= members.Length;

        Span<Vector4> sums = stackalloc Vector4[4];
        sums.Clear();
        foreach (byte i in members)
        {
            Vector4 pixel = ToVector(pixels[i] & channels) - center;
            for (int k = 0; k < 4; k++)
                sums[k] += pixel * pixel[k];
        }
        Vector4 axis = FindAxis(sums, 4);
        float length = axis.LengthSquared(), first = 0, last = 0;
        if (length == 0)
            return (center, center);
        foreach (byte i in members)
        {
            float place = Vector4.Dot(ToVector(pixels[i] & channels) - center, axis) / length;
            first = Math.Min(first, place);
            last = Math.Max(last, place);
        }
        return (Limit(center + (axis * first)), Limit(center + (axis * last)));
    }

    /// <summary>The main direction of colors, from the sums of their products.</summary>
    private static Vector4 FindAxis(ReadOnlySpan<Vector4> sums, int rounds)
    {
        int largest = 0;
        for (int k = 1; k < 4; k++)
        {
            if (sums[k][k] > sums[largest][largest])
                largest = k;
        }
        Vector4 axis = sums[largest];
        for (int i = 0; i < rounds; i++)
        {
            Vector4 size = Vector4.Abs(axis);
            float most = Math.Max(Math.Max(size.X, size.Y), Math.Max(size.Z, size.W));
            if (most < 1e-6f)
                return default;
            axis = Multiply(sums, axis / most);
        }
        return axis;
    }

    private static Vector4 Multiply(ReadOnlySpan<Vector4> sums, Vector4 vector)
        => new(Vector4.Dot(sums[0], vector), Vector4.Dot(sums[1], vector), Vector4.Dot(sums[2], vector), Vector4.Dot(sums[3], vector));

    private static Vector4 Limit(Vector4 color) => Vector4.Clamp(color, Vector4.Zero, new Vector4(255));

    /// <summary>Rounds end colors to the bits of the block type. The common low bit is the last one.</summary>
    private static (Vector128<int> First, Vector128<int> Second) Round(Vector4 first, Vector4 second, int bits, LowBit lowBit, Vector128<int> channels)
    {
        if (lowBit == LowBit.None)
            return (Round(first, bits, 1, 0), Round(second, bits, 1, 0));

        Vector128<int> even = Round(first, bits, 2, 0), odd = Round(first, bits, 2, 1), otherEven = Round(second, bits, 2, 0), otherOdd = Round(second, bits, 2, 1);
        float evenLoss = Loss(first, even), oddLoss = Loss(first, odd), otherEvenLoss = Loss(second, otherEven), otherOddLoss = Loss(second, otherOdd);
        if (lowBit == LowBit.PerGroup)
            return oddLoss + otherOddLoss < evenLoss + otherEvenLoss ? (odd, otherOdd) : (even, otherEven);
        return (oddLoss < evenLoss ? odd : even, otherOddLoss < otherEvenLoss ? otherOdd : otherEven);

        float Loss(Vector4 color, Vector128<int> rounded) => Vector4.DistanceSquared(color, ToVector(Expand(rounded, bits) & channels));
    }

    /// <summary>The nearest numbers that are <paramref name="rest"/> more than a multiple of <paramref name="step"/>.</summary>
    private static Vector128<int> Round(Vector4 color, int bits, int step, int rest)
    {
        int most = (1 << bits) - 1;
        Vector128<float> steps = Vector128.Floor((((color * (most / 255f)) - new Vector4(rest)) / step).AsVector128() + Vector128.Create(0.5f));
        Vector128<int> value = (Vector128.ConvertToInt32(steps) * step) + Vector128.Create(rest);
        return Vector128.Min(Vector128.Max(value, Vector128.Create(rest)), Vector128.Create(most - step + 1 + rest));
    }

    /// <summary>A color with fewer bits as one with 8 bits.</summary>
    private static Vector128<int> Expand(Vector128<int> color, int bits) => (color << (8 - bits)) | (color >> ((2 * bits) - 8));

    /// <summary>Finds the nearest color on the line for each pixel.</summary>
    private int FindIndices(Vector128<int>[] pixels, ReadOnlySpan<byte> members, Vector128<int> channels, Vector128<int> from, Vector128<int> to, int[] weights, int limit)
    {
        Vector128<int>[] palette = _palette;
        for (int i = 0; i < weights.Length; i++)
            palette[i] = ((from * (64 - weights[i])) + (to * weights[i]) + Vector128.Create(32)) >> 6;

        int error = 0;
        foreach (byte member in members)
        {
            Vector128<int> pixel = pixels[member] & channels;
            int best = int.MaxValue, index = 0;
            for (int i = 0; i < weights.Length; i++)
            {
                Vector128<int> difference = pixel - palette[i];
                int distance = Vector128.Sum(difference * difference);
                if (distance < best)
                    (best, index) = (distance, i);
            }
            _newIndices[member] = (byte)index;
            error += best;
            if (error >= limit)
                return error;
        }
        return error;
    }

    /// <summary>Finds better end colors for the indices.</summary>
    /// <returns>False when all pixels have the same index.</returns>
    private bool Improve(Vector128<int>[] pixels, ReadOnlySpan<byte> members, Vector128<int> channels, int[] weights, ref Vector4 first, ref Vector4 second)
    {
        float a = 0, b = 0, both = 0;
        Vector4 toFirst = default, toSecond = default;
        foreach (byte i in members)
        {
            float weight = weights[_newIndices[i]] / 64f, rest = 1 - weight;
            Vector4 pixel = ToVector(pixels[i] & channels);
            a += rest * rest;
            b += weight * weight;
            both += weight * rest;
            toFirst += pixel * rest;
            toSecond += pixel * weight;
        }
        float divisor = (a * b) - (both * both);
        if (divisor < 1e-4f)
            return false;
        first = Limit(((toFirst * b) - (toSecond * both)) / divisor);
        second = Limit(((toSecond * a) - (toFirst * both)) / divisor);
        return true;
    }

    // ---- Writing ----

    private void Write(Span<byte> target)
    {
        BlockType type = _type;
        bool hasOwnIndex = type.Number is 4 or 5;
        int colorIndexBits = type.Number == 4 && _isSwapped ? 3 : type.IndexBits, ownIndexBits = type.Number == 4 && !_isSwapped ? 3 : 2;
        for (int group = 0; group < type.Groups; group++)
            ClearFirstBit(group, colorIndexBits, _bestEnds.AsSpan(2 * group, 2), _bestIndices.AsSpan(0, Pixels));
        if (hasOwnIndex)
            ClearFirstBit(0, ownIndexBits, _bestEnds.AsSpan(6, 2), _bestIndices.AsSpan(Pixels));

        UInt128 bits = 0;
        int at = 0;
        Put(1 << type.Number, type.Number + 1);
        Put(_grouping, type.GroupingBits);
        if (hasOwnIndex)
            Put(_rotation, 2);
        if (type.Number == 4)
            Put(_isSwapped ? 1 : 0, 1);

        int lowBits = type.LowBit == LowBit.None ? 0 : 1;
        for (int channel = 0; channel < (type.AlphaBits > 0 && !hasOwnIndex ? 4 : 3); channel++)
        {
            for (int i = 0; i < 2 * type.Groups; i++)
                Put(_bestEnds[i][channel] >> lowBits, type.ColorBits);
        }
        if (hasOwnIndex)
        {
            Put(_bestEnds[6][0], type.AlphaBits);
            Put(_bestEnds[7][0], type.AlphaBits);
        }
        for (int i = 0; i < 2 * type.Groups * lowBits; i += type.LowBit == LowBit.PerGroup ? 2 : 1)
            Put(_bestEnds[i][0] & 1, 1);

        // The indices with fewer bits come first.
        bool isOwnFirst = hasOwnIndex && _isSwapped;
        PutIndices(isOwnFirst ? Pixels : 0, isOwnFirst ? ownIndexBits : colorIndexBits);
        if (hasOwnIndex)
            PutIndices(isOwnFirst ? 0 : Pixels, isOwnFirst ? colorIndexBits : ownIndexBits);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt128LittleEndian(target, bits);

        void Put(int value, int count)
        {
            bits |= (UInt128)(uint)value << at;
            at += count;
        }

        void PutIndices(int start, int count)
        {
            for (int i = 0; i < Pixels; i++)
                Put(_bestIndices[start + i], count - (i == FirstPixel(GroupOf(i, type.Groups, _grouping)) ? 1 : 0));
        }
    }

    /// <summary>The pixel of a group whose index is stored without its first bit.</summary>
    private int FirstPixel(int group) => (_type.Groups, group) switch
    {
        (_, 0) => 0,
        (2, _) => SecondOfTwo[_grouping],
        (_, 1) => SecondOfThree[_grouping],
        _ => ThirdOfThree[_grouping],
    };

    /// <summary>Exchanges the end colors of a group when the first bit that is not stored would be 1.</summary>
    private void ClearFirstBit(int group, int indexBits, Span<Vector128<int>> ends, Span<byte> indices)
    {
        int most = (1 << indexBits) - 1;
        if (indices[FirstPixel(group)] <= most / 2)
            return;
        (ends[0], ends[1]) = (ends[1], ends[0]);
        for (int i = 0; i < Pixels; i++)
        {
            if (GroupOf(i, _type.Groups, _grouping) == group)
                indices[i] = (byte)(most - indices[i]);
        }
    }
}
